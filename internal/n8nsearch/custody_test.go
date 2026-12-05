package n8nsearch

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type policy bool

func (p policy) Valid(context.Context) bool { return bool(p) }
func fixture(t *testing.T, tr http.RoundTripper) *BrokerCredentials {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	c, err := newBrokerCredentials(directory, make([]byte, 32), policy(true), tr)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := c.directoryLock()
	if err != nil {
		t.Fatal(err)
	}
	err = c.save(storedGrant{ClientID: "public-client", AccessToken: "initial-token", RefreshToken: "synthetic-refresh", ExpiresAt: time.Now().Add(20 * time.Second), Scope: "workflow:read"})
	unlock(lock)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func TestCustodyRefreshRotationAndPersistence(t *testing.T) {
	calls := 0
	c := fixture(t, roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != tokenEndpoint || req.Method != "POST" {
			t.Fatal("wrong endpoint")
		}
		if err := req.ParseForm(); err != nil || req.PostForm.Get("grant_type") != "refresh_token" || req.PostForm.Get("refresh_token") != "synthetic-refresh" {
			t.Fatal("invalid refresh")
		}
		return response(200, `{"access_token":"rotated-token","refresh_token":"rotated-refresh","token_type":"Bearer","expires_in":3600,"scope":"workflow:read"}`), nil
	}))
	data, err := os.ReadFile(filepath.Join(c.directory, "grant.enc"))
	if err != nil || strings.Contains(string(data), "synthetic-refresh") || strings.Contains(string(data), "initial-token") {
		t.Fatal("grant is not encrypted")
	}
	token, err := c.AccessToken(context.Background())
	if err != nil || token != "rotated-token" || calls != 1 || !c.GrantValid(context.Background()) {
		t.Fatal("refresh failed")
	}
	second, err := newBrokerCredentials(c.directory, make([]byte, 32), policy(true), roundTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected refresh after restart")
		return nil, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	token, err = second.AccessToken(context.Background())
	if err != nil || token != "rotated-token" {
		t.Fatal("restart read failed")
	}
}
func TestRefreshTimeoutFailsClosedAndDoesNotReplay(t *testing.T) {
	calls := 0
	c := fixture(t, roundTrip(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("synthetic timeout") }))
	if _, err := c.AccessToken(context.Background()); err == nil {
		t.Fatal("timeout accepted")
	}
	if _, err := c.AccessToken(context.Background()); err == nil || calls != 1 || c.GrantValid(context.Background()) {
		t.Fatal("uncertain refresh replayed")
	}
}
func TestWrongKeyTamperAndUnsafeFileFailClosed(t *testing.T) {
	c := fixture(t, roundTrip(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected network"); return nil, nil }))
	wrong := make([]byte, 32)
	wrong[0] = 1
	other, _ := newBrokerCredentials(c.directory, wrong, policy(true), nil)
	if other.GrantValid(context.Background()) {
		t.Fatal("wrong key accepted")
	}
	path := filepath.Join(c.directory, "grant.enc")
	if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c.GrantValid(context.Background()) {
		t.Fatal("tampering accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", path); err != nil {
		t.Fatal(err)
	}
	if c.GrantValid(context.Background()) {
		t.Fatal("symlink accepted")
	}
}
func TestRefreshRejectsBroaderScopeAndRedirect(t *testing.T) {
	for _, kind := range []string{"scope", "redirect"} {
		c := fixture(t, roundTrip(func(*http.Request) (*http.Response, error) {
			if kind == "redirect" {
				r := response(302, "")
				r.Header.Set("Location", "https://attacker.example/")
				return r, nil
			}
			return response(200, `{"access_token":"new","token_type":"Bearer","expires_in":3600,"scope":"workflow:read workflow:write"}`), nil
		}))
		if _, err := c.AccessToken(context.Background()); err == nil || c.GrantValid(context.Background()) {
			t.Fatal("unsafe refresh accepted")
		}
	}
}
func TestCustodyLockRejectsConcurrentUse(t *testing.T) {
	c := fixture(t, roundTrip(func(*http.Request) (*http.Response, error) { return nil, io.EOF }))
	first, err := c.directoryLock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock(first)
	if _, err := c.directoryLock(); err == nil {
		t.Fatal("concurrent lock accepted")
	}
}
