package tapesread

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fakeCredential struct{}

func (fakeCredential) Token(context.Context) ([]byte, error) {
	return []byte("synthetic-credential-value"), nil
}

type fakeTransport func(*http.Request) (*http.Response, error)

func (f fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func response(status int, content string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(content)), Header: make(http.Header)}
}

func TestUpstreamFixedDestination(t *testing.T) {
	u, _ := NewUpstream(fakeCredential{})
	u.client.Transport = fakeTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != endpoint || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer synthetic-credential-value" {
			t.Fatal("wrong request target or authentication")
		}
		var payload map[string]any
		if json.NewDecoder(r.Body).Decode(&payload) != nil || payload["method"] != "tools/call" {
			t.Fatal("wrong RPC request")
		}
		return response(200, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"safe"}]}}`), nil
	})
	out, err := u.Read(context.Background(), "read", map[string]any{"id": "example"})
	if err != nil || !bytes.Equal(out, []byte("safe")) {
		t.Fatal("expected bounded text")
	}
	if _, err := u.Read(context.Background(), "write", nil); err != ErrDenied {
		t.Fatal("write not denied")
	}
}

func TestUpstreamRefusesFailuresAndReflection(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"synthetic-credential-value"}]}}`,
		`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"wrong-id"}]}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"message":"denied"}}`,
		strings.Repeat("x", maxUpstreamBytes+1),
	} {
		u, _ := NewUpstream(fakeCredential{})
		u.client.Transport = fakeTransport(func(*http.Request) (*http.Response, error) { return response(200, body), nil })
		if _, err := u.Read(context.Background(), "list", nil); err == nil {
			t.Fatal("invalid or sensitive response accepted")
		}
	}
	u, _ := NewUpstream(fakeCredential{})
	requests := 0
	u.client.Transport = fakeTransport(func(*http.Request) (*http.Response, error) {
		requests++
		r := response(302, "")
		r.Header.Set("Location", "https://attacker.invalid/collect")
		return r, nil
	})
	if _, err := u.Read(context.Background(), "list", nil); err == nil {
		t.Fatal("redirect accepted")
	}
	if requests != 1 {
		t.Fatal("credential forwarded across redirect")
	}
}
