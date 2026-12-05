package n8nsearch

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const tokenEndpoint = "https://n8n.adilzuberi.com/mcp-oauth/token"

// GrantPolicy is supplied by the trusted broker, not by a model request.
// Its revocation and expiry apply independently of n8n's access-token expiry.
type GrantPolicy interface{ Valid(context.Context) bool }

type storedGrant struct {
	ClientID     string    `json:"client_id"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	Scope        string    `json:"scope"`
	Pending      bool      `json:"pending"`
}
type sealedGrant struct {
	Version    int    `json:"version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// BrokerCredentials lives in the broker process. Its input key must arrive
// through an independently reviewed, protected host provisioning mechanism.
// It has no caller-facing or model-facing credential export operation.
type BrokerCredentials struct {
	directory string
	key       [32]byte
	policy    GrantPolicy
	client    *http.Client
}

func NewBrokerCredentials(directory string, key []byte, policy GrantPolicy) (*BrokerCredentials, error) {
	transport := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true}
	return newBrokerCredentials(directory, key, policy, transport)
}
func newBrokerCredentials(directory string, key []byte, policy GrantPolicy, transport http.RoundTripper) (*BrokerCredentials, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || len(key) != 32 || policy == nil {
		return nil, errors.New("invalid broker custody configuration")
	}
	c := &BrokerCredentials{directory: directory, policy: policy, client: &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	copy(c.key[:], key)
	return c, nil
}

// directoryLock does not create custody directories. A trusted host installer
// must create them first. It rejects symlinks, untrusted owners and unsafe modes.
func (c *BrokerCredentials) directoryLock() (*os.File, error) {
	for path := c.directory; ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("invalid custody directory")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, errors.New("invalid custody ownership")
		}
		uid := uint32(os.Geteuid())
		if st.Uid != 0 && st.Uid != uid {
			return nil, errors.New("invalid custody ownership")
		}
		if path == c.directory {
			if st.Uid != uid || info.Mode().Perm()&0o077 != 0 {
				return nil, errors.New("unsafe custody directory")
			}
		} else if info.Mode().Perm()&0o022 != 0 && !(st.Uid == 0 && info.Mode()&os.ModeSticky != 0) {
			return nil, errors.New("unsafe custody parent")
		}
		if path == "/" {
			break
		}
	}
	path := filepath.Join(c.directory, ".oauth.lock")
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, errors.New("custody lock unavailable")
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		f.Close()
		return nil, errors.New("invalid custody lock")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, errors.New("invalid custody lock owner")
	}
	if syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, errors.New("custody busy")
	}
	return f, nil
}
func unlock(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }

func (c *BrokerCredentials) load() (storedGrant, error) {
	path := filepath.Join(c.directory, "grant.enc")
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return storedGrant{}, errors.New("grant unavailable")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return storedGrant{}, errors.New("invalid grant file")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return storedGrant{}, errors.New("invalid grant owner")
	}
	contents, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(contents) > 65536 {
		return storedGrant{}, errors.New("invalid grant file")
	}
	var sealed sealedGrant
	if json.Unmarshal(contents, &sealed) != nil || sealed.Version != 1 {
		return storedGrant{}, errors.New("invalid grant file")
	}
	nonce, err := base64.StdEncoding.DecodeString(sealed.Nonce)
	if err != nil {
		return storedGrant{}, errors.New("invalid grant file")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(sealed.Ciphertext)
	if err != nil {
		return storedGrant{}, errors.New("invalid grant file")
	}
	block, _ := aes.NewCipher(c.key[:])
	gcm, _ := cipher.NewGCM(block)
	if len(nonce) != gcm.NonceSize() {
		return storedGrant{}, errors.New("invalid grant file")
	}
	clear, err := gcm.Open(nil, nonce, ciphertext, []byte("keybroker:n8n:workflow-read:v1"))
	if err != nil {
		return storedGrant{}, errors.New("grant decryption failed")
	}
	var grant storedGrant
	if json.Unmarshal(clear, &grant) != nil || !validGrant(grant) {
		return storedGrant{}, errors.New("invalid grant")
	}
	return grant, nil
}
func validGrant(g storedGrant) bool {
	return g.ClientID != "" && len(g.ClientID) <= 512 && g.AccessToken != "" && len(g.AccessToken) <= 8192 && g.RefreshToken != "" && len(g.RefreshToken) <= 8192 && g.Scope == "workflow:read" && !g.ExpiresAt.IsZero()
}

// save is intentionally private. No broker or MCP action may accept a token.
func (c *BrokerCredentials) save(g storedGrant) error {
	if !validGrant(g) {
		return errors.New("invalid grant")
	}
	clear, err := json.Marshal(g)
	if err != nil {
		return errors.New("invalid grant")
	}
	block, _ := aes.NewCipher(c.key[:])
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return errors.New("custody unavailable")
	}
	sealed := sealedGrant{1, base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, clear, []byte("keybroker:n8n:workflow-read:v1")))}
	body, _ := json.Marshal(sealed)
	tmp, err := os.CreateTemp(c.directory, ".grant-*")
	if err != nil {
		return errors.New("custody unavailable")
	}
	defer os.Remove(tmp.Name())
	if tmp.Chmod(0o600) != nil {
		tmp.Close()
		return errors.New("custody unavailable")
	}
	if _, err = tmp.Write(body); err != nil {
		tmp.Close()
		return errors.New("custody unavailable")
	}
	if tmp.Sync() != nil {
		tmp.Close()
		return errors.New("custody unavailable")
	}
	if tmp.Close() != nil {
		return errors.New("custody unavailable")
	}
	if os.Rename(tmp.Name(), filepath.Join(c.directory, "grant.enc")) != nil {
		return errors.New("custody unavailable")
	}
	dir, err := os.Open(c.directory)
	if err != nil {
		return errors.New("custody unavailable")
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return errors.New("custody unavailable")
	}
	return nil
}

// AccessToken is used solely by the broker adapter. A rotating refresh is marked
// pending durably before sending, so a crash/timeout never silently replays it.
func (c *BrokerCredentials) AccessToken(ctx context.Context) (string, error) {
	if !c.policy.Valid(ctx) {
		return "", errors.New("grant denied")
	}
	lock, err := c.directoryLock()
	if err != nil {
		return "", err
	}
	defer unlock(lock)
	g, err := c.load()
	if err != nil || g.Pending {
		return "", errors.New("grant unavailable or refresh requires recovery")
	}
	if time.Until(g.ExpiresAt) > time.Minute {
		return g.AccessToken, nil
	}
	g.Pending = true
	if c.save(g) != nil {
		return "", errors.New("custody unavailable")
	}
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {g.ClientID}, "refresh_token": {g.RefreshToken}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("refresh unavailable")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.client.Do(req)
	if err != nil {
		return "", errors.New("refresh outcome uncertain")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("refresh refused or uncertain")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(body) > 65536 {
		return "", errors.New("invalid refresh response")
	}
	var fresh struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		Scope        string `json:"scope"`
	}
	if json.NewDecoder(bytes.NewReader(body)).Decode(&fresh) != nil || fresh.AccessToken == "" || len(fresh.AccessToken) > 8192 || !strings.EqualFold(fresh.TokenType, "bearer") || fresh.ExpiresIn < 1 || fresh.ExpiresIn > 86400 || (fresh.Scope != "" && fresh.Scope != "workflow:read") || len(fresh.RefreshToken) > 8192 {
		return "", errors.New("invalid refresh response")
	}
	if fresh.RefreshToken != "" {
		g.RefreshToken = fresh.RefreshToken
	}
	g.AccessToken = fresh.AccessToken
	g.ExpiresAt = time.Now().Add(time.Duration(fresh.ExpiresIn) * time.Second)
	g.Pending = false
	if !c.policy.Valid(ctx) || c.save(g) != nil {
		return "", errors.New("grant unavailable")
	}
	return g.AccessToken, nil
}

// GrantValid checks local policy and expiry only. n8n advertises no token
// introspection; upstream revocation is established by an upstream refusal.
func (c *BrokerCredentials) GrantValid(ctx context.Context) bool {
	if !c.policy.Valid(ctx) {
		return false
	}
	lock, err := c.directoryLock()
	if err != nil {
		return false
	}
	defer unlock(lock)
	g, err := c.load()
	return err == nil && !g.Pending && time.Now().Before(g.ExpiresAt)
}
