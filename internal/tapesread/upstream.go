package tapesread

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const endpoint = "https://tapes.adilzuberi.com/mcp"
const maxUpstreamBytes = 1024 * 1024

var bearerForm = regexp.MustCompile(`^[A-Za-z0-9._~+/\-]+=*$`)

// Credential is held by a future trusted custody adapter, not by a Factory
// caller. Token must return a fresh mutable copy; the adapter zeros it after
// use. This package does not implement custody, provisioning or renewal.
type Credential interface {
	Token(context.Context) ([]byte, error)
}

type Upstream struct {
	credential Credential
	client     *http.Client
}

// NewUpstream fixes the origin and uses normal TLS validation. It does not
// trust environment proxy settings or follow redirects with credentials.
func NewUpstream(c Credential) (*Upstream, error) {
	if c == nil {
		return nil, ErrUnavailable
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &Upstream{credential: c, client: &http.Client{
		Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (u *Upstream) Read(ctx context.Context, operation string, input map[string]any) ([]byte, error) {
	if u == nil || u.credential == nil || u.client == nil {
		return nil, ErrUnavailable
	}
	// This additional guard does not replace Reader's complete schema checks.
	switch operation {
	case "session_bootstrap", "read_note", "read", "list", "list_folder", "search", "query":
	default:
		return nil, ErrDenied
	}
	token, err := u.credential.Token(ctx)
	if err != nil || len(token) < 16 || len(token) > 4096 || !bearerForm.Match(token) {
		return nil, ErrUnavailable
	}
	// Best effort only: Header and TLS libraries may copy the credential.
	defer func() {
		for i := range token {
			token[i] = 0
		}
	}()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": operation, "arguments": input}})
	if err != nil || len(body) > 8192 {
		return nil, ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(token))
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBytes+1))
	if err != nil || len(data) > maxUpstreamBytes || bytes.Contains(data, token) {
		return nil, ErrUnavailable
	}
	var result struct {
		Version string          `json:"jsonrpc"`
		ID      int             `json:"id"`
		Error   json.RawMessage `json:"error"`
		Result  struct {
			IsError bool `json:"isError"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if json.Unmarshal(data, &result) != nil || result.Version != "2.0" || result.ID != 1 || len(result.Error) != 0 || result.Result.IsError || len(result.Result.Content) != 1 || result.Result.Content[0].Type != "text" {
		return nil, ErrUnavailable
	}
	if result.Result.Content[0].Text == "" {
		return nil, errors.New("empty 50FT read")
	}
	if strings.Contains(result.Result.Content[0].Text, string(token)) {
		return nil, ErrUnavailable
	}
	return []byte(result.Result.Content[0].Text), nil
}
