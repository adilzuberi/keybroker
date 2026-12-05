package n8nsearch

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type authority bool

func (a authority) Authorize(context.Context) bool { return bool(a) }

type credential struct{}

func (credential) AccessToken(context.Context) (string, error) { return "synthetic-grant", nil }
func (credential) GrantValid(context.Context) bool             { return true }

type audit struct {
	fail   bool
	events []string
}

func (a *audit) Record(_ context.Context, action string, outcome string) error {
	if action != "n8n.workflow.search" || a.fail {
		return errors.New("bad audit")
	}
	a.events = append(a.events, outcome)
	return nil
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func response(status int, content string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(content))}
}

func TestSearchFixedOperationAndRedactedOutput(t *testing.T) {
	calls := 0
	auditLog := &audit{}
	client, err := newWithTransport(authority(true), credential{}, auditLog, roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != endpoint || r.Header.Get("Authorization") != "Bearer synthetic-grant" {
			t.Fatal("unexpected destination or auth")
		}
		var message map[string]any
		if json.NewDecoder(r.Body).Decode(&message) != nil {
			t.Fatal("bad request")
		}
		switch calls {
		case 1:
			if message["method"] != "initialize" {
				t.Fatal("not initialize")
			}
			out := response(200, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}`)
			out.Header.Set("Mcp-Session-Id", "test-session")
			return out, nil
		case 2:
			if message["method"] != "notifications/initialized" || r.Header.Get("Mcp-Session-Id") != "test-session" {
				t.Fatal("bad notification")
			}
			return response(202, ""), nil
		case 3:
			params := message["params"].(map[string]any)
			args := params["arguments"].(map[string]any)
			if params["name"] != "search_workflows" || args["query"] != "Skillpack" || args["limit"].(float64) != 2 {
				t.Fatal("unexpected tool or args")
			}
			return response(200, `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{\"data\":[{\"id\":\"id1\",\"name\":\"Skillpack\",\"active\":true,\"credential\":\"secret\"}]}"}]}}`), nil
		}
		t.Fatal("too many calls")
		return nil, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	items, err := client.Search(context.Background(), "Skillpack", 2)
	if err != nil || len(items) != 1 || items[0].ID != "id1" || !items[0].Active {
		t.Fatalf("unexpected result %v", err)
	}
	encoded, _ := json.Marshal(items)
	if strings.Contains(string(encoded), "secret") || strings.Contains(string(encoded), "synthetic-grant") {
		t.Fatal("private fields leaked")
	}
	if calls != 3 || len(auditLog.events) != 2 || auditLog.events[0] != "attempt" || auditLog.events[1] != "success" {
		t.Fatal("missing calls or audit")
	}
}

type revokedAuthority struct{ count int }

func (a *revokedAuthority) Authorize(context.Context) bool { a.count++; return a.count == 1 }

func TestPostCallRevocationAndReflectedTokenAreDenied(t *testing.T) {
	for _, reflected := range []bool{false, true} {
		calls := 0
		a := &revokedAuthority{}
		var access Authority = a
		if reflected {
			access = authority(true)
		}
		log := &audit{}
		client, _ := newWithTransport(access, credential{}, log, roundTrip(func(*http.Request) (*http.Response, error) {
			calls++
			switch calls {
			case 1:
				return response(200, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}`), nil
			case 2:
				return response(202, ""), nil
			default:
				name := "safe"
				if reflected {
					name = "synthetic-grant"
				}
				body, _ := json.Marshal(map[string]any{"data": []map[string]any{{"id": "1", "name": name, "active": true}}})
				out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 2, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": string(body)}}}})
				return response(200, string(out)), nil
			}
		}))
		items, err := client.Search(context.Background(), "x", 1)
		if err == nil || items != nil || len(log.events) != 2 || log.events[1] == "success" {
			t.Fatal("unsafe output accepted")
		}
	}
}

func TestDeniedInvalidAndAuditFailureNeverCallUpstream(t *testing.T) {
	for _, tc := range []struct {
		allow bool
		fail  bool
		query string
		limit int
	}{{false, false, "ok", 1}, {true, false, "", 1}, {true, false, "ok", 11}, {true, true, "ok", 1}} {
		calls := 0
		c, _ := newWithTransport(authority(tc.allow), credential{}, &audit{fail: tc.fail}, roundTrip(func(*http.Request) (*http.Response, error) { calls++; return response(500, ""), nil }))
		if _, err := c.Search(context.Background(), tc.query, tc.limit); err == nil || calls != 0 {
			t.Fatal("expected fail closed before upstream")
		}
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	calls := 0
	c, _ := newWithTransport(authority(true), credential{}, &audit{}, roundTrip(func(*http.Request) (*http.Response, error) {
		calls++
		r := response(302, "")
		r.Header.Set("Location", "https://attacker.example/")
		return r, nil
	}))
	if _, err := c.Search(context.Background(), "x", 1); err == nil || calls != 1 {
		t.Fatal("redirect followed or accepted")
	}
}
