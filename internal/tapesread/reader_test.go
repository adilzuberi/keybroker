package tapesread

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeAuth struct {
	grant            Grant
	calls            int
	revokeAfterFirst bool
}

func (a *fakeAuth) Current(context.Context) (Grant, error) {
	a.calls++
	if a.revokeAfterFirst && a.calls > 1 {
		return Grant{}, nil
	}
	return a.grant, nil
}

type fakeAudit struct {
	fail  bool
	calls int
}

func (a *fakeAudit) Record(context.Context, string, string) error {
	a.calls++
	if a.fail {
		return errors.New("audit down")
	}
	return nil
}

type fakeBackend struct {
	calls    int
	response []byte
}

func (b *fakeBackend) Read(_ context.Context, _ string, _ map[string]any) ([]byte, error) {
	b.calls++
	return b.response, nil
}

func TestReadPolicy(t *testing.T) {
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, operation           string
		input                     map[string]any
		active, auditFail, revoke bool
		limit                     int
		want                      error
		backendCalls              int
	}{
		{"allowed", "read", map[string]any{"id": "example"}, true, false, false, 32, nil, 1},
		{"write denied", "write_note", nil, true, false, false, 32, ErrDenied, 0},
		{"unexpected input denied", "read", map[string]any{"url": "https://bad.example"}, true, false, false, 32, ErrDenied, 0},
		{"inactive grant denied", "read", map[string]any{"id": "example"}, false, false, false, 32, ErrDenied, 0},
		{"audit failure closed", "read", map[string]any{"id": "example"}, true, true, false, 32, ErrUnavailable, 0},
		{"revoked before release", "read", map[string]any{"id": "example"}, true, false, true, 32, ErrDenied, 1},
		{"oversized result refused", "read", map[string]any{"id": "example"}, true, false, false, 2, ErrUnavailable, 1},
		{"bootstrap accepts boolean", "session_bootstrap", map[string]any{"lite": true}, true, false, false, 32, nil, 1},
		{"query rejects excessive limit", "query", map[string]any{"limit": 21}, true, false, false, 32, ErrDenied, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &fakeAuth{grant: Grant{ID: "grant-1", Principal: "factory", ExpiresAt: now.Add(time.Minute), Active: tc.active}, revokeAfterFirst: tc.revoke}
			l := &fakeAudit{fail: tc.auditFail}
			b := &fakeBackend{response: []byte("data")}
			r := Reader{Auth: a, Audit: l, Backend: b, Now: func() time.Time { return now }, Timeout: time.Second, MaxBytes: tc.limit}
			_, err := r.Read(context.Background(), tc.operation, tc.input)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if b.calls != tc.backendCalls {
				t.Fatalf("backend calls %d, want %d", b.calls, tc.backendCalls)
			}
		})
	}
}

func TestExpiredGrantFailsBeforeBackend(t *testing.T) {
	now := time.Now()
	a := &fakeAuth{grant: Grant{ID: "grant-1", Principal: "factory", ExpiresAt: now, Active: true}}
	b := &fakeBackend{}
	r := Reader{Auth: a, Audit: &fakeAudit{}, Backend: b, Now: func() time.Time { return now }, Timeout: time.Second, MaxBytes: 32}
	if _, err := r.Read(context.Background(), "read", map[string]any{"id": "example"}); !errors.Is(err, ErrDenied) || b.calls != 0 {
		t.Fatal("expired grant was not denied")
	}
}
