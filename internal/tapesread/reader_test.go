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
	fail   bool
	calls  int
	failOn int
}

func (a *fakeAudit) Record(context.Context, string, string, string) error {
	a.calls++
	if a.fail || a.failOn == a.calls {
		return errors.New("audit down")
	}
	return nil
}

func TestOutcomeAuditFailureSuppressesResult(t *testing.T) {
	now := time.Now()
	auth := &fakeAuth{grant: Grant{ID: "id", Principal: "factory", Project: "p", Owner: "o", Session: "s", Operation: "read", Active: true, ExpiresAt: now.Add(time.Minute)}}
	r := Reader{Auth: auth, Audit: &fakeAudit{failOn: 2}, Backend: &fakeBackend{response: []byte("data")}, Project: "p", Owner: "o", Session: "s", Now: func() time.Time { return now }, Timeout: time.Second, MaxBytes: 32}
	out, err := r.Read(context.Background(), "read", map[string]any{"id": "example"})
	if !errors.Is(err, ErrUnavailable) || out != nil {
		t.Fatal("output released without outcome audit")
	}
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
		{"query accepts decoded json number", "query", map[string]any{"limit": float64(5)}, true, false, false, 32, nil, 1},
		{"query rejects fractional number", "query", map[string]any{"limit": 1.5}, true, false, false, 32, ErrDenied, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &fakeAuth{grant: Grant{ID: "grant-1", Principal: "factory", Project: "p", Owner: "o", Session: "s", Operation: tc.operation, ExpiresAt: now.Add(time.Minute), Active: tc.active}, revokeAfterFirst: tc.revoke}
			l := &fakeAudit{fail: tc.auditFail}
			b := &fakeBackend{response: []byte("data")}
			r := Reader{Auth: a, Audit: l, Backend: b, Project: "p", Owner: "o", Session: "s", Now: func() time.Time { return now }, Timeout: time.Second, MaxBytes: tc.limit}
			_, err := r.Read(context.Background(), tc.operation, tc.input)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if b.calls != tc.backendCalls {
				t.Fatalf("backend calls %d, want %d", b.calls, tc.backendCalls)
			}
			if !tc.auditFail && l.calls != 2 {
				t.Fatalf("audit calls %d, want attempt and outcome", l.calls)
			}
		})
	}
}

func TestExpiredGrantFailsBeforeBackend(t *testing.T) {
	now := time.Now()
	a := &fakeAuth{grant: Grant{ID: "grant-1", Principal: "factory", Project: "p", Owner: "o", Session: "s", Operation: "read", ExpiresAt: now, Active: true}}
	b := &fakeBackend{}
	r := Reader{Auth: a, Audit: &fakeAudit{}, Backend: b, Project: "p", Owner: "o", Session: "s", Now: func() time.Time { return now }, Timeout: time.Second, MaxBytes: 32}
	if _, err := r.Read(context.Background(), "read", map[string]any{"id": "example"}); !errors.Is(err, ErrDenied) || b.calls != 0 {
		t.Fatal("expired grant was not denied")
	}
}

func TestGrantMustMatchTrustedSessionAndOperation(t *testing.T) {
	now := time.Now()
	for _, mutate := range []func(*Grant){func(g *Grant) { g.Project = "wrong" }, func(g *Grant) { g.Owner = "wrong" }, func(g *Grant) { g.Session = "wrong" }, func(g *Grant) { g.Operation = "query" }} {
		g := Grant{ID: "id", Principal: "factory", Project: "p", Owner: "o", Session: "s", Operation: "read", Active: true, ExpiresAt: now.Add(time.Minute)}
		mutate(&g)
		b := &fakeBackend{}
		a := &fakeAudit{}
		r := Reader{Auth: &fakeAuth{grant: g}, Audit: a, Backend: b, Project: "p", Owner: "o", Session: "s", Now: func() time.Time { return now }, Timeout: time.Second, MaxBytes: 32}
		if _, err := r.Read(context.Background(), "read", map[string]any{"id": "example"}); !errors.Is(err, ErrDenied) || b.calls != 0 || a.calls != 2 {
			t.Fatal("incorrect binding not denied or audited")
		}
	}
}
