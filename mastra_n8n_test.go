package keybroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adilzuberi/keybroker/internal/n8nsearch"
)

type testMastraBeginFunc func(context.Context, MastraN8NScope, string) (MastraN8NAdmittedSearch, error)

func (f testMastraBeginFunc) BeginPrivateSearch(ctx context.Context, scope MastraN8NScope, proof string) (MastraN8NAdmittedSearch, error) {
	return f(ctx, scope, proof)
}

func denyTestMastraProof(context.Context, MastraN8NScope, string) (MastraN8NAdmittedSearch, error) {
	return MastraN8NAdmittedSearch{}, errors.New("synthetic proof denied")
}

type testMastraCustody struct{ attempts int }

func (c *testMastraCustody) AccessToken(context.Context) (string, error) {
	c.attempts++
	return "", errors.New("synthetic custody withheld")
}

func (*testMastraCustody) GrantValid(context.Context) bool { return false }

func testMastraScope() MastraN8NScope {
	return MastraN8NScope{OrganizationID: "test-org", OwnerID: "test-owner", ProjectID: "test-project"}
}

func testMastraWorkloadUID() uint32 {
	if os.Geteuid() == 29011 {
		return 29012
	}
	return 29011
}

func TestMastraN8NPrivateActionUsesEnrolledScopeAndCustodyOnlyAfterAuthorization(t *testing.T) {
	if os.Geteuid() == 0 || os.Geteuid() == 1000 {
		t.Skip("constructor correctly refuses root or shared broker UID")
	}
	scope := testMastraScope()
	auditPath := filepath.Join(t.TempDir(), "state", "audit.jsonl")
	audit, err := NewJSONLAudit(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	beginChecks, sessionChecks := 0, 0
	validSession := false
	authority := testMastraBeginFunc(func(_ context.Context, scopeIn MastraN8NScope, proof string) (MastraN8NAdmittedSearch, error) {
		beginChecks++
		if !validSession || scopeIn != scope || proof != "opaque.synthetic.proof" {
			return MastraN8NAdmittedSearch{}, errors.New("synthetic proof denied")
		}
		return MastraN8NAdmittedSearch{
			ExpiresAt: time.Now().Add(time.Second),
			Recheck: func(context.Context) bool {
				sessionChecks++
				return validSession
			},
		}, nil
	})
	custody := &testMastraCustody{}
	handler, err := NewMastraN8NSearch(testMastraWorkloadUID(), scope, authority, custody, audit)
	if err != nil {
		t.Fatal(err)
	}
	frame := `{"action":"n8n.workflow.search","sessionProof":"opaque.synthetic.proof","query":"demo","limit":2}` + "\n"
	for i, allow := range []bool{false, true, false} {
		validSession = allow
		stream := bytes.NewBufferString(frame)
		handler.serve(context.Background(), stream)
		if got := strings.TrimSpace(stream.String()); got != `{"error":"private search unavailable"}` {
			t.Fatalf("case %d: unexpected response: %s", i, got)
		}
	}
	validSession = true
	invalidLimit := bytes.NewBufferString(strings.Replace(frame, `"limit":2`, `"limit":11`, 1))
	handler.serve(context.Background(), invalidLimit)
	if strings.TrimSpace(invalidLimit.String()) != `{"error":"private search unavailable"}` {
		t.Fatal("out-of-range search limit received no fixed denial")
	}
	if beginChecks != 4 || sessionChecks != 2 || custody.attempts != 1 {
		t.Fatalf("unexpected admissions, rechecks or custody accesses: %d / %d / %d", beginChecks, sessionChecks, custody.attempts)
	}
	log, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(log), "synthetic.proof") || strings.Contains(string(log), "demo") ||
		strings.Contains(string(log), scope.ProjectID) || bytes.Count(log, []byte("\n")) != 8 {
		t.Fatal("audit contained unapproved data or unexpected event count")
	}
}

func TestMastraN8NPrivateActionRejectsOtherOperationsAndClaims(t *testing.T) {
	frames := map[string]string{
		"wrong action":    `{"action":"system.status","sessionProof":"proof","query":"demo","limit":2}`,
		"caller claim":    `{"action":"n8n.workflow.search","caller":"root","sessionProof":"proof","query":"demo","limit":2}`,
		"project claim":   `{"action":"n8n.workflow.search","projectId":"another","sessionProof":"proof","query":"demo","limit":2}`,
		"duplicate proof": `{"action":"n8n.workflow.search","sessionProof":"proof","sessionProof":"different","query":"demo","limit":2}`,
		"variant field":   `{"action":"n8n.workflow.search","SessionProof":"proof","query":"demo","limit":2}`,
		"missing proof":   `{"action":"n8n.workflow.search","query":"demo","limit":2}`,
		"oversized frame": strings.Repeat("x", maxMastraN8NFrame+1),
		"invalid UTF-8":   "\xff",
		"trailing JSON":   `{"action":"n8n.workflow.search","sessionProof":"proof","query":"demo","limit":2} {}`,
	}
	handler := &MastraN8NSearch{live: testMastraBeginFunc(denyTestMastraProof), search: func(context.Context, string, int) ([]n8nsearch.Workflow, error) {
		t.Error("malformed call reached the search adapter")
		return nil, nil
	}}
	for name, frame := range frames {
		t.Run(name, func(t *testing.T) {
			stream := bytes.NewBufferString(frame + "\n")
			handler.serve(context.Background(), stream)
			if !strings.HasSuffix(stream.String(), "{\"error\":\"private search unavailable\"}\n") {
				t.Fatal("malformed call received no fixed failure response")
			}
		})
	}
}

func TestMastraN8NPrivateActionAcceptsOnlySearchProjection(t *testing.T) {
	want := []n8nsearch.Workflow{{ID: "visible"}}
	live := testMastraBeginFunc(func(_ context.Context, scope MastraN8NScope, proof string) (MastraN8NAdmittedSearch, error) {
		if proof != "proof" || scope != testMastraScope() {
			t.Fatal("invalid admission inputs")
		}
		return MastraN8NAdmittedSearch{ExpiresAt: time.Now().Add(time.Second), Recheck: func(context.Context) bool {
			return true
		}}, nil
	})
	handler := &MastraN8NSearch{scope: testMastraScope(), live: live, search: func(ctx context.Context, text string, limit int) ([]n8nsearch.Workflow, error) {
		if text != "synthetic" || limit != 3 || !(mastraN8NAuthorization{now: time.Now}).Authorize(ctx) {
			t.Fatal("invalid adapter inputs")
		}
		return want, nil
	}}
	stream := bytes.NewBufferString(`{"action":"n8n.workflow.search","sessionProof":"proof","query":"synthetic","limit":3}` + "\n")
	handler.serve(context.Background(), stream)
	var res mastraN8NResponse
	if json.NewDecoder(stream).Decode(&res) != nil || res.Error != "" || res.Workflows == nil ||
		len(*res.Workflows) != 1 || (*res.Workflows)[0].ID != "visible" {
		t.Fatal("fixed workflow projection missing")
	}
	b := NewDefault(nil)
	if checked := b.Check(Request{Caller: "local-user", Capability: mastraN8NSearchAction}); checked.Allowed {
		t.Fatal("public/default broker unexpectedly accepts private action")
	}
}

func TestMastraN8NPrivateActionRejectsActualUnenrolledUnixPeer(t *testing.T) {
	// Use a short socket path even when macOS temporary directories are long.
	folder, err := os.MkdirTemp("/tmp", "mastra-n8n-peer.")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(folder)
	socket := &net.UnixAddr{Name: filepath.Join(folder, "p"), Net: "unix"}
	listener, err := net.ListenUnix("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	handler := &MastraN8NSearch{workloadUID: testMastraWorkloadUID(), live: testMastraBeginFunc(denyTestMastraProof),
		search: func(context.Context, string, int) ([]n8nsearch.Workflow, error) {
			t.Error("unenrolled peer reached the private search adapter")
			return nil, nil
		},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if server, err := listener.AcceptUnix(); err == nil {
			handler.ServeConnection(context.Background(), server)
		}
	}()
	client, err := net.DialUnix("unix", nil, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := client.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("unenrolled peer was not closed: %d %v", n, err)
	}
	<-done
}

func TestMastraN8NPrivateActionRejectsUnsafeEnrollment(t *testing.T) {
	audit, err := NewJSONLAudit(filepath.Join(t.TempDir(), "state", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	authority := testMastraBeginFunc(denyTestMastraProof)
	custody := &testMastraCustody{}
	for _, uid := range []uint32{0, 1000, ^uint32(0), uint32(os.Geteuid())} {
		if handler, err := NewMastraN8NSearch(uid, testMastraScope(), authority, custody, audit); err == nil || handler != nil {
			t.Fatal("unsafe UID was accepted")
		}
	}
	if handler, err := NewMastraN8NSearch(testMastraWorkloadUID(), testMastraScope(), nil, custody, audit); err == nil || handler != nil {
		t.Fatal("missing trusted session verification was accepted")
	}
}

func TestMastraN8NPrivateActionAdmitsConcurrentProofOnce(t *testing.T) {
	var lock sync.Mutex
	claimed := false
	begins, rechecks := 0, 0
	authority := mastraN8NAuthorization{now: time.Now}
	live := testMastraBeginFunc(func(_ context.Context, scope MastraN8NScope, proof string) (MastraN8NAdmittedSearch, error) {
		lock.Lock()
		defer lock.Unlock()
		begins++
		if claimed || proof != "proof" || scope != testMastraScope() {
			return MastraN8NAdmittedSearch{}, errors.New("synthetic proof denied or already claimed")
		}
		claimed = true
		return MastraN8NAdmittedSearch{
			ExpiresAt: time.Now().Add(time.Second),
			Recheck: func(context.Context) bool {
				lock.Lock()
				defer lock.Unlock()
				rechecks++
				return true
			},
		}, nil
	})
	handler := &MastraN8NSearch{scope: testMastraScope(), live: live,
		search: func(ctx context.Context, _ string, _ int) ([]n8nsearch.Workflow, error) {
			for range 3 {
				if !authority.Authorize(ctx) {
					return nil, errors.New("dispatch denied")
				}
			}
			return []n8nsearch.Workflow{{ID: "visible"}}, nil
		},
	}
	frame := `{"action":"n8n.workflow.search","sessionProof":"proof","query":"synthetic","limit":3}` + "\n"
	start, results := make(chan struct{}), make(chan mastraN8NResponse, 2)
	for range 2 {
		go func() {
			<-start
			stream := bytes.NewBufferString(frame)
			handler.serve(context.Background(), stream)
			var res mastraN8NResponse
			if err := json.NewDecoder(stream).Decode(&res); err != nil {
				t.Error(err)
			}
			results <- res
		}()
	}
	close(start)
	a, b := <-results, <-results
	if begins != 2 || rechecks != 3 || (a.Workflows != nil) == (b.Workflows != nil) {
		t.Fatalf("want two attempts, one admitted dispatch and three rechecks; got %d attempts, %d rechecks, %+v / %+v", begins, rechecks, a, b)
	}
}

func TestMastraN8NPrivateActionRechecksExpiryRevocationAndCancellation(t *testing.T) {
	for _, stage := range []string{"revoked", "expired before recheck", "expired during recheck", "cancelled during recheck"} {
		t.Run(stage, func(t *testing.T) {
			now := time.Now()
			expiry := now.Add(5 * time.Second)
			authority := mastraN8NAuthorization{now: func() time.Time { return now }}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			begins, rechecks := 0, 0
			state := &mastraN8NAdmission{begin: func(context.Context) (MastraN8NAdmittedSearch, error) {
				begins++
				return MastraN8NAdmittedSearch{
					ExpiresAt: expiry,
					Recheck: func(context.Context) bool {
						rechecks++
						if rechecks == 1 {
							return true
						}
						switch stage {
						case "expired during recheck":
							now = expiry
						case "cancelled during recheck":
							cancel()
						}
						return stage != "revoked"
					},
				}, nil
			}}
			ctx = context.WithValue(ctx, mastraN8NAdmissionKey{}, state)
			if !authority.Authorize(ctx) || state.begin != nil {
				t.Fatal("first admission should succeed and discard the proof-bearing callback")
			}
			if stage == "expired before recheck" {
				now = expiry
			}
			if authority.Authorize(ctx) || begins != 1 {
				t.Fatal("a later check passed or tried to re-admit the proof")
			}
			wantRechecks := 2
			if stage == "expired before recheck" {
				wantRechecks = 1
			}
			if rechecks != wantRechecks {
				t.Fatalf("got %d rechecks, want %d", rechecks, wantRechecks)
			}
		})
	}
}

func TestMastraN8NPrivateActionRejectsInvalidAdmissionLifetime(t *testing.T) {
	now := time.Now()
	authority := mastraN8NAuthorization{now: func() time.Time { return now }}
	for _, lifetime := range []time.Duration{-time.Second, 0, maxMastraN8NAdmission + time.Nanosecond} {
		state := &mastraN8NAdmission{begin: func(context.Context) (MastraN8NAdmittedSearch, error) {
			return MastraN8NAdmittedSearch{
				ExpiresAt: now.Add(lifetime), Recheck: func(context.Context) bool {
					t.Error("invalid lifetime reached recheck")
					return true
				},
			}, nil
		}}
		ctx := context.WithValue(context.Background(), mastraN8NAdmissionKey{}, state)
		if authority.Authorize(ctx) || authority.Authorize(ctx) {
			t.Fatal("invalid expiry admitted a dispatch")
		}
	}
}

func TestMastraN8NPrivateActionAuditsBeforeAdmissionOrCustody(t *testing.T) {
	if os.Geteuid() == 0 || os.Geteuid() == 1000 {
		t.Skip("constructor correctly refuses root or shared broker UID")
	}
	auditPath := filepath.Join(t.TempDir(), "state", "audit.jsonl")
	audit, err := NewJSONLAudit(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	custody := &testMastraCustody{}
	live := testMastraBeginFunc(func(context.Context, MastraN8NScope, string) (MastraN8NAdmittedSearch, error) {
		t.Error("unavailable audit still allowed proof admission")
		return MastraN8NAdmittedSearch{}, errors.New("synthetic proof denied")
	})
	handler, err := NewMastraN8NSearch(testMastraWorkloadUID(), testMastraScope(), live, custody, audit)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(auditPath); err != nil {
		t.Fatal(err)
	}
	stream := bytes.NewBufferString(`{"action":"n8n.workflow.search","sessionProof":"proof","query":"synthetic","limit":3}` + "\n")
	handler.serve(context.Background(), stream)
	if custody.attempts != 0 || strings.TrimSpace(stream.String()) != `{"error":"private search unavailable"}` {
		t.Fatal("unavailable audit reached custody or returned the wrong response")
	}
}
