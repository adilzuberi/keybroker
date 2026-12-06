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
	"testing"
	"time"

	"github.com/adilzuberi/keybroker/internal/n8nsearch"
)

type testMastraProofFunc func(context.Context, MastraN8NScope, string) bool

func (f testMastraProofFunc) AuthorizePrivateSearch(ctx context.Context, scope MastraN8NScope, proof string) bool {
	return f(ctx, scope, proof)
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
	sessionChecks := 0
	validSession := false
	authority := testMastraProofFunc(func(_ context.Context, scopeIn MastraN8NScope, proof string) bool {
		sessionChecks++
		return validSession && scopeIn == scope && proof == "opaque.synthetic.proof"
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
	if sessionChecks != 4 || custody.attempts != 1 {
		t.Fatalf("unexpected checks or custody accesses: %d / %d", sessionChecks, custody.attempts)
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
	handler := &MastraN8NSearch{search: func(context.Context, string, int) ([]n8nsearch.Workflow, error) {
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
	handler := &MastraN8NSearch{search: func(ctx context.Context, text string, limit int) ([]n8nsearch.Workflow, error) {
		if ctx.Value(mastraN8NProofKey{}) != "proof" || text != "synthetic" || limit != 3 {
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
	handler := &MastraN8NSearch{workloadUID: testMastraWorkloadUID(),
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
	authority := testMastraProofFunc(func(context.Context, MastraN8NScope, string) bool { return true })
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
