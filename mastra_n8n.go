package keybroker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/adilzuberi/keybroker/internal/n8nsearch"
)

const mastraN8NSearchAction = "n8n.workflow.search"
const maxMastraN8NFrame = 2048

var (
	mastraScopeID      = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	mastraSessionProof = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,768}$`)
	errMastraN8NPolicy = errors.New("private Mastra n8n policy unavailable")
)

// MastraN8NScope is enrolled by the dedicated service, independent of the caller.
// One service instance, session verifier and n8n custody are scoped together.
type MastraN8NScope struct {
	OrganizationID string
	OwnerID        string
	ProjectID      string
}

// MastraN8NOwnerSessions must validate the proof for the fixed search action and
// enrolled scope, then verify the current native Factory private owner/session
// binding on every call, honouring the request deadline and cancellation. The
// proof is opaque and must never appear in audit or
// error output. A workload or session ID alone is insufficient.
type MastraN8NOwnerSessions interface {
	AuthorizePrivateSearch(context.Context, MastraN8NScope, string) bool
}

// MastraN8NSearch handles a single action on a separately commissioned local
// socket. It does not own a listener and is not part of NewDefault or ServeUnix.
type MastraN8NSearch struct {
	workloadUID uint32
	search      func(context.Context, string, int) ([]n8nsearch.Workflow, error)
}

type mastraN8NAuthorization struct {
	scope MastraN8NScope
	live  MastraN8NOwnerSessions
}

type mastraN8NProofKey struct{}

func (a mastraN8NAuthorization) Authorize(ctx context.Context) bool {
	proof, ok := ctx.Value(mastraN8NProofKey{}).(string)
	return ok && ctx.Err() == nil && a.live.AuthorizePrivateSearch(ctx, a.scope, proof)
}

// NewMastraN8NSearch prepares a disabled-until-wired private handler. The workload
// UID, scope, session port, credential custody and audit come from trusted
// commissioning, not from socket arguments or the public broker.
func NewMastraN8NSearch(workloadUID uint32, scope MastraN8NScope, live MastraN8NOwnerSessions,
	credentials n8nsearch.Credentials, audit *JSONLAudit,
) (*MastraN8NSearch, error) {
	serviceUID := uint32(os.Geteuid())
	if workloadUID == 0 || workloadUID == 1000 || workloadUID == ^uint32(0) ||
		serviceUID == 0 || serviceUID == 1000 || workloadUID == serviceUID ||
		!mastraScopeID.MatchString(scope.OrganizationID) || !mastraScopeID.MatchString(scope.OwnerID) ||
		!mastraScopeID.MatchString(scope.ProjectID) || live == nil || credentials == nil || audit == nil || audit.path == "" {
		return nil, errMastraN8NPolicy
	}
	search, err := n8nsearch.New(mastraN8NAuthorization{scope, live}, credentials, mastraN8NAudit{audit})
	if err != nil {
		return nil, errMastraN8NPolicy
	}
	return &MastraN8NSearch{workloadUID: workloadUID, search: search.Search}, nil
}

type mastraN8NAudit struct{ sink *JSONLAudit }

func (a mastraN8NAudit) Record(_ context.Context, action, outcome string) error {
	if action != mastraN8NSearchAction {
		return errMastraN8NPolicy
	}
	switch outcome {
	case "attempt", "failed", "denied", "success":
		return a.sink.Write(AuditEvent{
			Time: time.Now().UTC(), Caller: "mastra-private-workload",
			Capability: mastraN8NSearchAction, Allowed: outcome == "success", Reason: outcome,
		})
	default:
		return errMastraN8NPolicy
	}
}

type mastraN8NRequest struct {
	Action       string
	SessionProof string
	Query        string
	Limit        int
}

type mastraN8NResponse struct {
	Workflows *[]n8nsearch.Workflow `json:"workflows,omitempty"`
	Error     string                `json:"error,omitempty"`
}

// ServeConnection owns and closes one accepted Unix stream. Kernel peer
// credentials are checked before reading any caller-supplied data.
func (m *MastraN8NSearch) ServeConnection(ctx context.Context, conn *net.UnixConn) {
	if conn == nil {
		return
	}
	defer conn.Close()
	if m == nil || m.search == nil {
		return
	}
	uid, err := peerUID(conn)
	if err != nil || uid != m.workloadUID {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return
	}
	m.serve(ctx, conn)
}

func (m *MastraN8NSearch) serve(ctx context.Context, stream io.ReadWriter) {
	var response mastraN8NResponse
	reader := bufio.NewReaderSize(stream, maxMastraN8NFrame)
	frame, err := reader.ReadSlice('\n')
	req, valid := parseMastraN8NRequest(frame)
	if err != nil || !valid || ctx.Err() != nil {
		response.Error = "private search unavailable"
	} else {
		authorized := context.WithValue(ctx, mastraN8NProofKey{}, req.SessionProof)
		rows, err := m.search(authorized, req.Query, req.Limit)
		if err != nil || ctx.Err() != nil {
			response.Error = "private search unavailable"
		} else {
			if rows == nil {
				rows = []n8nsearch.Workflow{}
			}
			response.Workflows = &rows
		}
	}
	_ = json.NewEncoder(stream).Encode(response)
}

func parseMastraN8NRequest(frame []byte) (mastraN8NRequest, bool) {
	var req mastraN8NRequest
	if len(frame) == 0 || len(frame) > maxMastraN8NFrame || !utf8.Valid(frame) {
		return req, false
	}
	// The native operation sees a single exact JSON envelope. Case variants,
	// duplicate keys, additional fields and trailing values all fail closed.
	d := json.NewDecoder(bytes.NewReader(frame))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return req, false
	}
	fields := map[string]any{
		"action": &req.Action, "sessionProof": &req.SessionProof,
		"query": &req.Query, "limit": &req.Limit,
	}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return req, false
		}
		key, ok := t.(string)
		value, known := fields[key]
		if !ok || !known || d.Decode(value) != nil {
			return req, false
		}
		delete(fields, key)
	}
	end, err := d.Token()
	return req, err == nil && end == json.Delim('}') && d.Decode(new(any)) == io.EOF &&
		len(fields) == 0 && req.Action == mastraN8NSearchAction && mastraSessionProof.MatchString(req.SessionProof)
}
