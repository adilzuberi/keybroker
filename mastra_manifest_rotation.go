package keybroker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"
)

const (
	mastraManifestOrigin = "https://manifest.zuberi.cc"
	mastraTierPath       = "/api/v1/routing/mastra-factory/header-tiers"
	mastraReadKeyPath    = "/api/v1/agents/mastra-factory/key"
	mastraRotateKeyPath  = "/api/v1/mastra-research/rotate-dedicated-key"
	mastraRecipient      = "ai1/mastra-research"
)

var (
	mastraCredentialFormat = regexp.MustCompile(`^mnfst_[A-Za-z0-9_-]{43}$`)
	mastraIdentityFormat   = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
	errManifestOperation   = errors.New("dedicated Manifest operation could not be verified")
)

type mastraRotationScope struct {
	tenantID, harnessID, reviewerRuleID string
}

func (s mastraRotationScope) target() [32]byte {
	return sha256.Sum256([]byte("keybroker:mastra-manifest-handoff:v1\n" + mastraManifestOrigin +
		"\n" + mastraTierPath + "\n" + mastraReadKeyPath + "\n" + mastraRotateKeyPath +
		"\n" + s.tenantID + "\n" + s.harnessID +
		"\n" + s.reviewerRuleID + "\n" + mastraRecipient + "\n"))
}

func (s mastraRotationScope) valid() bool {
	return mastraIdentityFormat.MatchString(s.tenantID) && mastraIdentityFormat.MatchString(s.harnessID) &&
		mastraIdentityFormat.MatchString(s.reviewerRuleID)
}

// The deployment owns this port and its authenticated Factory connection. It
// stages the key in protected custody and never returns it to a caller.
type mastraKeyReceiver interface {
	checkRecipient(ctx context.Context, recipient string) error
	stageKey(ctx context.Context, recipient, operation, key string) (mastraCustodyReceipt, error)
	verifyReceipt(ctx context.Context, receipt mastraCustodyReceipt, key string) error
}

type mastraRotationState string

const (
	mastraRotationDenied      mastraRotationState = "denied"
	mastraRotationPending     mastraRotationState = "outcome-unknown"
	mastraDeliveryUnconfirmed mastraRotationState = "delivery-unconfirmed"
	mastraCredentialStaged    mastraRotationState = "credential-staged"
)

// Keep this operator transport outside the public broker and MCP dispatch.
// The protected deployment must provide both an authenticated native Manifest
// session transport and verification of the deployed atomic rotation service.
type mastraManifestRotation struct {
	scope        mastraRotationScope
	journal      *RotationJournal
	audit        *JSONLAudit
	operator     http.RoundTripper
	receiver     mastraKeyReceiver
	serviceReady func(context.Context) error
}

func (r mastraManifestRotation) run(ctx context.Context, grant RotationGrant) mastraRotationState {
	if ctx.Err() != nil || !r.scope.valid() || r.journal == nil || r.journal.target != r.scope.target() ||
		r.operator == nil || r.receiver == nil || r.audit == nil || r.serviceReady == nil {
		return mastraRotationDenied
	}
	if err := r.journal.ConsumeGrant(grant); err != nil {
		return mastraRotationDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ctx, expire := context.WithDeadline(ctx, time.Unix(grant.Expires, 0))
	defer expire()
	if err := r.audit.Write(AuditEvent{Time: time.Now().UTC(), Caller: "protected-rotation-operator",
		Capability: "manifest.mastra.rotate", Allowed: true, Reason: "signed grant consumed",
		Input: map[string]any{"operation": grant.Operation}}); err != nil {
		return mastraRotationDenied
	}
	if r.serviceReady(ctx) != nil || r.receiver.checkRecipient(ctx, mastraRecipient) != nil ||
		r.verifyHarness(ctx) != nil {
		return mastraRotationDenied
	}
	if err := r.journal.BeginRotation(grant.Operation); err != nil || ctx.Err() != nil {
		return mastraRotationPending
	}
	// The journal retains the intent if the acknowledgement is lost. A later
	// current-key read alone cannot establish that this operation issued it.
	rotated, err := r.rotateKey(ctx, grant)
	if err != nil {
		return mastraRotationPending
	}
	current, err := r.readKey(ctx)
	if err != nil || subtle.ConstantTimeCompare([]byte(rotated), []byte(current)) != 1 {
		return mastraRotationPending
	}
	if ctx.Err() != nil {
		return mastraDeliveryUnconfirmed
	}
	receipt, err := r.receiver.stageKey(ctx, mastraRecipient, grant.Operation, current)
	if err != nil || receipt.Recipient != mastraRecipient || receipt.Operation != grant.Operation ||
		receipt.SealHash == ([32]byte{}) || r.receiver.verifyReceipt(ctx, receipt, current) != nil ||
		r.journal.confirmCustody(grant.Operation, receipt.SealHash) != nil {
		return mastraDeliveryUnconfirmed
	}
	return mastraCredentialStaged
}

func (r mastraManifestRotation) verifyHarness(ctx context.Context) error {
	var rows []struct {
		ID          string `json:"id"`
		Tenant      string `json:"tenant_id"`
		Agent       string `json:"agent_id"`
		Enabled     bool   `json:"enabled"`
		HeaderKey   string `json:"header_key"`
		HeaderValue string `json:"header_value"`
	}
	if err := r.exchange(ctx, http.MethodGet, mastraTierPath, nil, &rows); err != nil {
		return err
	}
	matches := 0
	for _, row := range rows {
		if row.Enabled && row.ID == r.scope.reviewerRuleID && row.Tenant == r.scope.tenantID &&
			row.Agent == r.scope.harnessID && row.HeaderKey == "x-manifest-tier" && row.HeaderValue == "research-reviewer" {
			matches++
		}
	}
	if matches != 1 {
		return errManifestOperation
	}
	return nil
}

func (r mastraManifestRotation) rotateKey(ctx context.Context, grant RotationGrant) (string, error) {
	input := struct {
		Operation string `json:"operation"`
		Target    string `json:"target"`
		NotBefore int64  `json:"notBefore"`
		Expires   int64  `json:"expires"`
		Signature string `json:"signature"`
	}{grant.Operation, hex.EncodeToString(grant.Target[:]), grant.NotBefore, grant.Expires,
		base64.RawURLEncoding.EncodeToString(grant.Signature)}
	body, err := json.Marshal(input)
	if err != nil {
		return "", errManifestOperation
	}
	var reply struct {
		APIKey    string `json:"apiKey"`
		Operation string `json:"operation"`
	}
	if err := r.exchange(ctx, http.MethodPost, mastraRotateKeyPath, bytes.NewReader(body), &reply); err != nil ||
		reply.Operation != grant.Operation || !mastraCredentialFormat.MatchString(reply.APIKey) {
		return "", errManifestOperation
	}
	return reply.APIKey, nil
}

func (r mastraManifestRotation) readKey(ctx context.Context) (string, error) {
	var reply struct {
		APIKey string `json:"apiKey"`
	}
	if err := r.exchange(ctx, http.MethodGet, mastraReadKeyPath, nil, &reply); err != nil || !mastraCredentialFormat.MatchString(reply.APIKey) {
		return "", errManifestOperation
	}
	return reply.APIKey, nil
}

func (r mastraManifestRotation) exchange(ctx context.Context, method, path string, body io.Reader, out any) error {
	if !(method == http.MethodGet && body == nil && (path == mastraTierPath || path == mastraReadKeyPath) ||
		method == http.MethodPost && body != nil && path == mastraRotateKeyPath) {
		return errManifestOperation
	}
	req, err := http.NewRequestWithContext(ctx, method, mastraManifestOrigin+path, body)
	if err != nil {
		return errManifestOperation
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Transport: r.operator, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return errManifestOperation
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && !(method == http.MethodPost && res.StatusCode == http.StatusCreated) {
		return errManifestOperation
	}
	permitted := 4096
	if path == mastraTierPath {
		permitted = 32768
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, int64(permitted+1)))
	if err != nil || len(raw) > permitted || json.Unmarshal(raw, out) != nil {
		return errManifestOperation
	}
	return nil
}
