package keybroker

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type rotationTestTransport func(*http.Request) (*http.Response, error)

func (f rotationTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type rotationTestReceiver struct {
	staged      int
	key         string
	unconfirmed bool
}

func (r *rotationTestReceiver) checkRecipient(_ context.Context, recipient string) error {
	if recipient != mastraRecipient {
		return errors.New("unexpected recipient")
	}
	return nil
}

func (r *rotationTestReceiver) stageKey(ctx context.Context, recipient, operation, key string) (mastraCustodyReceipt, error) {
	if err := r.checkRecipient(ctx, recipient); err != nil {
		return mastraCustodyReceipt{}, err
	}
	if !rotationOperationID.MatchString(operation) {
		return mastraCustodyReceipt{}, errors.New("invalid operation")
	}
	r.staged++
	r.key = key
	return mastraCustodyReceipt{Recipient: recipient, Operation: operation, SealHash: [32]byte{1}}, nil
}

func (r *rotationTestReceiver) verifyReceipt(_ context.Context, receipt mastraCustodyReceipt, key string) error {
	if r.unconfirmed || receipt.SealHash != ([32]byte{1}) || r.key != key {
		return errors.New("missing or different custody receipt")
	}
	return nil
}

func TestMastraRotationHandoff(t *testing.T) {
	scope := mastraRotationScope{
		tenantID:       "12345678-1234-4234-8234-123456789ab1",
		harnessID:      "12345678-1234-4234-8234-123456789ab2",
		reviewerRuleID: "12345678-1234-4234-8234-123456789ab3",
	}
	target := scope.target()
	if hex.EncodeToString(target[:]) != "144b5a89416c2708d431226a33964bd2bba4e0c1f2869506fb5de281b6ba4bf0" {
		t.Fatal("signed target differed from the native Manifest vector")
	}
	oldKey := "mnfst_" + strings.Repeat("O", 43)
	newKey := "mnfst_" + strings.Repeat("N", 43)
	for _, mode := range []string{"success", "unconfirmed custody", "lost reply", "wrong operation", "wrong key on readback", "redirect", "wrong tenant", "no attestation"} {
		t.Run(mode, func(t *testing.T) {
			paths := []string{mastraTierPath, mastraRotateKeyPath, mastraReadKeyPath}
			wantState := mastraRotationPending
			switch mode {
			case "success":
				wantState = mastraCredentialStaged
			case "unconfirmed custody":
				wantState = mastraDeliveryUnconfirmed
			case "lost reply", "redirect", "wrong operation":
				paths = paths[:2]
			case "wrong tenant":
				wantState, paths = mastraRotationDenied, paths[:1]
			case "no attestation":
				wantState, paths = mastraRotationDenied, paths[:0]
			}
			dir := testDir(t)
			pub, grant := testGrant(t, scope.target(), "12345678-1234-4234-8234-123456789abc", time.Now())
			journal, err := InitRotationJournal(filepath.Join(dir, "rotation"), pub, scope.target())
			if err != nil {
				t.Fatal(err)
			}
			audit, err := NewJSONLAudit(filepath.Join(dir, "audit"))
			if err != nil {
				t.Fatal(err)
			}
			receiver := &rotationTestReceiver{unconfirmed: mode == "unconfirmed custody"}
			var seen []string
			operator := rotationTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Scheme != "https" || req.URL.Host != "manifest.zuberi.cc" ||
					req.URL.RawQuery != "" || req.Header.Get("Cache-Control") != "no-store" {
					t.Fatal("unexpected rotation request")
				}
				path := req.URL.Path
				index := len(seen)
				if index >= len(paths) || path != paths[index] ||
					(req.Method == http.MethodPost) != (path == mastraRotateKeyPath) {
					t.Fatal("unexpected rotation request order or method")
				}
				seen = append(seen, path)
				reply := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}
				body := fmt.Sprintf(`{"apiKey":%q}`, newKey)
				switch path {
				case mastraTierPath:
					tenant := scope.tenantID
					if mode == "wrong tenant" {
						tenant = scope.harnessID
					}
					body = fmt.Sprintf(`[{"id":%q,"tenant_id":%q,"agent_id":%q,"enabled":true,"header_key":"x-manifest-tier","header_value":"research-reviewer"}]`,
						scope.reviewerRuleID, tenant, scope.harnessID)
				case mastraReadKeyPath:
					if mode == "wrong key on readback" {
						body = fmt.Sprintf(`{"apiKey":%q}`, oldKey)
					}
				case mastraRotateKeyPath:
					if req.Header.Get("Content-Type") != "application/json" {
						t.Fatal("signed rotation request was not JSON")
					}
					var payload struct {
						Operation string `json:"operation"`
						Target    string `json:"target"`
						NotBefore int64  `json:"notBefore"`
						Expires   int64  `json:"expires"`
						Signature string `json:"signature"`
					}
					if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
						t.Fatal("missing encoded signed grant")
					}
					signature, err := base64.RawURLEncoding.DecodeString(payload.Signature)
					if err != nil || payload.Operation != grant.Operation || payload.Target != hex.EncodeToString(grant.Target[:]) ||
						payload.NotBefore != grant.NotBefore || payload.Expires != grant.Expires || !ed25519.Verify(pub, grant.SigningMessage(), signature) {
						t.Fatal("rotation request grant did not match the authorised operation")
					}
					operation := grant.Operation
					if mode == "wrong operation" {
						operation = "another-operation"
					}
					body = fmt.Sprintf(`{"apiKey":%q,"operation":%q}`, newKey, operation)
					switch mode {
					case "lost reply":
						return nil, errors.New("response lost")
					case "redirect":
						reply.StatusCode = http.StatusTemporaryRedirect
						reply.Header.Set("Location", "https://example.invalid/elsewhere")
					}
				}
				reply.Body = io.NopCloser(strings.NewReader(body))
				return reply, nil
			})
			rotation := mastraManifestRotation{
				scope: scope, journal: journal, audit: audit, operator: operator, receiver: receiver,
				serviceReady: func(context.Context) error {
					if mode == "no attestation" {
						return errors.New("atomic service unverified")
					}
					return nil
				},
			}
			if got := rotation.run(context.Background(), grant); got != wantState {
				t.Fatalf("state = %q, want %q", got, wantState)
			}
			if rotation.run(context.Background(), grant) != mastraRotationDenied {
				t.Fatal("replayed grant accepted")
			}
			if !slices.Equal(seen, paths) {
				t.Fatalf("paths = %v, want %v", seen, paths)
			}
			if mode == "success" || mode == "unconfirmed custody" {
				if receiver.staged != 1 || receiver.key != newKey {
					t.Fatal("replacement credential was not staged once")
				}
			} else if receiver.staged != 0 {
				t.Fatal("unverified credential staged")
			}
			for _, name := range []string{"audit", "rotation"} {
				raw, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(raw), "mnfst_") {
					t.Fatalf("credential reached %s", name)
				}
				if name == "rotation" && strings.Contains(string(raw), "custody-confirmed") != (mode == "success") {
					t.Fatal("terminal receipt did not match protected verification")
				}
			}
		})
	}
}
