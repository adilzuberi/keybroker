package keybroker

import (
	"context"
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
	staged int
	key    string
}

func (r *rotationTestReceiver) checkRecipient(_ context.Context, recipient string) error {
	if recipient != mastraRecipient {
		return errors.New("unexpected recipient")
	}
	return nil
}

func (r *rotationTestReceiver) stageKey(ctx context.Context, recipient, operation, key string) error {
	if err := r.checkRecipient(ctx, recipient); err != nil {
		return err
	}
	if !rotationOperationID.MatchString(operation) {
		return errors.New("invalid operation")
	}
	r.staged++
	r.key = key
	return nil
}

func TestMastraRotationHandoff(t *testing.T) {
	scope := mastraRotationScope{
		tenantID:       "12345678-1234-4234-8234-123456789ab1",
		harnessID:      "12345678-1234-4234-8234-123456789ab2",
		reviewerRuleID: "12345678-1234-4234-8234-123456789ab3",
	}
	oldKey := "mnfst_" + strings.Repeat("O", 43)
	newKey := "mnfst_" + strings.Repeat("N", 43)
	for _, mode := range []string{"success", "lost reply", "wrong key on readback", "redirect", "wrong tenant", "no attestation"} {
		t.Run(mode, func(t *testing.T) {
			paths := []string{mastraTierPath, mastraReadKeyPath, mastraRotateKeyPath, mastraReadKeyPath}
			wantState := mastraRotationPending
			switch mode {
			case "success":
				wantState = mastraCredentialStaged
			case "lost reply", "redirect":
				paths = paths[:3]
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
			receiver := &rotationTestReceiver{}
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
					if index == 1 || mode == "wrong key on readback" {
						body = fmt.Sprintf(`{"apiKey":%q}`, oldKey)
					}
				case mastraRotateKeyPath:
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
			if mode == "success" {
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
			}
		})
	}
}
