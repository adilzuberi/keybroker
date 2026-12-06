package mastracommission

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/adilzuberi/keybroker/internal/mastraadmission"
	"strings"
	"testing"
	"time"
)

func TestFixturePlanIsBoundAndNonOperational(t *testing.T) {
	srcPub, src, _ := ed25519.GenerateKey(rand.Reader)
	relPub, rel, _ := ed25519.GenerateKey(rand.Reader)
	op, _, _ := ed25519.GenerateKey(rand.Reader)
	health, _, _ := ed25519.GenerateKey(rand.Reader)
	artifact := []byte("synthetic reviewed artifact")
	hash := sha256.Sum256(artifact)
	pins := mastraadmission.FixturePins{Tenant: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Harness: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Workload: "spiffe://fixture.invalid/mastra-factory", ArtifactSHA256: hex.EncodeToString(hash[:]), SourceKey: srcPub, ReleaseKey: relPub}
	m := mastraadmission.Manifest{Version: 1, Tenant: pins.Tenant, Harness: pins.Harness, Workload: pins.Workload, Action: "manifest.mastra.rotate", BrokerRevision: "01306eee08fddc8184bbf2b0533ab324bffaf270", NativeRevision: "23ed80cbe0e07396a167e3788610a7fe94002fb3", ArtifactSHA256: pins.ArtifactSHA256, IssuedAt: 1000, ExpiresAt: 1100}
	raw, _ := json.Marshal(m)
	input := FixtureInput{Manifest: raw, Artifact: artifact, SourceSignature: ed25519.Sign(src, append([]byte("keybroker-mastra-source-review-v1\x00"), raw...)), ReleaseSignature: ed25519.Sign(rel, append([]byte("keybroker-mastra-release-review-v1\x00"), raw...)), Admission: pins, OperatorKey: op, HealthKey: health, ServiceUID: 2101, WorkloadUID: 2102, OperatorUID: 2103, HealthUID: 2104}
	plan, err := PlanFixture(input, time.Unix(1050, 0))
	if err != nil {
		t.Fatal(err)
	}
	if plan.ProposedSocket == plan.ExistingHealthSocket || plan.ProposedRoot == plan.ExistingHealthRoot || !strings.Contains(plan.Disposition, "no installation") {
		t.Fatal("wrong boundary")
	}
	for _, test := range []func(*FixtureInput){func(i *FixtureInput) { i.WorkloadUID = i.OperatorUID }, func(i *FixtureInput) { i.WorkloadUID = 1000 }, func(i *FixtureInput) { i.ServiceUID = 0 }, func(i *FixtureInput) { i.OperatorKey = i.Admission.SourceKey }, func(i *FixtureInput) { i.HealthKey = i.Admission.ReleaseKey }, func(i *FixtureInput) { i.Artifact = []byte("different") }} {
		bad := input
		test(&bad)
		if _, err := PlanFixture(bad, time.Unix(1050, 0)); err == nil {
			t.Fatal("untrusted input admitted")
		}
	}
}
