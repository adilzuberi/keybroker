package mastraadmission

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSyntheticAdmissionRequiresSeparateExactTrust(t *testing.T) {
	sourcePub, sourcePriv, _ := ed25519.GenerateKey(rand.Reader)
	releasePub, releasePriv, _ := ed25519.GenerateKey(rand.Reader)
	artifact := []byte("synthetic fixture artifact")
	artifactDigest := sha256.Sum256(artifact)
	p := FixturePins{Tenant: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Harness: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Workload: "spiffe://fixture.invalid/mastra-factory", ArtifactSHA256: hex.EncodeToString(artifactDigest[:]), SourceKey: sourcePub, ReleaseKey: releasePub}
	m := Manifest{Version: 1, Tenant: p.Tenant, Harness: p.Harness, Workload: p.Workload, Action: action, BrokerRevision: brokerRevision, NativeRevision: nativeRevision, ArtifactSHA256: p.ArtifactSHA256, IssuedAt: 1000, ExpiresAt: 1100}
	raw, _ := json.Marshal(m)
	s := ed25519.Sign(sourcePriv, append([]byte(sourceDomain), raw...))
	r := ed25519.Sign(releasePriv, append([]byte(releaseDomain), raw...))
	if _, err := InspectFixture(raw, s, r, artifact, p, time.Unix(1050, 0)); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Manifest){
		"tenant":   func(m *Manifest) { m.Tenant = "cccccccc-cccc-4ccc-8ccc-cccccccccccc" },
		"harness":  func(m *Manifest) { m.Harness = "cccccccc-cccc-4ccc-8ccc-cccccccccccc" },
		"workload": func(m *Manifest) { m.Workload = "spiffe://fixture.invalid/other" },
		"action":   func(m *Manifest) { m.Action = "system.status" },
		"broker":   func(m *Manifest) { m.BrokerRevision = strings.Repeat("a", 40) },
		"native":   func(m *Manifest) { m.NativeRevision = strings.Repeat("b", 40) },
		"artifact": func(m *Manifest) { m.ArtifactSHA256 = strings.Repeat("b", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			modified := m
			change(&modified)
			b, _ := json.Marshal(modified)
			ss := ed25519.Sign(sourcePriv, append([]byte(sourceDomain), b...))
			rr := ed25519.Sign(releasePriv, append([]byte(releaseDomain), b...))
			if _, err := InspectFixture(b, ss, rr, artifact, p, time.Unix(1050, 0)); err == nil {
				t.Fatal("wrong scope admitted")
			}
		})
	}
	if _, err := InspectFixture(raw, s, r, []byte("changed"), p, time.Unix(1050, 0)); err == nil {
		t.Fatal("wrong artifact admitted")
	}
	if _, err := InspectFixture(raw, s, r, artifact, p, time.Unix(1100, 0)); err == nil {
		t.Fatal("expired admitted")
	}
	same := p
	same.ReleaseKey = sourcePub
	if _, err := InspectFixture(raw, s, r, artifact, same, time.Unix(1050, 0)); err == nil {
		t.Fatal("shared trust admitted")
	}
	if _, err := InspectFixture(raw, r, s, artifact, p, time.Unix(1050, 0)); err == nil {
		t.Fatal("swapped attestations admitted")
	}
	noncanonical := append([]byte(" "), raw...)
	if _, err := InspectFixture(noncanonical, s, r, artifact, p, time.Unix(1050, 0)); err == nil {
		t.Fatal("noncanonical admitted")
	}
}
