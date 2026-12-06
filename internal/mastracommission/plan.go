// Package mastracommission is a disconnected synthetic dry-run planner.
// It performs no installation, filesystem or network operation, key access,
// credential action, broker registration or approval.
package mastracommission

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/adilzuberi/keybroker/internal/mastraadmission"
)

const (
	fixtureSocket = "/run/keybroker-mastra/broker.sock"
	fixtureRoot   = "/opt/keybroker-mastra"
	healthRoot    = "/opt/keybroker-health"
	healthSocket  = "/run/keybroker-health/keybroker.sock"
)

var refused = errors.New("synthetic commissioning plan refused")

type FixtureInput struct {
	Manifest, SourceSignature, ReleaseSignature, Artifact []byte
	Admission                                             mastraadmission.FixturePins
	// Independently enrolled operator and health keys must not share trust with
	// source or release keys. These are synthetic inputs, not a live key store.
	OperatorKey, HealthKey ed25519.PublicKey
	// UID evidence must come from a separately trusted host authority. Raw
	// numbers supplied by a caller do not prove identity or allocation.
	ServiceUID, WorkloadUID, OperatorUID, HealthUID uint32
}

type FixturePlan struct {
	Disposition            string
	ArtifactMetadataSHA256 string
	ProposedRoot           string
	ProposedSocket         string
	ExistingHealthRoot     string
	ExistingHealthSocket   string
	RequiredGates          []string
}

// PlanFixture makes no changes. Its inputs and returned names are fixture data,
// not an executable install script or live operator approval.
func PlanFixture(in FixtureInput, now time.Time) (FixturePlan, error) {
	keys := []ed25519.PublicKey{in.Admission.SourceKey, in.Admission.ReleaseKey, in.OperatorKey}
	if len(in.HealthKey) > 0 {
		keys = append(keys, in.HealthKey)
	}
	for i, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			return FixturePlan{}, refused
		}
		for j := 0; j < i; j++ {
			if bytes.Equal(k, keys[j]) {
				return FixturePlan{}, refused
			}
		}
	}
	if in.ServiceUID == 0 || in.WorkloadUID == 0 || in.OperatorUID == 0 || in.HealthUID == 0 ||
		in.ServiceUID == 1000 || in.WorkloadUID == 1000 || in.ServiceUID == in.WorkloadUID ||
		in.ServiceUID == in.OperatorUID || in.ServiceUID == in.HealthUID ||
		in.WorkloadUID == in.OperatorUID || in.WorkloadUID == in.HealthUID {
		return FixturePlan{}, refused
	}
	digest, err := mastraadmission.InspectFixture(in.Manifest, in.SourceSignature, in.ReleaseSignature, in.Artifact, in.Admission, now)
	if err != nil {
		return FixturePlan{}, refused
	}
	return FixturePlan{
		Disposition:            "fixture-only; no installation or credential operation authorised",
		ArtifactMetadataSHA256: digest, ProposedRoot: fixtureRoot, ProposedSocket: fixtureSocket,
		ExistingHealthRoot: healthRoot, ExistingHealthSocket: healthSocket,
		RequiredGates: []string{
			"independent approved build and exact binary digest",
			"trusted source and release identity enrollment and anti-rollback",
			"trusted dedicated service and workload identity with verified peer binding",
			"independent operator identity and exact one-use operation approval",
			"approved native Manifest route, transport and protected custody",
			"independent security review and separately authorised installation",
		},
	}, nil
}
