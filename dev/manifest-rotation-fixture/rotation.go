// Package rotationfixture models a restricted state transition only. It is not
// registered as a Keybroker capability and must not be used with real keys.
package rotationfixture

import "context"

type Outcome string

const (
	Denied   Outcome = "denied"
	Unknown  Outcome = "outcome-unknown"
	Complete Outcome = "complete"
)

// Port is a synthetic test boundary, not a trusted security interface. Real
// deployment requires an independently enforced identity, a human grant, a
// synchronous durable journal, exclusive provider lock and secret custody.
type Port interface {
	Audit() error
	ConsumeGrant() error
	Preflight() error
	Begin() (bool, error)
	Rotate() error
	ReconcileAndApply() error
	Phase() (string, error)
}

// Start makes at most one attempt if the simulated journal enforces atomic,
// durable Begin. Errors are intentionally mapped to fixed status strings.
func Start(ctx context.Context, p Port) Outcome {
	if ctx.Err() != nil || p == nil {
		return Denied
	}
	if p.Audit() != nil {
		return Denied
	}
	phase, err := p.Phase()
	if err != nil {
		return Denied
	}
	if phase != "" {
		return Unknown
	}
	if p.Preflight() != nil || p.ConsumeGrant() != nil {
		return Denied
	}
	begun, err := p.Begin()
	if err != nil {
		return Unknown
	}
	if !begun {
		return Unknown
	}
	if ctx.Err() != nil || p.Rotate() != nil {
		return Unknown
	}
	if ctx.Err() != nil || p.ReconcileAndApply() != nil {
		return Unknown
	}
	return Complete
}
