// Package rotationfixture models a restricted state transition only. It is not
// registered as a Keybroker capability and must not be used with real keys.
package rotationfixture

import (
	"context"
	"time"
)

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
	Audit(context.Context) error
	ConsumeGrant(context.Context) error
	Preflight(context.Context) error
	Begin(context.Context) (bool, error)
	Rotate(context.Context) error
	ReconcileAndApply(context.Context) error
	Phase(context.Context) (string, error)
	VerifyGeneration(context.Context) error
	VerifyOldRejected(context.Context) error
	RecordCompletion(context.Context) error
}

// Start makes at most one attempt if the simulated journal enforces atomic,
// durable Begin. Errors are intentionally mapped to fixed status strings.
func Start(ctx context.Context, p Port) Outcome {
	if ctx.Err() != nil || p == nil {
		return Denied
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if p.Audit(ctx) != nil {
		return Denied
	}
	phase, err := p.Phase(ctx)
	if err != nil {
		return Denied
	}
	if phase == "complete" {
		return Complete
	}
	if phase != "" {
		return Unknown
	}
	if p.Preflight(ctx) != nil || p.ConsumeGrant(ctx) != nil {
		return Denied
	}
	begun, err := p.Begin(ctx)
	if err != nil {
		return Unknown
	}
	if !begun {
		return Unknown
	}
	if ctx.Err() != nil || p.Rotate(ctx) != nil {
		return Unknown
	}
	if ctx.Err() != nil || p.ReconcileAndApply(ctx) != nil {
		return Unknown
	}
	if ctx.Err() != nil || p.VerifyGeneration(ctx) != nil || ctx.Err() != nil || p.VerifyOldRejected(ctx) != nil || ctx.Err() != nil || p.RecordCompletion(ctx) != nil {
		return Unknown
	}
	return Complete
}
