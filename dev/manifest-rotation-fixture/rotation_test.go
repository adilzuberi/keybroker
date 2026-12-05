package rotationfixture

import (
	"context"
	"errors"
	"testing"
)

type fake struct {
	phase          string
	attempts       int
	currentChanged bool
	grant          bool
	audits         int
	factoryCalls   int
	auditFail      bool
	rotateFail     bool
	applyFail      bool
	verifyFail     bool
	revocationFail bool
	completionFail bool
}

func (f *fake) Audit(_ context.Context) error {
	f.audits++
	if f.auditFail {
		return errors.New("synthetic secret audit error")
	}
	return nil
}
func (f *fake) ConsumeGrant(_ context.Context) error {
	if !f.grant {
		return errors.New("grant rejected")
	}
	f.grant = false
	return nil
}
func (f *fake) Preflight(_ context.Context) error { return nil }
func (f *fake) Begin(_ context.Context) (bool, error) {
	if f.phase != "" {
		return false, nil
	}
	f.phase = "rotation-intent"
	return true, nil
}
func (f *fake) Rotate(_ context.Context) error {
	f.attempts++
	f.currentChanged = true
	if f.rotateFail {
		return errors.New("synthetic secret response lost")
	}
	return nil
}
func (f *fake) ReconcileAndApply(_ context.Context) error {
	if !f.currentChanged {
		return errors.New("rotation not established")
	}
	f.factoryCalls++
	if f.applyFail {
		return errors.New("synthetic secret save lost")
	}
	return nil
}
func (f *fake) Phase(_ context.Context) (string, error) { return f.phase, nil }
func (f *fake) VerifyGeneration(_ context.Context) error {
	if f.verifyFail {
		return errors.New("synthetic generation failure")
	}
	return nil
}
func (f *fake) VerifyOldRejected(_ context.Context) error {
	if f.revocationFail {
		return errors.New("synthetic old key still works")
	}
	return nil
}
func (f *fake) RecordCompletion(_ context.Context) error {
	if f.completionFail {
		return errors.New("synthetic completion audit failure")
	}
	f.phase = "complete"
	return nil
}

func TestOneApprovedFixtureRotation(t *testing.T) {
	f := &fake{grant: true}
	result := Start(context.Background(), f)
	if result != Complete || f.attempts != 1 || f.factoryCalls != 1 {
		t.Fatalf("unexpected result %q attempts=%d factory=%d", result, f.attempts, f.factoryCalls)
	}
}

func TestMissingGrantOrAuditNeverRotates(t *testing.T) {
	for _, f := range []*fake{{}, {grant: true, auditFail: true}} {
		if got := Start(context.Background(), f); got != Denied || f.attempts != 0 || f.factoryCalls != 0 {
			t.Fatalf("denial made a side effect: %q", got)
		}
	}
}
func TestLostRotationResponseNeverRetries(t *testing.T) {
	f := &fake{grant: true, rotateFail: true}
	if got := Start(context.Background(), f); got != Unknown || f.attempts != 1 || f.factoryCalls != 0 {
		t.Fatalf("unexpected first result %q", got)
	}
	f.grant = true
	if got := Start(context.Background(), f); got != Unknown || f.attempts != 1 || f.factoryCalls != 0 {
		t.Fatalf("ambiguous retry repeated a side effect: %q", got)
	}
}
func TestAmbiguousFactoryUpdateNeverRetries(t *testing.T) {
	f := &fake{grant: true, applyFail: true}
	if got := Start(context.Background(), f); got != Unknown || f.attempts != 1 || f.factoryCalls != 1 {
		t.Fatalf("unexpected first result %q", got)
	}
	f.grant = true
	if got := Start(context.Background(), f); got != Unknown || f.attempts != 1 || f.factoryCalls != 1 {
		t.Fatalf("ambiguous retry repeated a side effect: %q", got)
	}
}

func TestCompletionRequiresGenerationOldKeyRejectionAndAudit(t *testing.T) {
	for _, f := range []*fake{{grant: true, verifyFail: true}, {grant: true, revocationFail: true}, {grant: true, completionFail: true}} {
		if got := Start(context.Background(), f); got != Unknown {
			t.Fatalf("unsafe completion: %q", got)
		}
	}
}
func TestCompletedFixtureReadbackDoesNotRepeatEffects(t *testing.T) {
	f := &fake{grant: true}
	if got := Start(context.Background(), f); got != Complete {
		t.Fatalf("first %q", got)
	}
	if got := Start(context.Background(), f); got != Complete || f.attempts != 1 || f.factoryCalls != 1 {
		t.Fatalf("retry %q", got)
	}
}
