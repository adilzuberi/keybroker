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
}

func (f *fake) Audit() error {
	f.audits++
	if f.auditFail {
		return errors.New("synthetic secret audit error")
	}
	return nil
}
func (f *fake) ConsumeGrant() error {
	if !f.grant {
		return errors.New("grant rejected")
	}
	f.grant = false
	return nil
}
func (f *fake) Preflight() error { return nil }
func (f *fake) Begin() (bool, error) {
	if f.phase != "" {
		return false, nil
	}
	f.phase = "rotation-intent"
	return true, nil
}
func (f *fake) Rotate() error {
	f.attempts++
	f.currentChanged = true
	if f.rotateFail {
		return errors.New("synthetic secret response lost")
	}
	return nil
}
func (f *fake) ReconcileAndApply() error {
	if !f.currentChanged {
		return errors.New("rotation not established")
	}
	f.factoryCalls++
	if f.applyFail {
		return errors.New("synthetic secret save lost")
	}
	f.phase = "complete"
	return nil
}
func (f *fake) Phase() (string, error) { return f.phase, nil }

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
