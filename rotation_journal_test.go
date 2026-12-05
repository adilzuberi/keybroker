package keybroker

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func testGrant(t *testing.T, target [32]byte, op string, now time.Time) (ed25519.PublicKey, RotationGrant) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g := RotationGrant{Operation: op, Target: target, NotBefore: now.Unix(), Expires: now.Add(time.Minute).Unix()}
	g.Signature = ed25519.Sign(priv, g.SigningMessage())
	return pub, g
}
func testDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	return d
}
func TestRotationGrantIsSingleUseAfterRestart(t *testing.T) {
	path := filepath.Join(testDir(t), "ops")
	now := time.Unix(1800000000, 0)
	target := [32]byte{1}
	pub, g := testGrant(t, target, "12345678-1234-4234-8234-123456789abc", now)
	j, err := InitRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.consumeGrantAt(g, now); err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.consumeGrantAt(g, now) == nil {
		t.Fatal("replay accepted")
	}
}
func TestRotationGrantRejectsWrongTargetSignerAndExpiry(t *testing.T) {
	path := filepath.Join(testDir(t), "ops")
	now := time.Unix(1800000000, 0)
	target := [32]byte{1}
	pub, g := testGrant(t, target, "12345678-1234-4234-8234-123456789abc", now)
	wrong, err := InitRotationJournal(path, pub, [32]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	if wrong.consumeGrantAt(g, now) == nil {
		t.Fatal("wrong target accepted")
	}
	j, err := OpenRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	if j.consumeGrantAt(g, now.Add(2*time.Minute)) == nil {
		t.Fatal("expired accepted")
	}
	otherPub, other := testGrant(t, target, g.Operation, now)
	_ = otherPub
	if j.consumeGrantAt(other, now) == nil {
		t.Fatal("other signer accepted")
	}
	g.Operation = "12345678-1234-4234-8234-123456789abd"
	if j.consumeGrantAt(g, now) == nil {
		t.Fatal("altered grant accepted")
	}
}
func TestRotationGrantConcurrentUseAllowsOnlyOne(t *testing.T) {
	path := filepath.Join(testDir(t), "ops")
	now := time.Unix(1800000000, 0)
	target := [32]byte{1}
	pub, g := testGrant(t, target, "12345678-1234-4234-8234-123456789abc", now)
	a, err := InitRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	results := make(chan error, 2)
	for _, j := range []*RotationJournal{a, b} {
		go func(j *RotationJournal) { defer wg.Done(); results <- j.consumeGrantAt(g, now) }(j)
	}
	wg.Wait()
	close(results)
	ok := 0
	for e := range results {
		if e == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("accepted %d uses", ok)
	}
}
func TestRotationJournalRejectsMalformedTail(t *testing.T) {
	path := filepath.Join(testDir(t), "ops")
	now := time.Unix(1800000000, 0)
	target := [32]byte{1}
	pub, g := testGrant(t, target, "12345678-1234-4234-8234-123456789abc", now)
	j, err := InitRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{broken")
	_ = f.Close()
	if j.consumeGrantAt(g, now) == nil {
		t.Fatal("broken journal accepted")
	}
}
func TestRotationIntentRequiresUnexpiredConsumedGrantAndIsSingleUse(t *testing.T) {
	path := filepath.Join(testDir(t), "ops")
	now := time.Unix(1800000000, 0)
	target := [32]byte{1}
	pub, g := testGrant(t, target, "12345678-1234-4234-8234-123456789abc", now)
	j, err := InitRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	if j.beginRotationAt(g.Operation, now) == nil {
		t.Fatal("intent without grant accepted")
	}
	if err = j.consumeGrantAt(g, now); err != nil {
		t.Fatal(err)
	}
	if j.beginRotationAt(g.Operation, now.Add(2*time.Minute)) == nil {
		t.Fatal("expired intent accepted")
	}
	if err = j.beginRotationAt(g.Operation, now); err != nil {
		t.Fatal(err)
	}
	j2, err := OpenRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	if j2.beginRotationAt(g.Operation, now) == nil {
		t.Fatal("duplicate irreversible intent accepted")
	}
}
func TestRotationJournalRejectsSymlinkHardlinkAndOpenDirectory(t *testing.T) {
	dir := testDir(t)
	path := filepath.Join(dir, "ops")
	now := time.Unix(1800000000, 0)
	target := [32]byte{1}
	pub, _ := testGrant(t, target, "12345678-1234-4234-8234-123456789abc", now)
	if err := os.WriteFile(path, []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRotationJournal(link, pub, target); err == nil {
		t.Fatal("symlink accepted")
	}
	hard := filepath.Join(dir, "hard")
	if err := os.Link(path, hard); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRotationJournal(path, pub, target); err == nil {
		t.Fatal("hardlink accepted")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRotationJournal(filepath.Join(dir, "other"), pub, target); err == nil {
		t.Fatal("open directory accepted")
	}
}

func TestRotationIntentRejectsClockBeforeGrantWindow(t *testing.T) {
	path := filepath.Join(testDir(t), "ops")
	now := time.Unix(1800000000, 0)
	target := [32]byte{1}
	pub, g := testGrant(t, target, "12345678-1234-4234-8234-123456789abc", now)
	j, err := InitRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.consumeGrantAt(g, now); err != nil {
		t.Fatal(err)
	}
	if j.beginRotationAt(g.Operation, now.Add(-time.Minute)) == nil {
		t.Fatal("clock rollback accepted")
	}
}
func TestRotationJournalFencesCompetingOperationsOnSameTarget(t *testing.T) {
	path := filepath.Join(testDir(t), "ops")
	now := time.Unix(1800000000, 0)
	target := [32]byte{1}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeGrant := func(op string) RotationGrant {
		g := RotationGrant{Operation: op, Target: target, NotBefore: now.Unix(), Expires: now.Add(time.Minute).Unix()}
		g.Signature = ed25519.Sign(priv, g.SigningMessage())
		return g
	}
	a := makeGrant("12345678-1234-4234-8234-123456789abc")
	b := makeGrant("12345678-1234-4234-8234-123456789abd")
	j, err := InitRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.consumeGrantAt(a, now); err != nil {
		t.Fatal(err)
	}
	if j.consumeGrantAt(b, now) == nil {
		t.Fatal("competing target operation accepted")
	}
}

func TestRotationJournalReopenFailsClosedWhenStateMissing(t *testing.T) {
	dir := testDir(t)
	path := filepath.Join(dir, "ops")
	now := time.Unix(1800000000, 0)
	target := [32]byte{1}
	pub, g := testGrant(t, target, "12345678-1234-4234-8234-123456789abc", now)
	if _, err := OpenRotationJournal(path, pub, target); err == nil {
		t.Fatal("missing journal silently created")
	}
	j, err := InitRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = InitRotationJournal(path, pub, target); err == nil {
		t.Fatal("existing journal reinitialised")
	}
	if err = j.consumeGrantAt(g, now); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenRotationJournal(path, pub, target); err == nil {
		t.Fatal("missing prior state silently recreated")
	}
}
func TestRotationIntentRechecksAfterDurableWrite(t *testing.T) {
	path := filepath.Join(testDir(t), "ops")
	now := time.Unix(1800000000, 0)
	target := [32]byte{1}
	pub, g := testGrant(t, target, "12345678-1234-4234-8234-123456789abc", now)
	j, err := InitRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.consumeGrantAt(g, now); err != nil {
		t.Fatal(err)
	}
	times := 0
	clock := func() time.Time {
		times++
		if times == 1 {
			return now
		}
		return now.Add(2 * time.Minute)
	}
	if j.beginRotationWithClock(g.Operation, clock) == nil {
		t.Fatal("success returned after grant expired during write")
	}
	restarted, err := OpenRotationJournal(path, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.beginRotationAt(g.Operation, now) == nil {
		t.Fatal("recorded irreversible fence was lost")
	}
}
