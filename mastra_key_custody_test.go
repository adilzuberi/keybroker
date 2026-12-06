package keybroker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMastraCustodySealsAndConfirmsExactRecipientAndKey(t *testing.T) {
	dir := testDir(t)
	var wrap [32]byte
	if _, err := rand.Read(wrap[:]); err != nil {
		t.Fatal(err)
	}
	custody, err := newMastraFileCustody(dir, wrap)
	if err != nil {
		t.Fatal(err)
	}
	const operation = "12345678-1234-4234-8234-123456789abc"
	key := "mnfst_" + strings.Repeat("x", 43)
	otherKey := "mnfst_" + strings.Repeat("y", 43)
	ctx := context.Background()
	if err := custody.checkRecipient(ctx, mastraRecipient); err != nil {
		t.Fatal(err)
	}
	receipt, err := custody.stageKey(ctx, mastraRecipient, operation, key)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, operation+".sealed")
	disk, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(disk, []byte(key)) {
		t.Fatal("credential was written in clear text")
	}
	reopened, err := newMastraFileCustody(dir, wrap)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.verifyReceipt(ctx, receipt, key); err != nil {
		t.Fatal(err)
	}
	if reopened.verifyReceipt(ctx, receipt, otherKey) == nil {
		t.Fatal("mismatched credential accepted")
	}
	forged := receipt
	forged.Operation = "12345678-1234-4234-8234-123456789abd"
	if reopened.verifyReceipt(ctx, forged, key) == nil {
		t.Fatal("mismatched operation accepted")
	}
	forged = receipt
	forged.Recipient = "ai2/mastra-research"
	if reopened.verifyReceipt(ctx, forged, key) == nil {
		t.Fatal("mismatched recipient accepted")
	}
	if _, err := reopened.stageKey(ctx, mastraRecipient, operation, otherKey); err == nil {
		t.Fatal("sealed operation was overwritten")
	}
	if err := reopened.verifyReceipt(ctx, receipt, key); err != nil {
		t.Fatal(err)
	}
	disk[len(disk)-1] ^= 0xff
	if err := os.WriteFile(filename, disk, 0600); err != nil {
		t.Fatal(err)
	}
	if reopened.verifyReceipt(ctx, receipt, key) == nil {
		t.Fatal("tampered custody record accepted")
	}
}

func TestMastraCustodyWireVector(t *testing.T) {
	dir := testDir(t)
	var wrap [32]byte
	for index := range wrap {
		wrap[index] = byte(index)
	}
	custody, err := newMastraFileCustody(dir, wrap)
	if err != nil {
		t.Fatal(err)
	}
	// Shared synthetic format vector. The real writer always uses a random nonce.
	const vector = "a0a1a2a3a4a5a6a7a8a9aaab8b761a5e31947ac71a1dffab7f02b8a608d42168eacf3a14e4765efe07d30d79aa0e3f87d75a2b4527e47cb07102fb813ff908f41710b18a78c9e37354216b171e"
	packet, err := hex.DecodeString(vector)
	if err != nil {
		t.Fatal(err)
	}
	const operation = "12345678-1234-4234-8234-123456789abc"
	if err := os.WriteFile(filepath.Join(dir, operation+".sealed"), packet, 0600); err != nil {
		t.Fatal(err)
	}
	receipt := mastraCustodyReceipt{Recipient: mastraRecipient, Operation: operation, SealHash: sha256.Sum256(packet)}
	if err := custody.verifyReceipt(context.Background(), receipt, "mnfst_"+strings.Repeat("x", 43)); err != nil {
		t.Fatal(err)
	}
}
