package keybroker

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

var errMastraCustody = errors.New("Mastra custody could not be verified")

type mastraCustodyReceipt struct {
	Recipient string
	Operation string
	SealHash  [32]byte
}

// This local receiver relies on a separately provisioned service identity,
// protected directory and wrapping key. It is not a public broker capability.
type mastraFileCustody struct {
	path   string
	cipher cipher.AEAD
}

func newMastraFileCustody(path string, key [32]byte) (*mastraFileCustody, error) {
	if !filepath.IsAbs(path) || path != filepath.Clean(path) || key == ([32]byte{}) || protectedDirectory(path) != nil {
		return nil, errMastraCustody
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, errMastraCustody
	}
	seal, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errMastraCustody
	}
	return &mastraFileCustody{path: path, cipher: seal}, nil
}

func (s *mastraFileCustody) open(ctx context.Context, recipient string) (*os.Root, *os.File, error) {
	if ctx.Err() != nil || recipient != mastraRecipient || protectedDirectory(s.path) != nil {
		return nil, nil, errMastraCustody
	}
	root, err := os.OpenRoot(s.path)
	if err != nil {
		return nil, nil, errMastraCustody
	}
	dir, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, nil, errMastraCustody
	}
	if !s.matchesDirectory(dir) {
		dir.Close()
		root.Close()
		return nil, nil, errMastraCustody
	}
	return root, dir, nil
}

func (s *mastraFileCustody) matchesDirectory(dir *os.File) bool {
	opened, openedErr := dir.Stat()
	current, currentErr := os.Lstat(s.path)
	return openedErr == nil && currentErr == nil && os.SameFile(opened, current) && protectedDirectory(s.path) == nil
}

func (s *mastraFileCustody) checkRecipient(ctx context.Context, recipient string) error {
	root, dir, err := s.open(ctx, recipient)
	if err != nil {
		return err
	}
	defer root.Close()
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return errMastraCustody
	}
	return nil
}

func mastraCustodyBinding(recipient, operation string) []byte {
	return []byte("mastra:manifest-custody:v1\n" + recipient + "\n" + operation + "\n")
}

func (s *mastraFileCustody) stageKey(ctx context.Context, recipient, operation, key string) (mastraCustodyReceipt, error) {
	if !rotationOperationID.MatchString(operation) || !mastraCredentialFormat.MatchString(key) {
		return mastraCustodyReceipt{}, errMastraCustody
	}
	root, dir, err := s.open(ctx, recipient)
	if err != nil {
		return mastraCustodyReceipt{}, err
	}
	defer root.Close()
	defer dir.Close()
	nonce := make([]byte, s.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return mastraCustodyReceipt{}, errMastraCustody
	}
	plaintext := []byte(key)
	defer clear(plaintext)
	packet := s.cipher.Seal(nonce, nonce, plaintext, mastraCustodyBinding(recipient, operation))
	// A crash can leave an incomplete ciphertext. An incomplete record fails
	// authentication and remains fenced for operator reconciliation.
	file, err := root.OpenFile(operation+".sealed", os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return mastraCustodyReceipt{}, errMastraCustody
	}
	n, writeErr := file.Write(packet)
	syncErr := file.Sync()
	closeErr := file.Close()
	if n != len(packet) || writeErr != nil || syncErr != nil || closeErr != nil || dir.Sync() != nil || !s.matchesDirectory(dir) {
		return mastraCustodyReceipt{}, errMastraCustody
	}
	return mastraCustodyReceipt{Recipient: recipient, Operation: operation, SealHash: sha256.Sum256(packet)}, nil
}

func (s *mastraFileCustody) verifyReceipt(ctx context.Context, receipt mastraCustodyReceipt, key string) error {
	if !rotationOperationID.MatchString(receipt.Operation) || !mastraCredentialFormat.MatchString(key) {
		return errMastraCustody
	}
	root, dir, err := s.open(ctx, receipt.Recipient)
	if err != nil {
		return err
	}
	defer root.Close()
	defer dir.Close()
	file, err := root.OpenFile(receipt.Operation+".sealed", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errMastraCustody
	}
	defer file.Close()
	info, err := file.Stat()
	size := s.cipher.NonceSize() + len(key) + s.cipher.Overhead()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != int64(size) {
		return errMastraCustody
	}
	identity, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(identity.Uid) != os.Geteuid() || identity.Nlink != 1 {
		return errMastraCustody
	}
	packet, err := io.ReadAll(io.LimitReader(file, int64(size+1)))
	if err != nil || len(packet) != size || sha256.Sum256(packet) != receipt.SealHash {
		return errMastraCustody
	}
	nonceSize := s.cipher.NonceSize()
	actual, err := s.cipher.Open(nil, packet[:nonceSize], packet[nonceSize:], mastraCustodyBinding(receipt.Recipient, receipt.Operation))
	defer clear(actual)
	if err != nil || subtle.ConstantTimeCompare(actual, []byte(key)) != 1 || ctx.Err() != nil {
		return errMastraCustody
	}
	stored, err := root.Lstat(receipt.Operation + ".sealed")
	if err != nil || !os.SameFile(info, stored) || stored.Mode() != info.Mode() || stored.Size() != info.Size() ||
		!s.matchesDirectory(dir) {
		return errMastraCustody
	}
	return nil
}
