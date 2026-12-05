//go:build linux

package tapesread

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const credentialDir = "/run/credentials/keybroker-50ft.service"
const credentialName = "tapes-token"

// SystemdCredential is an unregistered candidate. The fixed path must be
// provided by a reviewed systemd LoadCredential setup running under a dedicated
// broker UID. This type provisions nothing and never logs or returns a token to
// a model. Each call obtains a fresh copy; Upstream zeros it after use.
type SystemdCredential struct{}

func (SystemdCredential) Token(ctx context.Context) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	// These root-owned ancestors must not be replaceable by the service user.
	for _, dir := range []string{"/run", "/run/credentials"} {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
			return nil, ErrUnavailable
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return nil, ErrUnavailable
		}
	}
	return readCredential(credentialDir, credentialName, uint32(os.Geteuid()))
}

// The path parameter is private and is used only by tests. Production uses a
// fixed systemd credential path and verifies the root-controlled ancestors.
func readCredential(dir, name string, owner uint32) ([]byte, error) {
	if owner == 0 || name != credentialName || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, ErrUnavailable
	}
	d, err := os.Lstat(dir)
	if err != nil || !d.IsDir() || d.Mode()&os.ModeSymlink != 0 || d.Mode().Perm()&0077 != 0 {
		return nil, ErrUnavailable
	}
	ds, ok := d.Sys().(*syscall.Stat_t)
	if !ok || ds.Uid != owner {
		return nil, ErrUnavailable
	}
	fd, err := syscall.Open(filepath.Join(dir, name), syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrUnavailable
	}
	f := os.NewFile(uintptr(fd), "50ft-credential")
	if f == nil {
		syscall.Close(fd)
		return nil, ErrUnavailable
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 || info.Size() < 16 || info.Size() > 4096 {
		return nil, ErrUnavailable
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != owner || st.Nlink != 1 {
		return nil, ErrUnavailable
	}
	token, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(token) < 16 || len(token) > 4096 || !bearerForm.Match(token) {
		for i := range token {
			token[i] = 0
		}
		return nil, errors.New("50FT credential unavailable")
	}
	return token, nil
}
