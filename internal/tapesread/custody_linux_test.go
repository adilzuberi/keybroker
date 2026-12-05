//go:build linux

package tapesread

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProtectedCredentialFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("must run with non-root test identity")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, credentialName)
	if err := os.WriteFile(path, []byte("synthetic-credential-value"), 0400); err != nil {
		t.Fatal(err)
	}
	token, err := readCredential(dir, credentialName, uint32(os.Geteuid()))
	if err != nil || string(token) != "synthetic-credential-value" {
		d, _ := os.Stat(dir)
		f, _ := os.Stat(path)
		t.Fatalf("valid protected fixture rejected: directory mode=%v file mode=%v error=%v", d.Mode().Perm(), f.Mode().Perm(), err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredential(dir, credentialName, uint32(os.Geteuid())); err == nil {
		t.Fatal("public credential accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", path); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredential(dir, credentialName, uint32(os.Geteuid())); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("synthetic-credential-value"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredential(dir, credentialName, uint32(os.Geteuid())); err == nil {
		t.Fatal("hard-linked credential accepted")
	}
	if err := os.Remove(filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredential(dir, credentialName, uint32(os.Geteuid())); err == nil {
		t.Fatal("removed credential still available")
	}
}
