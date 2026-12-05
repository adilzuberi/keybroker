//go:build linux

package hostidentity

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDockerPolicyFormat(t *testing.T) {
	valid := "/system.slice/docker-" + strings.Repeat("a", 64) + ".scope"
	for _, value := range []string{"", "/", valid + "/child", strings.Replace(valid, "docker-", "docker-X", 1), "/system.slice/docker-*.scope"} {
		if dockerScope.MatchString(value) {
			t.Fatalf("accepted invalid policy %q", value)
		}
	}
	if !dockerScope.MatchString(valid) {
		t.Fatal("rejected valid pinned Docker scope")
	}
}

func TestRealKernelPeerRejectsUnmatchedScope(t *testing.T) {
	dir := t.TempDir()
	listener, err := net.Listen("unix", filepath.Join(dir, "identity.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			ch <- c
		}
	}()
	client, err := net.Dial("unix", filepath.Join(dir, "identity.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-ch
	defer server.Close()
	policy := Policy{UID: uint32(os.Getuid()), Cgroup: "/system.slice/docker-" + strings.Repeat("a", 64) + ".scope"}
	if _, err := Authenticate(server, policy); err == nil {
		t.Fatal("wrong cgroup accepted")
	}
	if _, err := Authenticate(server, Policy{UID: 0, Cgroup: policy.Cgroup}); err == nil {
		t.Fatal("root identity accepted")
	}
}

func TestCurrentProcSnapshot(t *testing.T) {
	if _, err := processSnapshot(os.Getpid()); err != nil {
		t.Fatalf("current process snapshot: %v", err)
	}
}
