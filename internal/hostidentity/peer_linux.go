//go:build linux

// Package hostidentity is an unregistered Linux identity experiment. It does
// not authenticate an application user or session and is not a live service.
package hostidentity

import (
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

var ErrDenied = errors.New("peer identity denied")
var dockerScope = regexp.MustCompile(`^/system\.slice/docker-[a-f0-9]{64}\.scope$`)

// Policy must come from a root-owned, verified source controlled by the
// operator. This package does not load or attest that policy. Cgroup is the
// exact currently accepted Docker scope, not a prefix or caller-supplied path.
type Policy struct {
	UID    uint32
	Cgroup string
}
type Peer struct {
	UID        uint32
	PID        int32
	StartTicks uint64
}

// Authenticate requires a host-PID-namespace listener and kernel peer
// credentials. It validates one connection, not every future user of a socket
// descriptor; passing a connected descriptor is a separate risk.
func Authenticate(c net.Conn, policy Policy) (Peer, error) {
	if policy.UID == 0 || !dockerScope.MatchString(policy.Cgroup) {
		return Peer{}, ErrDenied
	}
	u, ok := c.(*net.UnixConn)
	if !ok {
		return Peer{}, ErrDenied
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return Peer{}, ErrDenied
	}
	var creds *syscall.Ucred
	var credErr error
	if err = raw.Control(func(fd uintptr) {
		creds, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || credErr != nil || creds == nil || creds.Pid <= 0 || creds.Uid != policy.UID {
		return Peer{}, ErrDenied
	}
	pid := int(creds.Pid)
	a, err := processSnapshot(pid)
	if err != nil {
		return Peer{}, ErrDenied
	}
	b, err := processSnapshot(pid)
	if err != nil || a != b || a.group != policy.Cgroup {
		return Peer{}, ErrDenied
	}
	return Peer{UID: creds.Uid, PID: creds.Pid, StartTicks: a.start}, nil
}

type snapshot struct {
	start uint64
	group string
}

func processSnapshot(pid int) (snapshot, error) {
	if pid <= 0 {
		return snapshot{}, ErrDenied
	}
	base := fmt.Sprintf("/proc/%d/", pid)
	stat, err := os.ReadFile(base + "stat")
	if err != nil || len(stat) > 8192 {
		return snapshot{}, ErrDenied
	}
	idx := strings.LastIndexByte(string(stat), ')')
	if idx < 0 {
		return snapshot{}, ErrDenied
	}
	fields := strings.Fields(string(stat[idx+1:]))
	if len(fields) <= 19 {
		return snapshot{}, ErrDenied
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 {
		return snapshot{}, ErrDenied
	}
	group, err := os.ReadFile(base + "cgroup")
	if err != nil || len(group) > 8192 {
		return snapshot{}, ErrDenied
	}
	parts := strings.Split(strings.TrimSpace(string(group)), "\n")
	if len(parts) != 1 || !strings.HasPrefix(parts[0], "0::") {
		return snapshot{}, ErrDenied
	}
	return snapshot{start: start, group: strings.TrimPrefix(parts[0], "0::")}, nil
}
