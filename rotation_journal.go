package keybroker

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

// RotationGrant is an exact-operation authorisation, not a credential. It is
// deliberately not registered with the broker's existing same-user endpoint.
// A separately trusted human signer and a protected broker identity are needed
// before any such grant can authorise a real key operation.
type RotationGrant struct {
	Operation string
	Target    [32]byte
	NotBefore int64
	Expires   int64
	Signature []byte
}

var rotationOperationID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func (g RotationGrant) SigningMessage() []byte {
	return []byte(fmt.Sprintf("keybroker:mastra-factory:rotation-grant:v1\n%s\n%s\n%d\n%d\n", g.Operation, hex.EncodeToString(g.Target[:]), g.NotBefore, g.Expires))
}

type rotationEntry struct {
	Version        int    `json:"version"`
	Operation      string `json:"operation"`
	Target         string `json:"target"`
	Phase          string `json:"phase"`
	Expires        int64  `json:"expires"`
	NotBefore      int64  `json:"not_before"`
	CustodyReceipt string `json:"custody_receipt,omitempty"`
}

type RotationJournal struct {
	path   string
	public ed25519.PublicKey
	target [32]byte
}

// InitRotationJournal is explicit first-time provisioning. It must only be
// invoked by a separately authorised operator, never as recovery from absence.
func InitRotationJournal(path string, public ed25519.PublicKey, target [32]byte) (*RotationJournal, error) {
	return openRotationJournal(path, public, target, true)
}

// OpenRotationJournal reopens existing state only; it never creates it. File
// ownership is a same-UID boundary, not a trusted harness or human identity.
func OpenRotationJournal(path string, public ed25519.PublicKey, target [32]byte) (*RotationJournal, error) {
	return openRotationJournal(path, public, target, false)
}
func openRotationJournal(path string, public ed25519.PublicKey, target [32]byte, initialise bool) (*RotationJournal, error) {
	if len(public) != ed25519.PublicKeySize || target == ([32]byte{}) {
		return nil, errors.New("trusted configuration rejected")
	}
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("journal path rejected")
	}
	if err := protectedDirectory(filepath.Dir(path)); err != nil {
		return nil, errors.New("journal directory rejected")
	}
	flags := syscall.O_RDWR | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	if initialise {
		flags |= syscall.O_CREAT | syscall.O_EXCL
	}
	fd, err := syscall.Open(path, flags, 0600)
	if err != nil {
		return nil, errors.New("journal open rejected")
	}
	f := os.NewFile(uintptr(fd), "rotation journal")
	defer f.Close()
	if err := validateRotationFile(path, f); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, errors.New("journal sync failed")
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, errors.New("journal directory sync failed")
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return nil, errors.New("journal directory sync failed")
	}
	return &RotationJournal{path: path, public: append(ed25519.PublicKey(nil), public...), target: target}, nil
}

func validateRotationFile(path string, f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return errors.New("journal identity rejected")
	}
	attr, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || int(attr.Uid) != os.Geteuid() || attr.Nlink != 1 {
		return errors.New("journal identity rejected")
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(st, current) {
		return errors.New("journal identity rejected")
	}
	return nil
}

// ConsumeGrant atomically records use before any rotation can be attempted.
// It does not itself authorise or perform network operations. Callers must
// separately audit, validate target/custody and guard Factory concurrency.
func (j *RotationJournal) ConsumeGrant(g RotationGrant) error {
	return j.consumeGrantAt(g, time.Now())
}

// The clock argument is test-only; the registered operation must use the
// broker clock and never accept a timestamp or signer from a client request.
func (j *RotationJournal) consumeGrantAt(g RotationGrant, now time.Time) error {
	if j == nil || !rotationOperationID.MatchString(g.Operation) || g.Target != j.target || g.NotBefore < 0 || g.Expires <= g.NotBefore || g.Expires-g.NotBefore > 300 || now.Unix() < g.NotBefore || now.Unix() >= g.Expires || !ed25519.Verify(j.public, g.SigningMessage(), g.Signature) {
		return errors.New("grant rejected")
	}
	return j.record(g.Operation, j.target, "grant-consumed", g.NotBefore, g.Expires, now, nil, "")
}

// BeginRotation writes and syncs the irreversible intent exactly once. An
// unknown outcome after this call must never be treated as permission to call
// rotation again; it requires separately implemented trusted reconciliation.
func (j *RotationJournal) BeginRotation(operation string) error {
	return j.beginRotationWithClock(operation, time.Now)
}

func (j *RotationJournal) beginRotationAt(operation string, now time.Time) error {
	return j.beginRotationWithClock(operation, func() time.Time { return now })
}
func (j *RotationJournal) beginRotationWithClock(operation string, clock func() time.Time) error {
	if j == nil || !rotationOperationID.MatchString(operation) || clock == nil {
		return errors.New("operation rejected")
	}
	return j.record(operation, j.target, "rotation-intent", 0, 0, clock(), clock, "")
}

func (j *RotationJournal) confirmCustody(operation string, receipt [32]byte) error {
	if j == nil || !rotationOperationID.MatchString(operation) || receipt == ([32]byte{}) {
		return errors.New("custody acknowledgement rejected")
	}
	return j.record(operation, j.target, "custody-confirmed", 0, 0, time.Now(), nil, hex.EncodeToString(receipt[:]))
}

func validCustodyHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	data, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(data) == value && value != hex.EncodeToString(make([]byte, 32))
}

func (j *RotationJournal) record(operation string, target [32]byte, next string, notBefore, expires int64, now time.Time, afterSync func() time.Time, custodyReceipt string) error {
	if err := protectedDirectory(filepath.Dir(j.path)); err != nil {
		return errors.New("journal directory rejected")
	}
	fd, err := syscall.Open(j.path, syscall.O_RDWR|syscall.O_APPEND|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("journal unavailable")
	}
	f := os.NewFile(uintptr(fd), "rotation journal")
	defer f.Close()
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("journal busy")
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	if err := validateRotationFile(j.path, f); err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil || info.Size() > 1<<20 {
		return errors.New("journal size rejected")
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return errors.New("journal unavailable")
	}
	reader := bufio.NewReader(f)
	states := map[string]rotationEntry{}
	for {
		line, e := reader.ReadBytes('\n')
		if e == io.EOF && len(line) == 0 {
			break
		}
		if e != nil || len(line) > 1024 {
			return errors.New("journal corrupt")
		}
		var entry rotationEntry
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if dec.Decode(&entry) != nil || entry.Version != 1 || !rotationOperationID.MatchString(entry.Operation) || len(entry.Target) != 64 || entry.NotBefore < 0 || entry.Expires <= entry.NotBefore || entry.Expires-entry.NotBefore > 300 {
			return errors.New("journal corrupt")
		}
		if _, err := hex.DecodeString(entry.Target); err != nil {
			return errors.New("journal corrupt")
		}
		var extra any
		if dec.Decode(&extra) != io.EOF {
			return errors.New("journal corrupt")
		}
		prev, exists := states[entry.Operation]
		switch entry.Phase {
		case "grant-consumed":
			if exists || entry.CustodyReceipt != "" {
				return errors.New("journal corrupt")
			}
		case "rotation-intent", "custody-confirmed":
			priorPhase := "grant-consumed"
			if entry.Phase == "custody-confirmed" {
				priorPhase = "rotation-intent"
				if !validCustodyHash(entry.CustodyReceipt) {
					return errors.New("journal corrupt")
				}
			} else if entry.CustodyReceipt != "" {
				return errors.New("journal corrupt")
			}
			if !exists || prev.Phase != priorPhase || prev.Target != entry.Target || prev.Expires != entry.Expires || prev.NotBefore != entry.NotBefore {
				return errors.New("journal corrupt")
			}
		default:
			return errors.New("journal corrupt")
		}
		states[entry.Operation] = entry
	}
	prev, exists := states[operation]
	targetHex := hex.EncodeToString(target[:])
	if next == "grant-consumed" {
		if exists {
			return errors.New("grant already used")
		}
		for _, ongoing := range states {
			if ongoing.Target == targetHex {
				return errors.New("target operation pending")
			}
		}
	} else if next == "rotation-intent" {
		if !exists || prev.Phase != "grant-consumed" || prev.Target != targetHex || (now.Unix() < prev.NotBefore || now.Unix() >= prev.Expires) {
			return errors.New("rotation intent rejected")
		}
		notBefore = prev.NotBefore
		expires = prev.Expires
	} else if next == "custody-confirmed" {
		if !exists || prev.Phase != "rotation-intent" || prev.Target != targetHex || !validCustodyHash(custodyReceipt) {
			return errors.New("custody acknowledgement rejected")
		}
		notBefore = prev.NotBefore
		expires = prev.Expires
	} else {
		return errors.New("transition rejected")
	}
	entry := rotationEntry{Version: 1, Operation: operation, Target: targetHex, Phase: next,
		NotBefore: notBefore, Expires: expires, CustodyReceipt: custodyReceipt}
	data, err := json.Marshal(entry)
	if err != nil {
		return errors.New("journal encode failed")
	}
	data = append(data, '\n')
	n, err := f.Write(data)
	if err != nil || n != len(data) {
		return errors.New("journal write failed")
	}
	if err = f.Sync(); err != nil {
		return errors.New("journal sync failed")
	}
	if err := validateRotationFile(j.path, f); err != nil {
		return errors.New("journal path changed after sync")
	}
	// The synced intent remains a fence even when the grant expires during I/O.
	// A real adapter must recheck its own trusted clock immediately before use.
	if next == "rotation-intent" {
		if afterSync == nil {
			return errors.New("approval window unavailable")
		}
		checked := afterSync().Unix()
		if checked < notBefore || checked >= expires {
			return errors.New("approval window expired after intent")
		}
	}
	return nil
}
