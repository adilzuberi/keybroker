// Package tapesread is an unregistered policy and transport candidate. It has
// no production identity, credential custody, or Keybroker capability.
package tapesread

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"
)

var ErrDenied = errors.New("50FT read denied")
var ErrUnavailable = errors.New("50FT read unavailable")

// Grant must be obtained by a trusted, authenticated transport, never from
// request JSON. The policy requires a fresh check before and after a read.
type Grant struct {
	ID        string
	Principal string
	Project   string
	Owner     string
	Session   string
	Operation string
	ExpiresAt time.Time
	Active    bool
}
type Authoriser interface {
	Current(context.Context) (Grant, error)
}
type Audit interface {
	Record(context.Context, string, string, string) error
}
type Backend interface {
	Read(context.Context, string, map[string]any) ([]byte, error)
}

type Reader struct {
	Auth     Authoriser
	Audit    Audit
	Backend  Backend
	Now      func() time.Time
	Timeout  time.Duration
	MaxBytes int
	Project  string
	Owner    string
	Session  string
}

// Read accepts named read operations only. Values are intentionally bounded;
// the backend must also enforce the fixed upstream and server path controls.
func (r Reader) Read(ctx context.Context, operation string, input map[string]any) (output []byte, resultErr error) {
	if r.Auth == nil || r.Audit == nil || r.Backend == nil || r.Now == nil || r.Project == "" || r.Owner == "" || r.Session == "" || r.Timeout <= 0 || r.Timeout > 30*time.Second || r.MaxBytes < 1 || r.MaxBytes > 1024*1024 {
		return nil, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	allowed := map[string]map[string]string{
		"session_bootstrap": {"lite": "bool"},
		"read_note":         {"path": "string"}, "read": {"id": "string"},
		"list": {"path": "string"}, "list_folder": {"path": "string"},
		"search": {"query": "string", "scope": "string"}, "query": {"text": "string", "limit": "limit"},
	}
	fields, ok := allowed[operation]
	auditOperation := operation
	if !ok {
		auditOperation = "unknown"
	}
	if err := r.Audit.Record(ctx, "unverified", auditOperation, "attempt"); err != nil {
		return nil, ErrUnavailable
	}
	principal := "unverified"
	defer func() {
		event := "success"
		if resultErr != nil {
			event = "denied_or_failed"
		}
		if err := r.Audit.Record(ctx, principal, auditOperation, event); err != nil {
			output = nil
			resultErr = ErrUnavailable
		}
	}()
	if !ok || len(input) > len(fields) {
		return nil, ErrDenied
	}
	required := map[string]string{"read_note": "path", "read": "id", "list_folder": "path", "search": "query"}
	if key := required[operation]; key != "" {
		if value, ok := input[key].(string); !ok || value == "" {
			return nil, ErrDenied
		}
	}
	copyInput := make(map[string]any, len(input))
	for k, v := range input {
		switch fields[k] {
		case "string":
			if s, ok := v.(string); !ok || len(s) > 1024 {
				return nil, ErrDenied
			}
		case "bool":
			if _, ok := v.(bool); !ok {
				return nil, ErrDenied
			}
		case "limit":
			var n int64
			switch value := v.(type) {
			case int:
				n = int64(value)
			case float64:
				if math.IsNaN(value) || math.IsInf(value, 0) || value != math.Trunc(value) || value < 1 || value > 20 {
					return nil, ErrDenied
				}
				n = int64(value)
			case json.Number:
				var err error
				n, err = strconv.ParseInt(string(value), 10, 64)
				if err != nil {
					return nil, ErrDenied
				}
			default:
				return nil, ErrDenied
			}
			if n < 1 || n > 20 {
				return nil, ErrDenied
			}
			v = int(n)
		default:
			return nil, ErrDenied
		}
		copyInput[k] = v
	}
	first, err := r.Auth.Current(ctx)
	if err != nil || !first.Active || first.ID == "" || first.Principal == "" || len(first.Principal) > 128 || first.Project != r.Project || first.Owner != r.Owner || first.Session != r.Session || first.Operation != operation || !first.ExpiresAt.After(r.Now()) {
		return nil, ErrDenied
	}
	principal = first.Principal
	out, err := r.Backend.Read(ctx, operation, copyInput)
	if err != nil || ctx.Err() != nil || len(out) > r.MaxBytes {
		return nil, ErrUnavailable
	}
	second, err := r.Auth.Current(ctx)
	if err != nil || !second.Active || second.ID != first.ID || second.Principal != first.Principal || second.Project != r.Project || second.Owner != r.Owner || second.Session != r.Session || second.Operation != operation || !second.ExpiresAt.After(r.Now()) {
		return nil, ErrDenied
	}
	return append([]byte(nil), out...), nil
}

func (g Grant) String() string { return fmt.Sprintf("Grant{active:%t}", g.Active) }
