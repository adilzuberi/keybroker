// Package tapesread is an unregistered policy candidate. It has no production
// identity, network transport, credential access, or Keybroker capability.
package tapesread

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var ErrDenied = errors.New("50FT read denied")
var ErrUnavailable = errors.New("50FT read unavailable")

// Grant must be obtained by a trusted, authenticated transport, never from
// request JSON. The policy requires a fresh check before and after a read.
type Grant struct {
	ID        string
	Principal string
	ExpiresAt time.Time
	Active    bool
}
type Authoriser interface {
	Current(context.Context) (Grant, error)
}
type Audit interface {
	Record(context.Context, string, string) error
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
}

// Read accepts named read operations only. Values are intentionally bounded;
// the backend must also enforce the fixed upstream and server path controls.
func (r Reader) Read(ctx context.Context, operation string, input map[string]any) ([]byte, error) {
	if r.Auth == nil || r.Audit == nil || r.Backend == nil || r.Now == nil || r.Timeout <= 0 || r.Timeout > 30*time.Second || r.MaxBytes < 1 || r.MaxBytes > 1024*1024 {
		return nil, ErrUnavailable
	}
	allowed := map[string]map[string]string{
		"session_bootstrap": {"lite": "bool"},
		"read_note":         {"path": "string"}, "read": {"id": "string"},
		"list": {"path": "string"}, "list_folder": {"path": "string"},
		"search": {"query": "string", "scope": "string"}, "query": {"text": "string", "limit": "limit"},
	}
	fields, ok := allowed[operation]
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
			if n, ok := v.(int); !ok || n < 1 || n > 20 {
				return nil, ErrDenied
			}
		default:
			return nil, ErrDenied
		}
		copyInput[k] = v
	}
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	first, err := r.Auth.Current(ctx)
	if err != nil || !first.Active || first.ID == "" || first.Principal == "" || !first.ExpiresAt.After(r.Now()) {
		return nil, ErrDenied
	}
	if err := r.Audit.Record(ctx, first.Principal, operation); err != nil {
		return nil, ErrUnavailable
	}
	out, err := r.Backend.Read(ctx, operation, copyInput)
	if err != nil || ctx.Err() != nil || len(out) > r.MaxBytes {
		return nil, ErrUnavailable
	}
	second, err := r.Auth.Current(ctx)
	if err != nil || !second.Active || second.ID != first.ID || second.Principal != first.Principal || !second.ExpiresAt.After(r.Now()) {
		return nil, ErrDenied
	}
	return append([]byte(nil), out...), nil
}

func (g Grant) String() string { return fmt.Sprintf("Grant{active:%t}", g.Active) }
