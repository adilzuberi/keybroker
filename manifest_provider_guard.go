package keybroker

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ManifestProviderSnapshot holds only the redacted fields returned by Factory
// 0.28.0. It must not be used to pass a credential to or from a model.
type ManifestProviderSnapshot struct {
	ID        string
	Name      string
	URL       string
	HasAPIKey bool
	Models    []string
}

// VerifyManifestProviderMetadata is a pure, unregistered precondition check.
// Expected metadata MUST be read from independently trusted configuration,
// never from a model request. The Factory list response does not itself attest
// tenant identity. A successful comparison does not lock the provider or make
// a later wholesale upsert safe: a separate service-side concurrency boundary,
// trusted tenant authentication, and secure custody are mandatory.
func VerifyManifestProviderMetadata(expected ManifestProviderSnapshot, observed []ManifestProviderSnapshot) error {
	invalid := errors.New("dedicated provider metadata rejected")
	if !validManifestSnapshot(expected) || len(observed) > 100 {
		return invalid
	}
	var found *ManifestProviderSnapshot
	for i := range observed {
		if observed[i].ID != "manifest" {
			continue
		}
		if found != nil {
			return invalid
		}
		found = &observed[i]
	}
	if found == nil || !validManifestSnapshot(*found) || found.Name != expected.Name || found.URL != expected.URL || len(found.Models) != len(expected.Models) {
		return invalid
	}
	for i := range expected.Models {
		if found.Models[i] != expected.Models[i] {
			return invalid
		}
	}
	return nil
}

func validManifestSnapshot(value ManifestProviderSnapshot) bool {
	if value.ID != "manifest" || value.URL != "https://manifest.zuberi.cc/v1" || !value.HasAPIKey || !safeMetadataText(value.Name, 160) || len(value.Models) < 1 || len(value.Models) > 64 {
		return false
	}
	for _, model := range value.Models {
		if !safeMetadataText(model, 256) {
			return false
		}
	}
	return true
}

func safeMetadataText(value string, max int) bool {
	if len(value) == 0 || len(value) > max || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
