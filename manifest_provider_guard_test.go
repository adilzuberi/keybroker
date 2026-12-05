package keybroker

import (
	"strings"
	"testing"
)

func TestDedicatedManifestProviderMetadataMatchesExactSnapshot(t *testing.T) {
	expected := ManifestProviderSnapshot{ID: "manifest", Name: "Manifest", URL: "https://manifest.zuberi.cc/v1", HasAPIKey: true, Models: []string{"auto"}}
	actual := expected
	actual.Models = []string{"auto"}
	if err := VerifyManifestProviderMetadata(expected, []ManifestProviderSnapshot{actual}); err != nil {
		t.Fatal(err)
	}
}
func TestDedicatedManifestProviderRejectsDriftAndOtherProviders(t *testing.T) {
	expected := ManifestProviderSnapshot{ID: "manifest", Name: "Manifest", URL: "https://manifest.zuberi.cc/v1", HasAPIKey: true, Models: []string{"auto"}}
	fixtures := [][]ManifestProviderSnapshot{
		nil,
		{{ID: "else", Name: "Manifest", URL: expected.URL, HasAPIKey: true, Models: []string{"auto"}}},
		{{ID: "manifest", Name: "Manifest", URL: "https://else.invalid/v1", HasAPIKey: true, Models: []string{"auto"}}},
		{{ID: "manifest", Name: "Changed", URL: expected.URL, HasAPIKey: true, Models: []string{"auto"}}},
		{{ID: "manifest", Name: "Manifest", URL: expected.URL, HasAPIKey: false, Models: []string{"auto"}}},
		{{ID: "manifest", Name: "Manifest", URL: expected.URL, HasAPIKey: true, Models: []string{"different"}}},
		{expected, expected},
	}
	for _, records := range fixtures {
		if err := VerifyManifestProviderMetadata(expected, records); err == nil {
			t.Fatalf("unexpected metadata accepted")
		}
	}
}
func TestDedicatedManifestProviderRejectsUntrustedExpectedTargetAndSanitisesErrors(t *testing.T) {
	bad := ManifestProviderSnapshot{ID: "manifest", Name: "synthetic-sensitive-detail", URL: "https://else.invalid/v1", HasAPIKey: true, Models: []string{"auto"}}
	err := VerifyManifestProviderMetadata(bad, []ManifestProviderSnapshot{bad})
	if err == nil || strings.Contains(err.Error(), "synthetic-sensitive-detail") || strings.Contains(err.Error(), "else.invalid") {
		t.Fatal("wrong target or unsafe error")
	}
}
