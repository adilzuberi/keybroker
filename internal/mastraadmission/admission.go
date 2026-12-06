// Package mastraadmission is an offline fixture for a possible future release
// admission boundary. It is not registered, installed or invoked by Keybroker.
// A positive result is not action approval or authority to access credentials.
package mastraadmission

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"
)

const (
	brokerRevision = "01306eee08fddc8184bbf2b0533ab324bffaf270"
	nativeRevision = "23ed80cbe0e07396a167e3788610a7fe94002fb3"
	action         = "manifest.mastra.rotate"
	sourceDomain   = "keybroker-mastra-source-review-v1\x00"
	releaseDomain  = "keybroker-mastra-release-review-v1\x00"
	maxLifetime    = 24 * time.Hour
)

var (
	refused  = errors.New("synthetic admission refused")
	uuid     = regexp.MustCompile(`^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$`)
	hash     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	workload = regexp.MustCompile(`^spiffe://[a-z0-9.-]+/[a-z0-9/-]{1,160}$`)
)

type Manifest struct {
	Version        int    `json:"version"`
	Tenant         string `json:"tenant"`
	Harness        string `json:"harness"`
	Workload       string `json:"workload"`
	Action         string `json:"action"`
	BrokerRevision string `json:"brokerRevision"`
	NativeRevision string `json:"nativeRevision"`
	ArtifactSHA256 string `json:"artifactSha256"`
	IssuedAt       int64  `json:"issuedAt"`
	ExpiresAt      int64  `json:"expiresAt"`
}

// FixturePins must come from a separately trusted policy, never a request.
// There is deliberately no production loader or public admission endpoint.
type FixturePins struct {
	Tenant, Harness, Workload string
	ArtifactSHA256            string
	SourceKey, ReleaseKey     ed25519.PublicKey
}

// InspectFixture validates exact canonical bytes and two independent attestations.
// It performs no installation, operation approval, secret read or activation.
func InspectFixture(raw, sourceSignature, releaseSignature, artifact []byte, pins FixturePins, now time.Time) (string, error) {
	if len(raw) == 0 || len(raw) > 4096 || len(pins.SourceKey) != ed25519.PublicKeySize ||
		len(pins.ReleaseKey) != ed25519.PublicKeySize || bytes.Equal(pins.SourceKey, pins.ReleaseKey) ||
		len(sourceSignature) != ed25519.SignatureSize || len(releaseSignature) != ed25519.SignatureSize {
		return "", refused
	}
	if len(artifact) == 0 || len(artifact) > 64<<20 {
		return "", refused
	}
	actualArtifact := sha256.Sum256(artifact)
	if hex.EncodeToString(actualArtifact[:]) != pins.ArtifactSHA256 {
		return "", refused
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&m) != nil || dec.Decode(new(any)) != io.EOF {
		return "", refused
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(raw, canonical) {
		return "", refused
	}
	if m.Version != 1 || !uuid.MatchString(pins.Tenant) || !uuid.MatchString(pins.Harness) ||
		!workload.MatchString(pins.Workload) || !hash.MatchString(pins.ArtifactSHA256) ||
		m.Tenant != pins.Tenant || m.Harness != pins.Harness || m.Workload != pins.Workload ||
		m.Action != action || m.BrokerRevision != brokerRevision || m.NativeRevision != nativeRevision ||
		m.ArtifactSHA256 != pins.ArtifactSHA256 || m.IssuedAt <= 0 || m.ExpiresAt <= m.IssuedAt ||
		m.ExpiresAt-m.IssuedAt > int64(maxLifetime/time.Second) || now.Unix() < m.IssuedAt || now.Unix() >= m.ExpiresAt {
		return "", refused
	}
	if !ed25519.Verify(pins.SourceKey, append([]byte(sourceDomain), raw...), sourceSignature) ||
		!ed25519.Verify(pins.ReleaseKey, append([]byte(releaseDomain), raw...), releaseSignature) {
		return "", refused
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}
