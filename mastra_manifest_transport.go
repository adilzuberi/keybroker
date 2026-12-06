package keybroker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"time"
)

const (
	mastraManifestHost        = "manifest.zuberi.cc"
	mastraManifestAuthority   = mastraManifestHost + ":443"
	mastraManifestPrivateAddr = "127.0.0.1:18443"
)

type mastraManifestPrivateTransport struct {
	http *http.Transport
}

// Keep the signed public origin as the HTTP authority and TLS server name.
// The connection can only reach the independently provisioned local listener.
// A caller still needs the native Manifest session and signed operation grant.
func newMastraManifestPrivateTransport(rootPEM, clientPEM, clientKeyPEM []byte) (*mastraManifestPrivateTransport, error) {
	root, rest := pem.Decode(rootPEM)
	if root == nil || root.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errManifestOperation
	}
	ca, err := x509.ParseCertificate(root.Bytes)
	if err != nil || !ca.IsCA {
		return nil, errManifestOperation
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	client, err := tls.X509KeyPair(clientPEM, clientKeyPEM)
	if err != nil {
		return nil, errManifestOperation
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	return &mastraManifestPrivateTransport{http: &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != mastraManifestAuthority {
				return nil, errManifestOperation
			}
			return dialer.DialContext(ctx, "tcp4", mastraManifestPrivateAddr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			ServerName:   mastraManifestHost,
			RootCAs:      roots,
			Certificates: []tls.Certificate{client},
		},
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    4 * time.Second,
		ResponseHeaderTimeout:  7 * time.Second,
		IdleConnTimeout:        15 * time.Second,
		MaxResponseHeaderBytes: 16 * 1024,
	}}, nil
}

func (t *mastraManifestPrivateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL
	if u == nil || u.Scheme != "https" || u.Host != mastraManifestHost ||
		u.User != nil || u.Opaque != "" || u.RawPath != "" || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || req.Host != mastraManifestHost ||
		!isMastraManifestOperation(req.Method, u.Path, req.Body != nil && req.Body != http.NoBody) {
		// RoundTripper owns the request body even when refusing a request.
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errManifestOperation
	}
	return t.http.RoundTrip(req)
}

func isMastraManifestOperation(method, path string, hasBody bool) bool {
	return method == http.MethodGet && !hasBody && (path == mastraTierPath || path == mastraReadKeyPath) ||
		method == http.MethodPost && hasBody && path == mastraRotateKeyPath
}
