package keybroker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type mastraTLSFixture struct {
	cert    *x509.Certificate
	key     ed25519.PrivateKey
	certPEM []byte
	keyPEM  []byte
}

func mastraFixtureCertificate(t *testing.T, serial int64, ca *mastraTLSFixture, usage x509.ExtKeyUsage, host string) mastraTLSFixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Disposable Mastra test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true}
	parent, signingKey := template, key
	if ca == nil {
		template.IsCA = true
		template.KeyUsage = x509.KeyUsageCertSign
	} else {
		parent, signingKey = ca.cert, ca.key
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		if host != "" {
			template.DNSNames = []string{host}
		}
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return mastraTLSFixture{cert, key,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})}
}

func TestMastraPrivateTransportKeepsOriginAndAuthenticatesBothSides(t *testing.T) {
	serverCA := mastraFixtureCertificate(t, 1, nil, 0, "")
	clientCA := mastraFixtureCertificate(t, 2, nil, 0, "")
	server := mastraFixtureCertificate(t, 3, &serverCA, x509.ExtKeyUsageServerAuth, mastraManifestHost)
	operator := mastraFixtureCertificate(t, 4, &clientCA, x509.ExtKeyUsageClientAuth, "")
	other := mastraFixtureCertificate(t, 5, &clientCA, x509.ExtKeyUsageClientAuth, "")
	keypair, err := tls.X509KeyPair(server.certPEM, server.keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(clientCA.cert)
	stub := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Host != mastraManifestHost || req.TLS.ServerName != mastraManifestHost {
			t.Error("trusted origin was lost")
		}
		if req.URL.Path != mastraRotateKeyPath || req.Method != http.MethodPost {
			t.Error("unexpected request reached stub")
		}
		w.WriteHeader(http.StatusCreated)
	}))
	stub.Config.ErrorLog = log.New(io.Discard, "", 0)
	stub.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{keypair},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, operator.cert.Raw) {
				return errors.New("wrong operator certificate")
			}
			return nil
		}}
	stub.StartTLS()
	t.Cleanup(stub.Close)

	for _, trial := range []struct {
		name        string
		root, actor mastraTLSFixture
		wantSuccess bool
	}{
		{"assigned operator", serverCA, operator, true},
		{"another client from same CA", serverCA, other, false},
		{"wrong server CA", clientCA, operator, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			transport, err := newMastraManifestPrivateTransport(trial.root.certPEM, trial.actor.certPEM, trial.actor.keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(transport.http.CloseIdleConnections)
			if transport.http.Proxy != nil || transport.http.TLSClientConfig.InsecureSkipVerify {
				t.Fatal("proxy or non-verifying TLS configured")
			}
			if _, err := transport.http.DialContext(context.Background(), "tcp", "example.invalid:443"); !errors.Is(err, errManifestOperation) {
				t.Fatal("unexpected dial destination was not rejected before network access")
			}
			transport.http.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if network != "tcp" || addr != mastraManifestAuthority {
					t.Error("HTTP transport requested the wrong dial authority")
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp4", stub.Listener.Addr().String())
			}
			req, err := http.NewRequest(http.MethodPost, mastraManifestOrigin+mastraRotateKeyPath, strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			res, err := transport.RoundTrip(req)
			if res != nil {
				res.Body.Close()
			}
			if trial.wantSuccess && (err != nil || res.StatusCode != http.StatusCreated) {
				t.Fatalf("approved fixture failed: %v", err)
			}
			if !trial.wantSuccess && err == nil {
				t.Fatal("mismatched fixture reached upstream")
			}
		})
	}
	if _, err := newMastraManifestPrivateTransport(server.certPEM, operator.certPEM, operator.keyPEM); err == nil {
		t.Fatal("accepted a non-CA certificate as the root")
	}
}

func TestMastraPrivateTransportRefusesUnexpectedRequestsBeforeDial(t *testing.T) {
	transport := &mastraManifestPrivateTransport{} // A refused request never touches the underlying transport.
	for _, trial := range []struct {
		method, target, host string
	}{
		{http.MethodGet, mastraManifestOrigin + mastraRotateKeyPath, ""},
		{http.MethodGet, mastraManifestOrigin + mastraTierPath + "?", ""},
		{http.MethodGet, mastraManifestOrigin + mastraReadKeyPath + "?test", ""},
		{http.MethodGet, mastraManifestOrigin + mastraTierPath + "#fragment", ""},
		{http.MethodGet, mastraManifestOrigin + strings.Replace(mastraTierPath, "routing", "%72outing", 1), ""},
		{http.MethodGet, mastraManifestOrigin + mastraReadKeyPath, "different.example"},
		{http.MethodGet, "https://different.example" + mastraTierPath, ""},
		{http.MethodGet, "http://" + mastraManifestHost + mastraTierPath, ""},
		{http.MethodGet, "https://" + mastraManifestAuthority + mastraTierPath, ""},
		{http.MethodGet, mastraManifestOrigin + "/v1/models", ""},
		{http.MethodPost, mastraManifestOrigin + mastraRotateKeyPath, ""},
	} {
		req, err := http.NewRequest(trial.method, trial.target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if trial.host != "" {
			req.Host = trial.host
		}
		if _, err := transport.RoundTrip(req); !errors.Is(err, errManifestOperation) {
			t.Errorf("unexpected request passed through: %s %s", req.Method, req.URL)
		}
	}
}
