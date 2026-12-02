package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type generatedCert struct {
	der  []byte
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	tls  tls.Certificate
}

func generateCert(t *testing.T, template *x509.Certificate, parent *generatedCert) *generatedCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	parentCert := template
	parentKey := key
	if parent != nil {
		parentCert = parent.cert
		parentKey = parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parentCert, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return &generatedCert{
		der:  der,
		cert: cert,
		key:  key,
		tls:  tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
	}
}

func selfSigned(t *testing.T, serial int64, dnsNames []string, ips []net.IP, ca bool) *generatedCert {
	t.Helper()
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		IsCA:                  ca,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if ca {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	return generateCert(t, tmpl, nil)
}

func signedBy(t *testing.T, parent *generatedCert, serial int64) *generatedCert {
	t.Helper()
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	return generateCert(t, tmpl, parent)
}

func startTLSServer(t *testing.T, cert tls.Certificate) (addr string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://")
}

func TestCurrentFingerprint(t *testing.T) {
	cert := selfSigned(t, 1, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, false)
	addr := startTLSServer(t, cert.tls)

	p := &Prober{Addr: addr, ServerName: "127.0.0.1", DialTimeout: 2 * time.Second}
	got, err := p.CurrentFingerprint(context.Background())
	if err != nil {
		t.Fatalf("CurrentFingerprint() error: %v", err)
	}
	want := sha256.Sum256(cert.der)
	if got != want {
		t.Fatalf("fingerprint = %x, want %x", got, want)
	}
}

func TestWaitForFingerprintMatch(t *testing.T) {
	cert := selfSigned(t, 2, nil, []net.IP{net.ParseIP("127.0.0.1")}, false)
	addr := startTLSServer(t, cert.tls)

	p := &Prober{Addr: addr, ServerName: "127.0.0.1", DialTimeout: 2 * time.Second, PollInterval: 20 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	got, err := p.WaitForFingerprint(ctx, sha256.Sum256(cert.der))
	if err != nil {
		t.Fatalf("WaitForFingerprint() error: %v", err)
	}
	if got != sha256.Sum256(cert.der) {
		t.Fatalf("fingerprint = %x, want %x", got, sha256.Sum256(cert.der))
	}
}

func TestWaitForFingerprintMismatch(t *testing.T) {
	cert := selfSigned(t, 3, nil, []net.IP{net.ParseIP("127.0.0.1")}, false)
	other := selfSigned(t, 4, nil, []net.IP{net.ParseIP("127.0.0.1")}, false)
	addr := startTLSServer(t, cert.tls)

	p := &Prober{Addr: addr, ServerName: "127.0.0.1", DialTimeout: time.Second, PollInterval: 20 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	want := sha256.Sum256(other.der)
	last, err := p.WaitForFingerprint(ctx, want)
	if err == nil {
		t.Fatal("WaitForFingerprint() succeeded, want mismatch error")
	}
	var mismatch *MismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("error type = %T, want *MismatchError", err)
	}
	if !mismatch.Observed {
		t.Fatal("MismatchError.Observed = false, want true")
	}
	if last != sha256.Sum256(cert.der) {
		t.Fatalf("last = %x, want %x", last, sha256.Sum256(cert.der))
	}
	if !strings.Contains(err.Error(), "want") || !strings.Contains(err.Error(), "last observed") {
		t.Fatalf("error text lacks fingerprints: %v", err)
	}
}

func TestWaitForFingerprintRetriesConnectionRefused(t *testing.T) {
	cert := selfSigned(t, 5, nil, []net.IP{net.ParseIP("127.0.0.1")}, false)

	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := reserved.Addr().String()
	if err := reserved.Close(); err != nil {
		t.Fatalf("close reserved listener: %v", err)
	}

	serverErr := make(chan error, 1)
	go func() {
		time.Sleep(150 * time.Millisecond)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			serverErr <- err
			return
		}
		tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert.tls}, MinVersion: tls.VersionTLS12})
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})}
		serverErr <- srv.Serve(tlsLn)
	}()
	t.Cleanup(func() {
		select {
		case <-serverErr:
		default:
		}
	})

	p := &Prober{Addr: addr, ServerName: "127.0.0.1", DialTimeout: 500 * time.Millisecond, PollInterval: 20 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	got, err := p.WaitForFingerprint(ctx, sha256.Sum256(cert.der))
	if err != nil {
		t.Fatalf("WaitForFingerprint() error: %v", err)
	}
	if got != sha256.Sum256(cert.der) {
		t.Fatalf("fingerprint = %x", got)
	}
}

func TestWaitForFingerprintTrustChain(t *testing.T) {
	ca := selfSigned(t, 10, nil, nil, true)
	leaf := signedBy(t, ca, 11)
	addr := startTLSServer(t, leaf.tls)

	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)

	p := &Prober{
		Addr:         addr,
		ServerName:   "127.0.0.1",
		Roots:        roots,
		TrustChain:   true,
		DialTimeout:  time.Second,
		PollInterval: 20 * time.Millisecond,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := p.WaitForFingerprint(ctx, sha256.Sum256(leaf.der)); err != nil {
		t.Fatalf("WaitForFingerprint() with trusted chain error: %v", err)
	}
}

func TestWaitForFingerprintTrustChainFailure(t *testing.T) {
	ca := selfSigned(t, 20, nil, nil, true)
	otherCA := selfSigned(t, 21, nil, nil, true)
	leaf := signedBy(t, ca, 22)
	addr := startTLSServer(t, leaf.tls)

	wrongRoots := x509.NewCertPool()
	wrongRoots.AddCert(otherCA.cert)

	p := &Prober{
		Addr:         addr,
		ServerName:   "127.0.0.1",
		Roots:        wrongRoots,
		TrustChain:   true,
		DialTimeout:  time.Second,
		PollInterval: 20 * time.Millisecond,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := p.WaitForFingerprint(ctx, sha256.Sum256(leaf.der))
	if err == nil {
		t.Fatal("WaitForFingerprint() succeeded, want trust failure timeout")
	}
	var mismatch *MismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("error type = %T, want *MismatchError", err)
	}
	if !mismatch.Observed {
		t.Fatal("expected the fingerprint to have been observed")
	}
}

func TestWaitForFingerprintContextCancel(t *testing.T) {
	cert := selfSigned(t, 30, nil, []net.IP{net.ParseIP("127.0.0.1")}, false)
	addr := startTLSServer(t, cert.tls)

	p := &Prober{Addr: addr, ServerName: "127.0.0.1", DialTimeout: time.Second, PollInterval: 10 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.WaitForFingerprint(ctx, [32]byte{})
	if err == nil {
		t.Fatal("WaitForFingerprint() succeeded, want cancellation error")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}
