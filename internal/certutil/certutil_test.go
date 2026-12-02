package certutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

type certOptions struct {
	commonName string
	dnsNames   []string
	ipAddrs    []net.IP
	notBefore  time.Time
	notAfter   time.Time
	isCA       bool
	ekus       []x509.ExtKeyUsage
	serial     int64
}

func defaultOptions() certOptions {
	now := time.Now()
	return certOptions{
		commonName: "hub.example.test",
		dnsNames:   []string{"hub.example.test"},
		notBefore:  now.Add(-time.Hour),
		notAfter:   now.Add(90 * 24 * time.Hour),
		ekus:       []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		serial:     1,
	}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func newCert(t *testing.T, opts certOptions, parent *testCert) *testCert {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(opts.serial),
		Subject:               pkix.Name{CommonName: opts.commonName},
		NotBefore:             opts.notBefore,
		NotAfter:              opts.notAfter,
		DNSNames:              opts.dnsNames,
		IPAddresses:           opts.ipAddrs,
		IsCA:                  opts.isCA,
		BasicConstraintsValid: true,
		ExtKeyUsage:           opts.ekus,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if opts.isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	parentCert := tmpl
	parentKey := key
	if parent != nil {
		parentCert = parent.cert
		parentKey = parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return &testCert{
		cert: cert,
		key:  key,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func keyPEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func writeTemp(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func loadMaterial(t *testing.T, certs ...*testCert) (*Material, string, string) {
	t.Helper()
	dir := t.TempDir()
	var certPEM []byte
	for _, c := range certs {
		certPEM = append(certPEM, c.pem...)
	}
	certPath := writeTemp(t, dir, "tls.crt", certPEM)
	keyPath := writeTemp(t, dir, "tls.key", keyPEM(t, certs[0].key))
	m, _, err := Load(certPath, keyPath)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	return m, certPath, keyPath
}

func TestLoadValid(t *testing.T) {
	leaf := newCert(t, defaultOptions(), nil)
	m, _, _ := loadMaterial(t, leaf)

	if !bytes.Equal(m.Leaf.Raw, leaf.cert.Raw) {
		t.Fatal("Leaf does not match input certificate")
	}
	if len(m.Chain) != 1 {
		t.Fatalf("len(Chain) = %d, want 1", len(m.Chain))
	}
	wantFP := sha256.Sum256(leaf.cert.Raw)
	if m.Fingerprint != wantFP {
		t.Fatalf("Fingerprint = %x, want %x", m.Fingerprint, wantFP)
	}
	if len(m.SubmitCertPEM) == 0 {
		t.Fatal("SubmitCertPEM is empty")
	}
	assertCRLFOnly(t, m.SubmitCertPEM)
}

func TestLoadErrors(t *testing.T) {
	leaf := newCert(t, defaultOptions(), nil)
	other := newCert(t, defaultOptions(), nil)
	dir := t.TempDir()

	tests := []struct {
		name    string
		certPEM []byte
		keyPEM  []byte
		want    string
	}{
		{"malformed certificate", []byte("not pem"), keyPEM(t, leaf.key), "no PEM CERTIFICATE block"},
		{"missing key block", leaf.pem, []byte("not pem"), "no PEM private key block"},
		{"mismatched key", leaf.pem, keyPEM(t, other.key), "certificate/key pair is invalid"},
		{"garbage certificate block", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("garbage")}), keyPEM(t, leaf.key), "certificate/key pair is invalid"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			cp := writeTemp(t, d, "tls.crt", tc.certPEM)
			kp := writeTemp(t, d, "tls.key", tc.keyPEM)
			_, _, err := Load(cp, kp)
			if err == nil {
				t.Fatalf("Load() succeeded, want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load() error = %q, want substring %q", err, tc.want)
			}
		})
	}

	t.Run("missing certificate file", func(t *testing.T) {
		kp := writeTemp(t, dir, "tls.key", keyPEM(t, leaf.key))
		if _, _, err := Load(filepath.Join(dir, "absent.crt"), kp); err == nil {
			t.Fatal("Load() succeeded, want error")
		}
	})

	t.Run("oversized certificate file", func(t *testing.T) {
		big := bytes.Repeat([]byte("A"), MaxCertFileSize+1)
		cp := writeTemp(t, dir, "big.crt", big)
		kp := writeTemp(t, dir, "big.key", keyPEM(t, leaf.key))
		_, _, err := Load(cp, kp)
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("Load() error = %v, want size error", err)
		}
	})
}

func TestLoadRSAKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "rsa.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		DNSNames:     []string{"rsa.example.test"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	dir := t.TempDir()
	cp := writeTemp(t, dir, "tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	// PKCS#1 RSA PRIVATE KEY block.
	kp := writeTemp(t, dir, "tls.key", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))

	m, _, err := Load(cp, kp)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if m.Leaf.PublicKeyAlgorithm != x509.RSA {
		t.Fatalf("PublicKeyAlgorithm = %v, want RSA", m.Leaf.PublicKeyAlgorithm)
	}
}

func TestValidateExpiry(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name     string
		opts     certOptions
		min      time.Duration
		wantErr  string
		warnings int
	}{
		{
			name:    "expired",
			opts:    certOptions{commonName: "hub.example.test", dnsNames: []string{"hub.example.test"}, notBefore: now.Add(-48 * time.Hour), notAfter: now.Add(-time.Hour), serial: 2, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			wantErr: "expired",
		},
		{
			name:    "not yet valid",
			opts:    certOptions{commonName: "hub.example.test", dnsNames: []string{"hub.example.test"}, notBefore: now.Add(time.Hour), notAfter: now.Add(48 * time.Hour), serial: 3, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			wantErr: "not valid before",
		},
		{
			name:    "less than minimum validity",
			opts:    certOptions{commonName: "hub.example.test", dnsNames: []string{"hub.example.test"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(12 * time.Hour), serial: 4, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			min:     24 * time.Hour,
			wantErr: "MIN_CERT_VALIDITY",
		},
		{
			name: "expiring soon warning",
			opts: certOptions{commonName: "hub.example.test", dnsNames: []string{"hub.example.test"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(48 * time.Hour), serial: 5, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cert := newCert(t, tc.opts, nil)
			m := &Material{Leaf: cert.cert, Chain: []*x509.Certificate{cert.cert}}
			warnings, err := Validate(m, ValidateOptions{
				ServerName:  "hub.example.test",
				MinValidity: tc.min,
				Now:         now,
			})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Validate() error = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() error: %v", err)
			}
			if tc.name == "expiring soon warning" && len(warnings) == 0 {
				t.Fatal("expected an expiring-soon warning")
			}
		})
	}
}

func TestValidateSAN(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name    string
		opts    certOptions
		server  string
		allow   bool
		wantErr bool
	}{
		{
			name:   "exact dns",
			opts:   certOptions{commonName: "hub.example.test", dnsNames: []string{"hub.example.test"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour), serial: 10, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			server: "hub.example.test",
		},
		{
			name:   "wildcard",
			opts:   certOptions{commonName: "*.example.test", dnsNames: []string{"*.example.test"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour), serial: 11, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			server: "hub.example.test",
		},
		{
			name:   "ip san",
			opts:   certOptions{commonName: "hub", ipAddrs: []net.IP{net.ParseIP("192.0.2.10")}, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour), serial: 12, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			server: "192.0.2.10",
		},
		{
			name:    "mismatch",
			opts:    certOptions{commonName: "other.example.test", dnsNames: []string{"other.example.test"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour), serial: 13, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			server:  "hub.example.test",
			wantErr: true,
		},
		{
			name:   "mismatch allowed",
			opts:   certOptions{commonName: "other.example.test", dnsNames: []string{"other.example.test"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour), serial: 14, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			server: "hub.example.test",
			allow:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cert := newCert(t, tc.opts, nil)
			m := &Material{Leaf: cert.cert, Chain: []*x509.Certificate{cert.cert}}
			_, err := Validate(m, ValidateOptions{
				ServerName:       tc.server,
				AllowSANMismatch: tc.allow,
				Now:              now,
			})
			if tc.wantErr && err == nil {
				t.Fatal("Validate() succeeded, want SAN error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Validate() error: %v", err)
			}
		})
	}
}

func TestValidateChain(t *testing.T) {
	now := time.Now()
	root := newCert(t, certOptions{commonName: "Test Root", isCA: true, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour), serial: 20}, nil)
	inter := newCert(t, certOptions{commonName: "Test Intermediate", isCA: true, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour), serial: 21}, root)
	leaf := newCert(t, certOptions{commonName: "hub.example.test", dnsNames: []string{"hub.example.test"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour), serial: 22, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, inter)

	t.Run("correct order", func(t *testing.T) {
		m := &Material{Leaf: leaf.cert, Chain: []*x509.Certificate{leaf.cert, inter.cert, root.cert}}
		warnings, err := Validate(m, ValidateOptions{ServerName: "hub.example.test", Now: now})
		if err != nil {
			t.Fatalf("Validate() error: %v", err)
		}
		for _, w := range warnings {
			if strings.Contains(w, "chain order") {
				t.Fatalf("unexpected chain warning: %v", warnings)
			}
		}
	})

	t.Run("broken order warns", func(t *testing.T) {
		m := &Material{Leaf: leaf.cert, Chain: []*x509.Certificate{leaf.cert, root.cert, inter.cert}}
		warnings, err := Validate(m, ValidateOptions{ServerName: "hub.example.test", Now: now})
		if err != nil {
			t.Fatalf("Validate() error: %v", err)
		}
		found := false
		for _, w := range warnings {
			if strings.Contains(w, "chain order") {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected chain order warning, got %v", warnings)
		}
	})

	t.Run("broken order strict fails", func(t *testing.T) {
		m := &Material{Leaf: leaf.cert, Chain: []*x509.Certificate{leaf.cert, root.cert, inter.cert}}
		_, err := Validate(m, ValidateOptions{ServerName: "hub.example.test", StrictChain: true, Now: now})
		if err == nil {
			t.Fatal("Validate() succeeded, want strict chain error")
		}
	})
}

func TestValidateWarnings(t *testing.T) {
	now := time.Now()
	cert := newCert(t, certOptions{
		commonName: "hub.example.test",
		dnsNames:   []string{"hub.example.test"},
		notBefore:  now.Add(-time.Hour),
		notAfter:   now.Add(24 * time.Hour),
		isCA:       true,
		serial:     30,
		ekus:       []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, nil)
	m := &Material{Leaf: cert.cert, Chain: []*x509.Certificate{cert.cert}}
	warnings, err := Validate(m, ValidateOptions{ServerName: "hub.example.test", Now: now})
	if err != nil {
		t.Fatalf("Validate() error: %v", err)
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "CA=true") {
		t.Errorf("missing CA warning: %v", warnings)
	}
	if !strings.Contains(joined, "serverAuth") {
		t.Errorf("missing serverAuth warning: %v", warnings)
	}
}

func TestFingerprintDeterministic(t *testing.T) {
	cert := newCert(t, defaultOptions(), nil)
	a := Fingerprint(cert.cert)
	b := Fingerprint(cert.cert)
	if a != b {
		t.Fatal("Fingerprint is not deterministic")
	}
	if a != sha256.Sum256(cert.cert.Raw) {
		t.Fatal("Fingerprint does not match sha256(Raw)")
	}
}

func TestNormalizePEMCRLF(t *testing.T) {
	lf := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n\n-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----"
	want := "-----BEGIN CERTIFICATE-----\r\nAAAA\r\n-----END CERTIFICATE-----\r\n\r\n-----BEGIN CERTIFICATE-----\r\nBBBB\r\n-----END CERTIFICATE-----\r\n"

	for _, in := range []string{lf, strings.ReplaceAll(lf, "\n", "\r\n"), strings.ReplaceAll(lf, "\n", "\r")} {
		got := NormalizePEMCRLF([]byte(in))
		if string(got) != want {
			t.Fatalf("NormalizePEMCRLF() = %q, want %q", got, want)
		}
		assertCRLFOnly(t, got)
		if again := NormalizePEMCRLF(got); !bytes.Equal(again, got) {
			t.Fatalf("NormalizePEMCRLF() is not idempotent")
		}
	}

	if got := NormalizePEMCRLF([]byte("   \n\t ")); got != nil {
		t.Fatalf("NormalizePEMCRLF(blank) = %q, want nil", got)
	}
}

func assertCRLFOnly(t *testing.T, b []byte) {
	t.Helper()
	s := strings.ReplaceAll(string(b), "\r\n", "")
	if strings.Contains(s, "\n") {
		t.Fatalf("found a bare LF in %q", b)
	}
	if strings.Contains(string(b), "\r") && !strings.HasSuffix(string(b), "\r\n") {
		t.Fatalf("output does not end with CRLF: %q", b)
	}
	if !strings.HasSuffix(string(b), "\r\n") {
		t.Fatalf("output does not end with CRLF: %q", b)
	}
}
