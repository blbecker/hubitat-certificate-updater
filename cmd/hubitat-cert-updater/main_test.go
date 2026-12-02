package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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

func TestRunMissingConfiguration(t *testing.T) {
	var out bytes.Buffer
	code := run(func(string) string { return "" }, &out)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(out.String(), "exit_code=2") {
		t.Fatalf("output lacks exit_code: %s", out.String())
	}
}

func TestRunBadDuration(t *testing.T) {
	env := map[string]string{
		"HUB_BASE_URL": "https://hub.example.test",
		"HUB_USERNAME": "admin",
		"HUB_PASSWORD": "secret",
		"HTTP_TIMEOUT": "not-a-duration",
	}
	var out bytes.Buffer
	code := run(mapGetenv(env), &out)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
}

func TestRunInvalidCertificate(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"HUB_BASE_URL":  "https://hub.example.test",
		"HUB_USERNAME":  "admin",
		"HUB_PASSWORD":  "secret",
		"TLS_CERT_FILE": certPath,
		"TLS_KEY_FILE":  keyPath,
	}
	var out bytes.Buffer
	code := run(mapGetenv(env), &out)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2; output: %s", code, out.String())
	}
}

func TestRunDryRun(t *testing.T) {
	certPath, keyPath := writeTestCertificate(t)
	env := map[string]string{
		"HUB_BASE_URL":   "https://127.0.0.1:9",
		"DRY_RUN":        "true",
		"HUB_USERNAME":   "admin",
		"HUB_PASSWORD":   "super-secret-password",
		"TLS_CERT_FILE":  certPath,
		"TLS_KEY_FILE":   keyPath,
		"HTTP_TIMEOUT":   "200ms",
		"TOTAL_TIMEOUT":  "5s",
		"VERIFY_TIMEOUT": "1s",
		"REBOOT_TIMEOUT": "1s",
		"LOG_FORMAT":     "json",
	}
	var out bytes.Buffer
	code := run(mapGetenv(env), &out)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; output: %s", code, out.String())
	}
	logs := out.String()
	if !strings.Contains(logs, "exit_code") {
		t.Fatalf("output lacks exit_code: %s", logs)
	}
	if strings.Contains(logs, "super-secret-password") {
		t.Fatalf("logs contain the password: %s", logs)
	}
	if strings.Contains(logs, "-----BEGIN") {
		t.Fatalf("logs contain PEM material: %s", logs)
	}
}

func mapGetenv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func writeTestCertificate(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	dir := t.TempDir()
	certPath = filepath.Join(dir, "tls.crt")
	keyPath = filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}
