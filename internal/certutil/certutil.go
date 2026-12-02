// Package certutil loads the mounted certificate and key and performs all
// local preflight checks before any request is sent to the hub.
package certutil

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// Fixed input size limits from the design. They are intentionally not
// configurable.
const (
	MaxCertFileSize = 1 << 20  // 1 MiB
	MaxKeyFileSize  = 64 << 10 // 64 KiB
)

const expiringSoonThreshold = 7 * 24 * time.Hour

// Material is the validated certificate input.
type Material struct {
	// Leaf is the first certificate in the chain.
	Leaf *x509.Certificate
	// Chain contains every parsed certificate, leaf first.
	Chain []*x509.Certificate
	// CertPEM is the original certificate file contents.
	CertPEM []byte
	// KeyPEM is the original private key file contents.
	KeyPEM []byte
	// SubmitCertPEM is the certificate chain normalized to CRLF line endings
	// for the Hubitat form field.
	SubmitCertPEM []byte
	// Fingerprint is SHA-256 over Leaf.Raw.
	Fingerprint [32]byte
	// Warnings holds non-fatal preflight observations.
	Warnings []string
}

// ValidateOptions controls the policy checks applied by Validate.
type ValidateOptions struct {
	// ServerName is the hostname/IP the leaf must cover.
	ServerName string
	// AllowSANMismatch disables the hostname coverage check.
	AllowSANMismatch bool
	// StrictChain turns broken issuer/subject links into an error.
	StrictChain bool
	// MinValidity, when greater than zero, requires the leaf to remain valid
	// for at least this long.
	MinValidity time.Duration
	// Now overrides the current time in tests. Zero means time.Now().
	Now time.Time
}

// Load reads the certificate and key files, enforces size limits, verifies
// that the key matches the leaf, parses the full chain, and computes the
// fingerprint. Policy validation (expiry, SAN, chain order) is performed by
// Validate.
func Load(certPath, keyPath string) (*Material, []string, error) {
	certPEM, err := readLimited(certPath, MaxCertFileSize)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := readLimited(keyPath, MaxKeyFileSize)
	if err != nil {
		return nil, nil, err
	}

	var certDERs [][]byte
	rest := certPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			certDERs = append(certDERs, block.Bytes)
		}
	}
	if len(certDERs) == 0 {
		return nil, nil, fmt.Errorf("certificate file %s: no PEM CERTIFICATE block", certPath)
	}

	if !hasPrivateKeyBlock(keyPEM) {
		return nil, nil, fmt.Errorf("key file %s: no PEM private key block", keyPath)
	}

	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, nil, fmt.Errorf("certificate/key pair is invalid: %w", err)
	}

	chain := make([]*x509.Certificate, 0, len(certDERs))
	for i, der := range certDERs {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, fmt.Errorf("parse certificate %d: %w", i, err)
		}
		chain = append(chain, cert)
	}

	m := &Material{
		Leaf:          chain[0],
		Chain:         chain,
		CertPEM:       certPEM,
		KeyPEM:        keyPEM,
		SubmitCertPEM: NormalizePEMCRLF(certPEM),
		Fingerprint:   Fingerprint(chain[0]),
	}
	return m, nil, nil
}

// Validate applies expiry, SAN, and chain-order policy. It returns non-fatal
// warnings even when an error is returned.
func Validate(m *Material, opts ValidateOptions) ([]string, error) {
	if m == nil || m.Leaf == nil {
		return nil, fmt.Errorf("no certificate material")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	var warnings []string
	leaf := m.Leaf

	if now.After(leaf.NotAfter) {
		return warnings, fmt.Errorf("leaf certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if now.Before(leaf.NotBefore) {
		return warnings, fmt.Errorf("leaf certificate is not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if opts.MinValidity > 0 {
		if remaining := leaf.NotAfter.Sub(now); remaining < opts.MinValidity {
			return warnings, fmt.Errorf(
				"leaf certificate expires in %s, less than MIN_CERT_VALIDITY %s",
				remaining.Round(time.Second), opts.MinValidity)
		}
	}

	if !opts.AllowSANMismatch {
		if strings.TrimSpace(opts.ServerName) == "" {
			return warnings, fmt.Errorf("HUB_TLS_SERVER_NAME is empty and ALLOW_SAN_MISMATCH is false")
		}
		if err := leaf.VerifyHostname(opts.ServerName); err != nil {
			return warnings, fmt.Errorf("leaf certificate does not cover %q: %w", opts.ServerName, err)
		}
	}

	for i := 0; i+1 < len(m.Chain); i++ {
		if !bytes.Equal(m.Chain[i].RawIssuer, m.Chain[i+1].RawSubject) {
			msg := fmt.Sprintf("chain order may be wrong: certificate %d issuer does not match certificate %d subject", i, i+1)
			if opts.StrictChain {
				return warnings, fmt.Errorf("%s", msg)
			}
			warnings = append(warnings, msg)
		}
	}

	if remaining := leaf.NotAfter.Sub(now); remaining > 0 && remaining < expiringSoonThreshold {
		warnings = append(warnings,
			fmt.Sprintf("leaf certificate expires soon (%s)", leaf.NotAfter.UTC().Format(time.RFC3339)))
	}
	if leaf.IsCA {
		warnings = append(warnings, "leaf certificate has CA=true")
	}
	if len(leaf.ExtKeyUsage) > 0 && !hasServerAuthEKU(leaf.ExtKeyUsage) {
		warnings = append(warnings, "leaf certificate lacks the serverAuth extended key usage")
	}
	if pub, ok := leaf.PublicKey.(*rsa.PublicKey); ok && pub.N.BitLen() < 2048 {
		warnings = append(warnings, fmt.Sprintf("leaf RSA key is only %d bits", pub.N.BitLen()))
	}
	if isSHA1(leaf.SignatureAlgorithm) {
		warnings = append(warnings, "leaf certificate is signed with SHA-1")
	}

	return warnings, nil
}

// Fingerprint returns SHA-256 over the certificate's DER encoding.
func Fingerprint(cert *x509.Certificate) [32]byte {
	return sha256.Sum256(cert.Raw)
}

// NormalizePEMCRLF converts line endings to CRLF, trims outer whitespace, and
// guarantees a trailing CRLF. It preserves block boundaries and blank lines
// and is idempotent.
func NormalizePEMCRLF(in []byte) []byte {
	s := strings.ReplaceAll(string(in), "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\n", "\r\n")
	s += "\r\n"
	return []byte(s)
}

func hasPrivateKeyBlock(pemBytes []byte) bool {
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return false
		}
		switch block.Type {
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
			return true
		}
	}
}

func hasServerAuthEKU(ekus []x509.ExtKeyUsage) bool {
	for _, eku := range ekus {
		if eku == x509.ExtKeyUsageAny || eku == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

func isSHA1(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	default:
		return false
	}
}

func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()

	buf, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(buf)) > max {
		return nil, fmt.Errorf("read %s: file exceeds %d byte limit", path, max)
	}
	return buf, nil
}
