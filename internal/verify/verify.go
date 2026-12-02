// Package verify dials the hub's TLS endpoint and compares the served leaf
// certificate SHA-256 fingerprint with the desired leaf. Chain validation is
// optional and separate from fingerprint pinning.
package verify

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"time"
)

// MismatchError reports that the desired fingerprint was not observed before
// the deadline. Observed is false when no TLS connection ever succeeded.
type MismatchError struct {
	Want     [32]byte
	Last     [32]byte
	Observed bool
	Err      error
}

func (e *MismatchError) Error() string {
	last := "none"
	if e.Observed {
		last = hex.EncodeToString(e.Last[:])
	}
	msg := fmt.Sprintf("served certificate fingerprint mismatch: want %s, last observed %s",
		hex.EncodeToString(e.Want[:]), last)
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *MismatchError) Unwrap() error { return e.Err }

// Prober inspects the TLS endpoint at Addr.
type Prober struct {
	Addr         string
	ServerName   string
	Roots        *x509.CertPool
	TrustChain   bool
	DialTimeout  time.Duration
	PollInterval time.Duration
	Logger       *slog.Logger
}

// CurrentFingerprint connects once and returns SHA-256 over the served leaf
// certificate's DER encoding.
func (p *Prober) CurrentFingerprint(ctx context.Context) ([32]byte, error) {
	fp, _, _, err := p.observe(ctx)
	return fp, err
}

// WaitForFingerprint retries until the served leaf matches want, optionally
// validating the served chain first. The last observed fingerprint is included
// in the returned error.
func (p *Prober) WaitForFingerprint(ctx context.Context, want [32]byte) ([32]byte, error) {
	interval := p.PollInterval
	if interval <= 0 {
		interval = 3 * time.Second
	}
	log := p.Logger
	if log == nil {
		log = slog.Default()
	}

	var last [32]byte
	observed := false

	for {
		fp, leaf, peers, err := p.observe(ctx)
		if err == nil {
			last = fp
			observed = true
			if subtle.ConstantTimeCompare(fp[:], want[:]) == 1 {
				if !p.TrustChain {
					return fp, nil
				}
				if err := p.verifyChain(leaf, peers); err != nil {
					log.Warn("served certificate fingerprint matches but chain verification failed; retrying", "error", err)
				} else {
					return fp, nil
				}
			} else {
				log.Debug("served certificate fingerprint does not match yet",
					"want", hex.EncodeToString(want[:]),
					"got", hex.EncodeToString(fp[:]))
			}
		} else {
			log.Debug("TLS probe failed; retrying", "error", err)
		}

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return last, &MismatchError{
				Want:     want,
				Last:     last,
				Observed: observed,
				Err:      ctx.Err(),
			}
		case <-timer.C:
		}
	}
}

func (p *Prober) observe(ctx context.Context) ([32]byte, *x509.Certificate, []*x509.Certificate, error) {
	var zero [32]byte

	timeout := p.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // pinning is the trust decision
			ServerName:         p.ServerName,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", p.Addr)
	if err != nil {
		return zero, nil, nil, fmt.Errorf("dial %s: %w", p.Addr, err)
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		return zero, nil, nil, fmt.Errorf("dial %s: unexpected connection type %T", p.Addr, conn)
	}
	state := tlsConn.ConnectionState()
	_ = tlsConn.Close()
	if len(state.PeerCertificates) == 0 {
		return zero, nil, nil, fmt.Errorf("dial %s: server presented no certificates", p.Addr)
	}
	leaf := state.PeerCertificates[0]
	return sha256.Sum256(leaf.Raw), leaf, state.PeerCertificates, nil
}

func (p *Prober) verifyChain(leaf *x509.Certificate, peers []*x509.Certificate) error {
	if p.Roots == nil {
		return fmt.Errorf("trust chain verification requested but no roots are configured")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range peers[1:] {
		intermediates.AddCert(cert)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         p.Roots,
		Intermediates: intermediates,
		DNSName:       p.ServerName,
	})
	if err != nil {
		return fmt.Errorf("verify served chain: %w", err)
	}
	return nil
}
