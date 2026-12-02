// Package runner implements the update state machine over small interfaces so
// every branch can be tested without a live hub.
package runner

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/benjamin/hubitat-certificate-updater/internal/certutil"
	"github.com/benjamin/hubitat-certificate-updater/internal/config"
	"github.com/benjamin/hubitat-certificate-updater/internal/hubitat"
)

const (
	statusAttemptTimeout   = 10 * time.Second
	reloginCooldown        = 30 * time.Second
	statusObservationGrace = 5 * time.Second
)

// Hub is the subset of the Hubitat client used by the runner.
type Hub interface {
	Login(ctx context.Context) error
	SaveCertificate(ctx context.Context, certPEM, keyPEM []byte) (hubitat.SaveOutcome, error)
	Reboot(ctx context.Context) error
	Status(ctx context.Context) (hubitat.Status, error)
}

// Prober is the subset of the TLS verifier used by the runner.
type Prober interface {
	CurrentFingerprint(ctx context.Context) ([32]byte, error)
	WaitForFingerprint(ctx context.Context, want [32]byte) ([32]byte, error)
}

// StepError associates a failure with a workflow step and an exit code.
type StepError struct {
	Code int
	Step string
	Err  error
}

func (e *StepError) Error() string {
	return fmt.Sprintf("%s: %v", e.Step, e.Err)
}

func (e *StepError) Unwrap() error { return e.Err }

// Run executes the full update: probe, optionally skip, login, save, reboot,
// wait for running, and verify the served fingerprint.
func Run(
	ctx context.Context,
	cfg config.Config,
	material *certutil.Material,
	hub Hub,
	prober Prober,
	logger *slog.Logger,
) error {
	if logger == nil {
		logger = slog.Default()
	}
	start := time.Now()
	logger.Info("starting certificate update",
		"fingerprint", hex.EncodeToString(material.Fingerprint[:]),
		"subject", material.Leaf.Subject.String(),
		"dns_names", material.Leaf.DNSNames,
		"not_after", material.Leaf.NotAfter.UTC().Format(time.RFC3339),
	)

	current, probeErr := prober.CurrentFingerprint(ctx)
	if probeErr != nil {
		logger.Info("could not probe the currently served certificate", "error", probeErr)
	} else {
		logger.Info("currently served certificate", "fingerprint", hex.EncodeToString(current[:]))
	}
	if ctx.Err() != nil {
		return &StepError{Code: ExitInternal, Step: "probe", Err: ctx.Err()}
	}

	if cfg.DryRun {
		switch {
		case probeErr != nil:
			logger.Warn("dry run: could not determine the currently served certificate", "error", probeErr)
		case sameFingerprint(current, material.Fingerprint):
			logger.Info("dry run: hub already serves the desired certificate")
		default:
			logger.Info("dry run: hub serves a different certificate; a real run would upload and reboot")
		}
		logger.Info("dry run complete; no changes made")
		return nil
	}

	if cfg.SkipIfMatch && probeErr == nil && sameFingerprint(current, material.Fingerprint) {
		logger.Info("hub already serves the desired certificate; nothing to do",
			"fingerprint", hex.EncodeToString(material.Fingerprint[:]))
		return nil
	}

	if err := hub.Login(ctx); err != nil {
		return &StepError{Code: ExitAuth, Step: "login", Err: err}
	}
	logger.Info("logged in to the hub")

	outcome, err := hub.SaveCertificate(ctx, material.SubmitCertPEM, material.KeyPEM)
	zeroBytes(material.KeyPEM)
	if err != nil {
		return &StepError{Code: exitCodeFor(err, ExitSave), Step: "save-certificate", Err: err}
	}
	logger.Info("certificate saved",
		"endpoint", outcome.Endpoint,
		"ssl_requested", outcome.SSLRequested,
	)
	if outcome.Warning != "" {
		logger.Warn("hub returned a save warning", "warning", outcome.Warning)
	}

	if cfg.RebootDelay > 0 {
		timer := time.NewTimer(cfg.RebootDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return &StepError{Code: ExitInternal, Step: "reboot-delay", Err: ctx.Err()}
		case <-timer.C:
		}
	}

	if err := hub.Reboot(ctx); err != nil {
		return &StepError{Code: exitCodeFor(err, ExitReboot), Step: "reboot", Err: err}
	}
	logger.Info("reboot requested")

	if err := waitForRunning(ctx, cfg, hub, logger); err != nil {
		return &StepError{Code: ExitReboot, Step: "wait-for-status", Err: err}
	}

	verifyCtx := ctx
	var cancel context.CancelFunc
	if cfg.VerifyTimeout > 0 {
		verifyCtx, cancel = context.WithTimeout(ctx, cfg.VerifyTimeout)
		defer cancel()
	}
	observed, err := prober.WaitForFingerprint(verifyCtx, material.Fingerprint)
	if err != nil {
		return &StepError{Code: ExitVerify, Step: "verify-certificate", Err: err}
	}

	logger.Info("certificate verified",
		"fingerprint", hex.EncodeToString(observed[:]),
		"duration", time.Since(start),
	)
	return nil
}

func waitForRunning(parent context.Context, cfg config.Config, hub Hub, logger *slog.Logger) error {
	rebootTimeout := cfg.RebootTimeout
	if rebootTimeout <= 0 {
		rebootTimeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(parent, rebootTimeout)
	defer cancel()

	interval := cfg.PollInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}

	var lastErr error
	var lastRelogin time.Time
	observationStart := time.Now()
	grace := cfg.StatusObservationGrace
	if grace <= 0 {
		grace = statusObservationGrace
	}
	sawPostRebootState := false

	for {
		attemptCtx, cancelAttempt := context.WithTimeout(ctx, statusAttemptTimeout)
		status, err := hub.Status(attemptCtx)
		cancelAttempt()

		if err == nil {
			if strings.EqualFold(status.Status, "running") {
				if sawPostRebootState || time.Since(observationStart) >= grace {
					if !sawPostRebootState {
						logger.Warn("hub still reported running after reboot; proceeding after observation grace",
							"grace", grace)
					}
					logger.Info("hub is running", "server_init_percentage", status.ServerInitPercentage.Float64())
					return nil
				}
				logger.Debug("hub still reports the pre-reboot running state; waiting for reboot to begin")
			} else {
				sawPostRebootState = true
				lastErr = nil
				logger.Debug("hub is not running yet",
					"status", status.Status,
					"server_init_percentage", status.ServerInitPercentage.Float64(),
					"details", status.ServerInitDetails,
				)
			}
		} else {
			sawPostRebootState = true
			lastErr = err
			if errors.Is(err, hubitat.ErrAuth) &&
				(lastRelogin.IsZero() || time.Since(lastRelogin) >= reloginCooldown) {
				lastRelogin = time.Now()
				if loginErr := hub.Login(ctx); loginErr != nil {
					logger.Warn("re-login after reboot failed; continuing to poll", "error", loginErr)
				} else {
					logger.Info("re-login after reboot succeeded")
				}
			}
			logger.Debug("hub status unavailable; retrying", "error", err)
		}

		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("hub did not reach running state within %s (last error: %v): %w",
					rebootTimeout, lastErr, ctx.Err())
			}
			return fmt.Errorf("hub did not reach running state within %s: %w", rebootTimeout, ctx.Err())
		case <-time.After(interval):
		}
	}
}

func exitCodeFor(err error, fallback int) int {
	if errors.Is(err, hubitat.ErrAuth) {
		return ExitAuth
	}
	return fallback
}

func sameFingerprint(a, b [32]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// zeroBytes best-effort clears sensitive material from memory. Go cannot
// guarantee copies made by form encoding are erased.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
