package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/benjamin/hubitat-certificate-updater/internal/certutil"
	"github.com/benjamin/hubitat-certificate-updater/internal/config"
	"github.com/benjamin/hubitat-certificate-updater/internal/hubitat"
	"github.com/benjamin/hubitat-certificate-updater/internal/runner"
	"github.com/benjamin/hubitat-certificate-updater/internal/verify"
)

// version is set via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Getenv, os.Stdout))
}

// run wires configuration, logging, certificate preflight, the HTTP client,
// the TLS prober, and the runner. It returns the process exit code; os.Exit is
// only called from main.
func run(getenv func(string) string, out io.Writer) int {
	cfg, err := config.Load(getenv)
	if err != nil {
		logger := slog.New(slog.NewTextHandler(out, nil))
		logger.Error("configuration error", "error", err, "exit_code", runner.ExitConfig)
		return runner.ExitConfig
	}

	logger := newLogger(cfg, out)
	for _, warning := range cfg.Warnings {
		logger.Warn(warning)
	}

	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signalCtx, cfg.TotalTimeout)
	defer cancel()

	material, loadWarnings, err := certutil.Load(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		logger.Error("certificate preflight failed", "error", err, "exit_code", runner.ExitConfig)
		return runner.ExitConfig
	}
	validateWarnings, err := certutil.Validate(material, certutil.ValidateOptions{
		ServerName:       cfg.HubTLSServerName,
		AllowSANMismatch: cfg.AllowSANMismatch,
		StrictChain:      cfg.StrictChain,
		MinValidity:      cfg.MinCertValidity,
	})
	if err != nil {
		logger.Error("certificate preflight failed", "error", err, "exit_code", runner.ExitConfig)
		return runner.ExitConfig
	}
	material.Warnings = append(loadWarnings, validateWarnings...)
	for _, warning := range material.Warnings {
		logger.Warn("certificate preflight warning", "warning", warning)
	}

	logger.Info("configuration loaded",
		"version", buildVersion(),
		"hub", cfg.HubBaseURL,
		"tls_addr", cfg.HubTLSAddr,
		"tls_server_name", cfg.HubTLSServerName,
		"fingerprint", hex.EncodeToString(material.Fingerprint[:]),
		"subject", material.Leaf.Subject.String(),
		"dns_names", material.Leaf.DNSNames,
		"not_after", material.Leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z07:00"),
	)

	hub, err := hubitat.New(cfg, logger)
	if err != nil {
		logger.Error("initialize hub client", "error", err, "exit_code", runner.ExitConfig)
		return runner.ExitConfig
	}

	roots, err := loadTrustRoots(cfg)
	if err != nil {
		logger.Error("initialize trust roots", "error", err, "exit_code", runner.ExitConfig)
		return runner.ExitConfig
	}
	prober := &verify.Prober{
		Addr:         cfg.HubTLSAddr,
		ServerName:   cfg.HubTLSServerName,
		Roots:        roots,
		TrustChain:   cfg.VerifyTrustChain,
		DialTimeout:  cfg.HTTPTimeout,
		PollInterval: cfg.VerifyPollInterval,
		Logger:       logger,
	}

	if err := runner.Run(ctx, cfg, material, hub, prober, logger); err != nil {
		code := runner.ExitInternal
		var stepErr *runner.StepError
		if errors.As(err, &stepErr) {
			code = stepErr.Code
		}
		logger.Error("certificate update failed", "error", err, "exit_code", code)
		return code
	}

	logger.Info("certificate update succeeded", "exit_code", runner.ExitOK)
	return runner.ExitOK
}

func newLogger(cfg config.Config, out io.Writer) *slog.Logger {
	level := slog.LevelInfo
	switch cfg.LogLevel {
	case config.LogLevelDebug:
		level = slog.LevelDebug
	case config.LogLevelWarn:
		level = slog.LevelWarn
	case config.LogLevelError:
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	if cfg.LogFormat == config.LogFormatJSON {
		return slog.New(slog.NewJSONHandler(out, opts))
	}
	return slog.New(slog.NewTextHandler(out, opts))
}

func loadTrustRoots(cfg config.Config) (*x509.CertPool, error) {
	if !cfg.VerifyTrustChain {
		return nil, nil
	}
	if cfg.HubCAFile != "" {
		pemBytes, err := os.ReadFile(cfg.HubCAFile)
		if err != nil {
			return nil, fmt.Errorf("read HUB_CA_FILE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("HUB_CA_FILE contains no PEM certificates")
		}
		return pool, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system CA pool: %w", err)
	}
	return pool, nil
}

func buildVersion() string {
	if version != "" && version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	if version == "" {
		return "dev"
	}
	return version
}
