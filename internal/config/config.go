// Package config parses and validates the updater's environment-variable
// contract. It performs no network or filesystem access and keeps no global
// state, so tests can supply a getenv function backed by a map.
package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SaveAPI selects which Hubitat certificate save endpoint is used.
type SaveAPI string

const (
	SaveAPIAuto   SaveAPI = "auto"
	SaveAPIJSON   SaveAPI = "json"
	SaveAPILegacy SaveAPI = "legacy"
)

// SSLEnableMode controls whether the UI SSL toggle is invoked.
type SSLEnableMode string

const (
	SSLEnableAuto   SSLEnableMode = "auto"
	SSLEnableAlways SSLEnableMode = "always"
	SSLEnableNever  SSLEnableMode = "never"
)

// LogLevel is a validated textual log level.
type LogLevel string

const (
	LogLevelDebug LogLevel = "debug"
	LogLevelInfo  LogLevel = "info"
	LogLevelWarn  LogLevel = "warn"
	LogLevelError LogLevel = "error"
)

// LogFormat is a validated log output format.
type LogFormat string

const (
	LogFormatText LogFormat = "text"
	LogFormatJSON LogFormat = "json"
)

// Default paths for the Kubernetes TLS Secret mount.
const (
	DefaultTLSCertFile = "/tls/tls.crt"
	DefaultTLSKeyFile  = "/tls/tls.key"
)

// Config is the complete, validated runtime configuration.
type Config struct {
	HubBaseURL  string
	HubUsername string
	HubPassword string

	TLSCertFile string
	TLSKeyFile  string

	HubInsecureSkipVerify bool
	HubCAFile             string
	HubTLSAddr            string
	HubTLSServerName      string

	SkipIfMatch      bool
	DryRun           bool
	HubSaveAPI       SaveAPI
	SSLEnableMode    SSLEnableMode
	AllowSANMismatch bool
	StrictChain      bool
	VerifyTrustChain bool
	MinCertValidity  time.Duration

	HTTPTimeout        time.Duration
	RebootTimeout      time.Duration
	VerifyTimeout      time.Duration
	PollInterval       time.Duration
	VerifyPollInterval time.Duration
	RebootDelay        time.Duration
	TotalTimeout       time.Duration

	// StatusObservationGrace is how long the runner waits for a reboot to
	// visibly interrupt the pre-reboot "running" state before accepting it.
	// Zero uses the runner default. It is not an environment variable.
	StatusObservationGrace time.Duration

	LogLevel  LogLevel
	LogFormat LogFormat

	// Warnings contains non-fatal configuration observations.
	Warnings []string
}

// Load reads the environment through getenv, applies defaults, validates, and
// derives the TLS probe address and server name. The returned error names the
// offending variable and never contains a secret value.
func Load(getenv func(string) string) (Config, error) {
	var cfg Config

	rawBaseURL := strings.TrimSpace(getenv("HUB_BASE_URL"))
	if rawBaseURL == "" {
		return Config{}, fmt.Errorf("HUB_BASE_URL: required")
	}
	baseURL, scheme, host, err := parseBaseURL(rawBaseURL)
	if err != nil {
		return Config{}, fmt.Errorf("HUB_BASE_URL: %w", err)
	}
	cfg.HubBaseURL = baseURL

	cfg.HubUsername = getenv("HUB_USERNAME")
	cfg.HubPassword = getenv("HUB_PASSWORD")

	cfg.TLSCertFile = stringVar(getenv, "TLS_CERT_FILE", DefaultTLSCertFile)
	cfg.TLSKeyFile = stringVar(getenv, "TLS_KEY_FILE", DefaultTLSKeyFile)

	cfg.SkipIfMatch, err = boolVar(getenv, "SKIP_IF_MATCH", true)
	if err != nil {
		return Config{}, err
	}
	cfg.DryRun, err = boolVar(getenv, "DRY_RUN", false)
	if err != nil {
		return Config{}, err
	}
	cfg.HubInsecureSkipVerify, err = boolVar(getenv, "HUB_INSECURE_SKIP_VERIFY", true)
	if err != nil {
		return Config{}, err
	}
	cfg.AllowSANMismatch, err = boolVar(getenv, "ALLOW_SAN_MISMATCH", false)
	if err != nil {
		return Config{}, err
	}
	cfg.StrictChain, err = boolVar(getenv, "STRICT_CHAIN", false)
	if err != nil {
		return Config{}, err
	}
	cfg.VerifyTrustChain, err = boolVar(getenv, "VERIFY_TRUST_CHAIN", false)
	if err != nil {
		return Config{}, err
	}

	cfg.HubCAFile = stringVar(getenv, "HUB_CA_FILE", "")

	cfg.HubSaveAPI, err = saveAPIVar(getenv)
	if err != nil {
		return Config{}, err
	}
	cfg.SSLEnableMode, err = sslEnableModeVar(getenv)
	if err != nil {
		return Config{}, err
	}
	cfg.LogLevel, err = logLevelVar(getenv)
	if err != nil {
		return Config{}, err
	}
	cfg.LogFormat, err = logFormatVar(getenv)
	if err != nil {
		return Config{}, err
	}

	cfg.MinCertValidity, err = durationVar(getenv, "MIN_CERT_VALIDITY", 0, true)
	if err != nil {
		return Config{}, err
	}
	cfg.HTTPTimeout, err = durationVar(getenv, "HTTP_TIMEOUT", 30*time.Second, false)
	if err != nil {
		return Config{}, err
	}
	cfg.RebootTimeout, err = durationVar(getenv, "REBOOT_TIMEOUT", 5*time.Minute, false)
	if err != nil {
		return Config{}, err
	}
	cfg.VerifyTimeout, err = durationVar(getenv, "VERIFY_TIMEOUT", 2*time.Minute, false)
	if err != nil {
		return Config{}, err
	}
	cfg.PollInterval, err = durationVar(getenv, "POLL_INTERVAL", 5*time.Second, false)
	if err != nil {
		return Config{}, err
	}
	cfg.VerifyPollInterval, err = durationVar(getenv, "VERIFY_POLL_INTERVAL", 3*time.Second, false)
	if err != nil {
		return Config{}, err
	}
	cfg.RebootDelay, err = durationVar(getenv, "REBOOT_DELAY", 2*time.Second, true)
	if err != nil {
		return Config{}, err
	}
	cfg.TotalTimeout, err = durationVar(getenv, "TOTAL_TIMEOUT", 10*time.Minute, false)
	if err != nil {
		return Config{}, err
	}

	cfg.HubTLSServerName = stringVar(getenv, "HUB_TLS_SERVER_NAME", host)
	if strings.TrimSpace(cfg.HubTLSServerName) == "" {
		return Config{}, fmt.Errorf("HUB_TLS_SERVER_NAME: must not be empty")
	}

	if rawAddr := strings.TrimSpace(getenv("HUB_TLS_ADDR")); rawAddr != "" {
		if err := validateHostPort(rawAddr); err != nil {
			return Config{}, fmt.Errorf("HUB_TLS_ADDR: %w", err)
		}
		cfg.HubTLSAddr = rawAddr
	} else {
		port := "443"
		if u, parseErr := url.Parse(baseURL); parseErr == nil && u.Port() != "" && scheme == "https" {
			port = u.Port()
		}
		cfg.HubTLSAddr = net.JoinHostPort(host, port)
	}

	if !cfg.DryRun {
		if cfg.HubUsername == "" {
			return Config{}, fmt.Errorf("HUB_USERNAME: required unless DRY_RUN=true")
		}
		if cfg.HubPassword == "" {
			return Config{}, fmt.Errorf("HUB_PASSWORD: required unless DRY_RUN=true")
		}
	}

	if scheme == "http" {
		cfg.Warnings = append(cfg.Warnings, "HUB_BASE_URL uses http; API traffic is not encrypted")
	}
	if cfg.TotalTimeout <= cfg.RebootTimeout+cfg.VerifyTimeout {
		cfg.Warnings = append(cfg.Warnings,
			"TOTAL_TIMEOUT is not greater than REBOOT_TIMEOUT+VERIFY_TIMEOUT; the overall budget may cut verification short")
	}

	return cfg, nil
}

// Redacted returns a human-readable summary that shows only the presence of
// credentials. It is safe to log.
func (c Config) Redacted() string {
	return fmt.Sprintf(
		"hub=%s cert=%s key=%s user=%s password=%s skip_if_match=%t dry_run=%t save_api=%s ssl_enable=%s log=%s/%s",
		c.HubBaseURL, c.TLSCertFile, c.TLSKeyFile,
		presence(c.HubUsername), presence(c.HubPassword),
		c.SkipIfMatch, c.DryRun, c.HubSaveAPI, c.SSLEnableMode, c.LogLevel, c.LogFormat,
	)
}

// String implements fmt.Stringer and never exposes credentials.
func (c Config) String() string { return c.Redacted() }

func presence(s string) string {
	if s == "" {
		return "unset"
	}
	return "set"
}

func stringVar(getenv func(string) string, key, def string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return def
}

func boolVar(getenv func(string) string, key string, def bool) (bool, error) {
	raw := getenv(key)
	if raw == "" {
		return def, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s: invalid boolean %q", key, raw)
	}
	return v, nil
}

func durationVar(getenv func(string) string, key string, def time.Duration, allowZero bool) (time.Duration, error) {
	raw := getenv(key)
	if raw == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid duration %q", key, raw)
	}
	if d < 0 || (d == 0 && !allowZero) {
		return 0, fmt.Errorf("%s: duration must be greater than zero", key)
	}
	return d, nil
}

func saveAPIVar(getenv func(string) string) (SaveAPI, error) {
	raw := strings.ToLower(strings.TrimSpace(getenv("HUB_SAVE_API")))
	if raw == "" {
		return SaveAPIAuto, nil
	}
	switch v := SaveAPI(raw); v {
	case SaveAPIAuto, SaveAPIJSON, SaveAPILegacy:
		return v, nil
	default:
		return "", fmt.Errorf("HUB_SAVE_API: invalid value %q (want auto, json, or legacy)", raw)
	}
}

func sslEnableModeVar(getenv func(string) string) (SSLEnableMode, error) {
	raw := strings.ToLower(strings.TrimSpace(getenv("SSL_ENABLE_MODE")))
	if raw == "" {
		return SSLEnableAuto, nil
	}
	switch v := SSLEnableMode(raw); v {
	case SSLEnableAuto, SSLEnableAlways, SSLEnableNever:
		return v, nil
	default:
		return "", fmt.Errorf("SSL_ENABLE_MODE: invalid value %q (want auto, always, or never)", raw)
	}
}

func logLevelVar(getenv func(string) string) (LogLevel, error) {
	raw := strings.ToLower(strings.TrimSpace(getenv("LOG_LEVEL")))
	if raw == "" {
		return LogLevelInfo, nil
	}
	switch v := LogLevel(raw); v {
	case LogLevelDebug, LogLevelInfo, LogLevelWarn, LogLevelError:
		return v, nil
	default:
		return "", fmt.Errorf("LOG_LEVEL: invalid value %q (want debug, info, warn, or error)", raw)
	}
}

func logFormatVar(getenv func(string) string) (LogFormat, error) {
	raw := strings.ToLower(strings.TrimSpace(getenv("LOG_FORMAT")))
	if raw == "" {
		return LogFormatText, nil
	}
	switch v := LogFormat(raw); v {
	case LogFormatText, LogFormatJSON:
		return v, nil
	default:
		return "", fmt.Errorf("LOG_FORMAT: invalid value %q (want text or json)", raw)
	}
}

// parseBaseURL validates a Hubitat base URL and returns the normalized base
// (no trailing slash), the scheme, and the hostname.
func parseBaseURL(raw string) (base, scheme, host string, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", "", fmt.Errorf("malformed URL: %w", err)
	}
	if u.Opaque != "" {
		return "", "", "", fmt.Errorf("opaque URLs are not supported")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", "", fmt.Errorf("scheme must be http or https")
	}
	if u.Host == "" {
		return "", "", "", fmt.Errorf("host is required")
	}
	if u.User != nil {
		return "", "", "", fmt.Errorf("userinfo is not allowed")
	}
	if u.Path != "" && u.Path != "/" {
		return "", "", "", fmt.Errorf("path is not allowed")
	}
	if u.RawQuery != "" {
		return "", "", "", fmt.Errorf("query is not allowed")
	}
	if u.Fragment != "" {
		return "", "", "", fmt.Errorf("fragment is not allowed")
	}
	host = u.Hostname()
	if host == "" {
		return "", "", "", fmt.Errorf("host is required")
	}
	return u.Scheme + "://" + u.Host, u.Scheme, host, nil
}

func validateHostPort(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("must be host:port: %w", err)
	}
	if host == "" {
		return fmt.Errorf("host is required")
	}
	if port == "" {
		return fmt.Errorf("port is required")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("port must be an integer between 1 and 65535")
	}
	return nil
}
