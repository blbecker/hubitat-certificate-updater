package config

import (
	"strings"
	"testing"
	"time"
)

func getenvFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func baseEnv() map[string]string {
	return map[string]string{
		"HUB_BASE_URL": "https://hub.example.test",
		"HUB_USERNAME": "admin",
		"HUB_PASSWORD": "secret",
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(getenvFrom(baseEnv()))
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	checks := []struct {
		name string
		got  any
		want any
	}{
		{"HubBaseURL", cfg.HubBaseURL, "https://hub.example.test"},
		{"HubUsername", cfg.HubUsername, "admin"},
		{"HubPassword", cfg.HubPassword, "secret"},
		{"TLSCertFile", cfg.TLSCertFile, DefaultTLSCertFile},
		{"TLSKeyFile", cfg.TLSKeyFile, DefaultTLSKeyFile},
		{"HubInsecureSkipVerify", cfg.HubInsecureSkipVerify, true},
		{"HubTLSAddr", cfg.HubTLSAddr, "hub.example.test:443"},
		{"HubTLSServerName", cfg.HubTLSServerName, "hub.example.test"},
		{"SkipIfMatch", cfg.SkipIfMatch, true},
		{"DryRun", cfg.DryRun, false},
		{"HubSaveAPI", cfg.HubSaveAPI, SaveAPIAuto},
		{"SSLEnableMode", cfg.SSLEnableMode, SSLEnableAuto},
		{"AllowSANMismatch", cfg.AllowSANMismatch, false},
		{"StrictChain", cfg.StrictChain, false},
		{"VerifyTrustChain", cfg.VerifyTrustChain, false},
		{"MinCertValidity", cfg.MinCertValidity, time.Duration(0)},
		{"HTTPTimeout", cfg.HTTPTimeout, 30 * time.Second},
		{"RebootTimeout", cfg.RebootTimeout, 5 * time.Minute},
		{"VerifyTimeout", cfg.VerifyTimeout, 2 * time.Minute},
		{"PollInterval", cfg.PollInterval, 5 * time.Second},
		{"VerifyPollInterval", cfg.VerifyPollInterval, 3 * time.Second},
		{"RebootDelay", cfg.RebootDelay, 2 * time.Second},
		{"TotalTimeout", cfg.TotalTimeout, 10 * time.Minute},
		{"LogLevel", cfg.LogLevel, LogLevelInfo},
		{"LogFormat", cfg.LogFormat, LogFormatText},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}

	if len(cfg.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", cfg.Warnings)
	}
}

func TestLoadInvalid(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(map[string]string)
		wantSub string
	}{
		{"missing base url", func(m map[string]string) { delete(m, "HUB_BASE_URL") }, "HUB_BASE_URL"},
		{"missing username", func(m map[string]string) { delete(m, "HUB_USERNAME") }, "HUB_USERNAME"},
		{"missing password", func(m map[string]string) { delete(m, "HUB_PASSWORD") }, "HUB_PASSWORD"},
		{"bad scheme", func(m map[string]string) { m["HUB_BASE_URL"] = "ftp://hub" }, "scheme"},
		{"missing host", func(m map[string]string) { m["HUB_BASE_URL"] = "https://" }, "host"},
		{"userinfo", func(m map[string]string) { m["HUB_BASE_URL"] = "https://u:p@hub" }, "userinfo"},
		{"path", func(m map[string]string) { m["HUB_BASE_URL"] = "https://hub/path" }, "path"},
		{"query", func(m map[string]string) { m["HUB_BASE_URL"] = "https://hub?x=1" }, "query"},
		{"fragment", func(m map[string]string) { m["HUB_BASE_URL"] = "https://hub#x" }, "fragment"},
		{"bad bool", func(m map[string]string) { m["SKIP_IF_MATCH"] = "maybe" }, "SKIP_IF_MATCH"},
		{"bad duration", func(m map[string]string) { m["HTTP_TIMEOUT"] = "30" }, "HTTP_TIMEOUT"},
		{"negative duration", func(m map[string]string) { m["VERIFY_TIMEOUT"] = "-1s" }, "VERIFY_TIMEOUT"},
		{"zero duration", func(m map[string]string) { m["POLL_INTERVAL"] = "0s" }, "POLL_INTERVAL"},
		{"negative min validity", func(m map[string]string) { m["MIN_CERT_VALIDITY"] = "-1h" }, "MIN_CERT_VALIDITY"},
		{"bad save api", func(m map[string]string) { m["HUB_SAVE_API"] = "sometimes" }, "HUB_SAVE_API"},
		{"bad ssl mode", func(m map[string]string) { m["SSL_ENABLE_MODE"] = "sometimes" }, "SSL_ENABLE_MODE"},
		{"bad log level", func(m map[string]string) { m["LOG_LEVEL"] = "verbose" }, "LOG_LEVEL"},
		{"bad log format", func(m map[string]string) { m["LOG_FORMAT"] = "xml" }, "LOG_FORMAT"},
		{"bad tls addr", func(m map[string]string) { m["HUB_TLS_ADDR"] = "hub-only" }, "HUB_TLS_ADDR"},
		{"bad tls addr port", func(m map[string]string) { m["HUB_TLS_ADDR"] = "hub:99999" }, "HUB_TLS_ADDR"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := baseEnv()
			tc.mutate(m)
			_, err := Load(getenvFrom(m))
			if err == nil {
				t.Fatalf("Load() succeeded, want error containing %q", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("Load() error = %q, want substring %q", err, tc.wantSub)
			}
		})
	}
}

func TestLoadDryRunAllowsMissingCredentials(t *testing.T) {
	m := map[string]string{"HUB_BASE_URL": "https://hub.example.test", "DRY_RUN": "true"}
	cfg, err := Load(getenvFrom(m))
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if !cfg.DryRun {
		t.Fatal("DryRun = false, want true")
	}
	if cfg.HubUsername != "" || cfg.HubPassword != "" {
		t.Fatal("credentials unexpectedly set")
	}
}

func TestLoadURLNormalization(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		wantBase string
		wantAddr string
	}{
		{"trailing slash", "https://hub.example.test/", "https://hub.example.test", "hub.example.test:443"},
		{"custom port", "https://hub.example.test:8443/", "https://hub.example.test:8443", "hub.example.test:8443"},
		{"http", "http://hub.example.test", "http://hub.example.test", "hub.example.test:443"},
		{"http custom port", "http://hub.example.test:8080", "http://hub.example.test:8080", "hub.example.test:443"},
		{"ipv6", "https://[::1]:8443", "https://[::1]:8443", "[::1]:8443"},
		{"ipv6 default port", "https://[::1]", "https://[::1]", "[::1]:443"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := baseEnv()
			m["HUB_BASE_URL"] = tc.url
			cfg, err := Load(getenvFrom(m))
			if err != nil {
				t.Fatalf("Load() error: %v", err)
			}
			if cfg.HubBaseURL != tc.wantBase {
				t.Errorf("HubBaseURL = %q, want %q", cfg.HubBaseURL, tc.wantBase)
			}
			if cfg.HubTLSAddr != tc.wantAddr {
				t.Errorf("HubTLSAddr = %q, want %q", cfg.HubTLSAddr, tc.wantAddr)
			}
		})
	}
}

func TestLoadExplicitTLSAddrOverridesHTTPBase(t *testing.T) {
	m := baseEnv()
	m["HUB_BASE_URL"] = "http://hub.example.test:8080"
	m["HUB_TLS_ADDR"] = "hub.example.test:8443"
	cfg, err := Load(getenvFrom(m))
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.HubTLSAddr != "hub.example.test:8443" {
		t.Fatalf("HubTLSAddr = %q, want explicit value", cfg.HubTLSAddr)
	}
}

func TestLoadOverrides(t *testing.T) {
	m := baseEnv()
	m["HUB_TLS_ADDR"] = "10.0.0.5:8443"
	m["HUB_TLS_SERVER_NAME"] = "hubitat.internal"
	m["SKIP_IF_MATCH"] = "false"
	m["DRY_RUN"] = "true"
	m["HUB_SAVE_API"] = "legacy"
	m["SSL_ENABLE_MODE"] = "always"
	m["ALLOW_SAN_MISMATCH"] = "true"
	m["STRICT_CHAIN"] = "true"
	m["VERIFY_TRUST_CHAIN"] = "true"
	m["MIN_CERT_VALIDITY"] = "720h"
	m["LOG_LEVEL"] = "DEBUG"
	m["LOG_FORMAT"] = "JSON"

	cfg, err := Load(getenvFrom(m))
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.HubTLSAddr != "10.0.0.5:8443" {
		t.Errorf("HubTLSAddr = %q", cfg.HubTLSAddr)
	}
	if cfg.HubTLSServerName != "hubitat.internal" {
		t.Errorf("HubTLSServerName = %q", cfg.HubTLSServerName)
	}
	if cfg.SkipIfMatch || !cfg.DryRun || cfg.HubSaveAPI != SaveAPILegacy || cfg.SSLEnableMode != SSLEnableAlways {
		t.Error("override flags not applied")
	}
	if !cfg.AllowSANMismatch || !cfg.StrictChain || !cfg.VerifyTrustChain {
		t.Error("boolean overrides not applied")
	}
	if cfg.MinCertValidity != 720*time.Hour {
		t.Errorf("MinCertValidity = %v", cfg.MinCertValidity)
	}
	if cfg.LogLevel != LogLevelDebug || cfg.LogFormat != LogFormatJSON {
		t.Errorf("log settings = %s/%s", cfg.LogLevel, cfg.LogFormat)
	}
}

func TestLoadWarnings(t *testing.T) {
	m := baseEnv()
	m["HUB_BASE_URL"] = "http://hub.example.test"
	m["TOTAL_TIMEOUT"] = "1m"
	m["REBOOT_TIMEOUT"] = "1m"
	m["VERIFY_TIMEOUT"] = "1m"

	cfg, err := Load(getenvFrom(m))
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	joined := strings.Join(cfg.Warnings, "\n")
	if !strings.Contains(joined, "http") {
		t.Errorf("missing http warning: %v", cfg.Warnings)
	}
	if !strings.Contains(joined, "TOTAL_TIMEOUT") {
		t.Errorf("missing total timeout warning: %v", cfg.Warnings)
	}
}

func TestRedacted(t *testing.T) {
	cfg := Config{
		HubBaseURL:  "https://hub.example.test",
		HubUsername: "my-admin",
		HubPassword: "super-secret",
	}
	got := cfg.Redacted()
	if strings.Contains(got, "my-admin") || strings.Contains(got, "super-secret") {
		t.Fatalf("Redacted() leaked credentials: %q", got)
	}
	if !strings.Contains(got, "user=set") || !strings.Contains(got, "password=set") {
		t.Fatalf("Redacted() = %q, want credential presence markers", got)
	}
	if cfg.String() != got {
		t.Fatalf("String() != Redacted()")
	}
}

func TestRedactedUnset(t *testing.T) {
	got := (Config{}).Redacted()
	if !strings.Contains(got, "user=unset") || !strings.Contains(got, "password=unset") {
		t.Fatalf("Redacted() = %q, want unset markers", got)
	}
}
