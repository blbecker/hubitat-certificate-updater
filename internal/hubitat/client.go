// Package hubitat implements the Hubitat HTTP wire protocol: cookie-session
// login, certificate upload (modern JSON endpoint with legacy fallback), the UI
// SSL toggle, reboot, and hub status polling.
package hubitat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/benjamin/hubitat-certificate-updater/internal/certutil"
	"github.com/benjamin/hubitat-certificate-updater/internal/config"
)

const (
	maxResponseBody = 1 << 20 // 1 MiB
	maxSnippet      = 256
	maxRedirects    = 10
)

const (
	pathLogin      = "/login"
	pathCertPage   = "/hub/advanced/certificate"
	pathSaveJSON   = "/hub/advanced/certificate/saveJson"
	pathSaveLegacy = "/hub/advanced/certificate/save"
	pathToggleSSL  = "/hub/toggleUISSLEnabled"
	pathReboot     = "/hub/reboot"
	pathStatus     = "/hubStatus"
)

// SaveOutcome reports which endpoint handled the upload, any non-fatal
// warning the hub returned, and whether SSL enablement was requested (either
// through the separate toggle endpoint or the legacy form flag).
type SaveOutcome struct {
	Endpoint     string
	Warning      string
	SSLRequested bool
}

// FlexNumber accepts either a JSON number or a quoted number.
type FlexNumber float64

// UnmarshalJSON implements json.Unmarshaler tolerantly.
func (n *FlexNumber) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	s = strings.Trim(s, `"`)
	if s == "" || s == "null" {
		*n = 0
		return nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("invalid number %q", s)
	}
	*n = FlexNumber(f)
	return nil
}

// Float64 returns the numeric value.
func (n FlexNumber) Float64() float64 { return float64(n) }

// Status is the subset of GET /hubStatus used by the updater.
type Status struct {
	Status               string     `json:"status"`
	ServerInitPercentage FlexNumber `json:"serverInitPercentage"`
	ServerInitDetails    string     `json:"serverInitDetails"`
}

// Client talks to one Hubitat hub.
type Client struct {
	base       *url.URL
	cfg        config.Config
	httpClient *http.Client
	jar        http.CookieJar
	log        *slog.Logger
}

// New builds a client with a cookie jar, TLS policy, redirect policy, and the
// configured per-request timeout.
func New(cfg config.Config, logger *slog.Logger) (*Client, error) {
	base, err := url.Parse(cfg.HubBaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse HUB_BASE_URL: %w", err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create cookie jar: %w", err)
	}
	if logger == nil {
		logger = slog.Default()
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: cfg.HubTLSServerName,
	}
	if cfg.HubCAFile != "" {
		pemBytes, err := os.ReadFile(cfg.HubCAFile)
		if err != nil {
			return nil, fmt.Errorf("read HUB_CA_FILE: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("HUB_CA_FILE contains no PEM certificates")
		}
		tlsCfg.RootCAs = roots
		// A configured CA bundle implies chain verification, overriding the
		// skip-verify default.
		tlsCfg.InsecureSkipVerify = false
	} else {
		tlsCfg.InsecureSkipVerify = cfg.HubInsecureSkipVerify
	}

	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     tlsCfg,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}

	client := &http.Client{
		Transport: transport,
		Jar:       jar,
		Timeout:   cfg.HTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("%w: stopped after %d redirects", errRedirectPolicy, maxRedirects)
			}
			if len(via) > 0 {
				prev := via[len(via)-1].URL
				if strings.EqualFold(prev.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") {
					return fmt.Errorf("%w: refusing https-to-http redirect to %q", errRedirectPolicy, req.URL.Host)
				}
				if !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
					return fmt.Errorf("%w: refusing cross-host redirect to %q", errRedirectPolicy, req.URL.Hostname())
				}
			}
			return nil
		},
	}

	return &Client{
		base:       base,
		cfg:        cfg,
		httpClient: client,
		jar:        jar,
		log:        logger,
	}, nil
}

// Login authenticates with the local admin account and establishes a cookie
// session. It first requests the login page so firmware that sets a pre-session
// or CSRF cookie can do so.
func (c *Client) Login(ctx context.Context) error {
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base.JoinPath(pathLogin).String(), nil)
	if err != nil {
		return fmt.Errorf("%w: build login page request: %v", ErrAuth, err)
	}
	getResp, err := c.do(getReq)
	if err != nil {
		return fmt.Errorf("%w: login page request failed: %v", ErrAuth, err)
	}
	drainAndClose(getResp)

	form := url.Values{}
	form.Set("username", c.cfg.HubUsername)
	form.Set("password", c.cfg.HubPassword)
	form.Set("submit", "Login")

	resp, err := c.postForm(ctx, pathLogin, form)
	if err != nil {
		return fmt.Errorf("%w: login request failed: %v", ErrAuth, err)
	}
	defer drainAndClose(resp)

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w: login returned status %d", ErrAuth, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%w: login returned status %d", ErrAuth, resp.StatusCode)
	}
	if resp.Request == nil || resp.Request.URL.Path != "/" {
		return fmt.Errorf("%w: login did not land on the hub root", ErrAuth)
	}
	if err := c.probeAuthenticated(ctx); err != nil {
		return err
	}

	probeURL := *c.base
	probeURL.Path = pathCertPage
	c.log.Debug("hubitat login succeeded", "cookie_count", len(c.jar.Cookies(&probeURL)))
	return nil
}

// probeAuthenticated verifies that the session established by login can access
// a protected page. Missing or non-auth responses are accepted because older
// firmware may not expose the page; the save step will surface real failures.
func (c *Client) probeAuthenticated(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base.JoinPath(pathCertPage).String(), nil)
	if err != nil {
		return fmt.Errorf("%w: build login probe request: %v", ErrAuth, err)
	}
	resp, err := c.do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, errRedirectPolicy) {
			return fmt.Errorf("%w: login probe redirect refused: %v", ErrAuth, err)
		}
		c.log.Warn("login probe failed; accepting login", "error", err)
		return nil
	}
	defer drainAndClose(resp)

	if err := authResponseError(resp); err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		c.log.Debug("login probe endpoint unavailable; accepting login", "status", resp.StatusCode)
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		c.log.Warn("login probe returned a non-auth status; accepting login", "status", resp.StatusCode)
	}
	return nil
}

// SaveCertificate uploads the certificate and key. Depending on HUB_SAVE_API
// it uses the modern JSON endpoint, the legacy form endpoint, or tries JSON
// and falls back on 404/405. SSL_ENABLE_MODE controls the follow-up toggle.
func (c *Client) SaveCertificate(ctx context.Context, certPEM, keyPEM []byte) (SaveOutcome, error) {
	certPEM = certutil.NormalizePEMCRLF(certPEM)
	keyPEM = certutil.NormalizePEMCRLF(keyPEM)

	switch c.cfg.HubSaveAPI {
	case config.SaveAPILegacy:
		return c.saveLegacy(ctx, certPEM, keyPEM)
	case config.SaveAPIJSON:
		return c.saveJSON(ctx, certPEM, keyPEM)
	default:
		outcome, err := c.saveJSON(ctx, certPEM, keyPEM)
		if err == nil {
			return outcome, nil
		}
		if errors.Is(err, ErrUnsupported) {
			c.log.Debug("saveJson unsupported; falling back to legacy endpoint")
			return c.saveLegacy(ctx, certPEM, keyPEM)
		}
		return SaveOutcome{}, err
	}
}

func (c *Client) saveJSON(ctx context.Context, certPEM, keyPEM []byte) (SaveOutcome, error) {
	form := url.Values{}
	form.Set("certificate", string(certPEM))
	form.Set("privateKey", string(keyPEM))

	resp, err := c.postForm(ctx, pathSaveJSON, form)
	if err != nil {
		return SaveOutcome{}, fmt.Errorf("save certificate (json): %w", err)
	}
	body, readErr := readCapped(resp.Body, maxResponseBody)
	drainAndClose(resp)
	if readErr != nil {
		return SaveOutcome{}, fmt.Errorf("save certificate (json): read response: %w", readErr)
	}
	if err := authResponseError(resp); err != nil {
		return SaveOutcome{}, err
	}

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return SaveOutcome{}, fmt.Errorf("%w: saveJson returned status %d", ErrUnsupported, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return SaveOutcome{}, &SaveError{
			Operation:  "save certificate (json)",
			StatusCode: resp.StatusCode,
			Snippet:    snippet(body),
		}
	}

	outcome := SaveOutcome{Endpoint: "json", Warning: saveWarning(body)}
	if c.cfg.SSLEnableMode == config.SSLEnableAuto || c.cfg.SSLEnableMode == config.SSLEnableAlways {
		if err := c.toggleUISSL(ctx); err != nil {
			switch {
			case c.cfg.SSLEnableMode == config.SSLEnableAlways && errors.Is(err, ErrUnsupported):
				outcome.Warning = appendWarning(outcome.Warning, err.Error())
			case errors.Is(err, ErrUnsupported):
				// The JSON save succeeded but the toggle endpoint is absent.
				// Fall back to the legacy form, which enables SSL itself.
				return SaveOutcome{}, fmt.Errorf("%w: saveJson succeeded but toggle UI SSL is unsupported: %v", ErrUnsupported, err)
			default:
				return SaveOutcome{}, err
			}
		} else {
			outcome.SSLRequested = true
		}
	}
	return outcome, nil
}

func (c *Client) saveLegacy(ctx context.Context, certPEM, keyPEM []byte) (SaveOutcome, error) {
	form := url.Values{}
	form.Set("certificate", string(certPEM))
	form.Set("privateKey", string(keyPEM))
	form.Set("_action_update", "Save key pair")
	if c.cfg.SSLEnableMode != config.SSLEnableNever {
		form.Set("toggleSSLEnableFlag", "on")
	}

	resp, err := c.postForm(ctx, pathSaveLegacy, form)
	if err != nil {
		return SaveOutcome{}, fmt.Errorf("save certificate (legacy): %w", err)
	}
	body, readErr := readCapped(resp.Body, maxResponseBody)
	drainAndClose(resp)
	if readErr != nil {
		return SaveOutcome{}, fmt.Errorf("save certificate (legacy): read response: %w", readErr)
	}
	if err := authResponseError(resp); err != nil {
		return SaveOutcome{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return SaveOutcome{}, &SaveError{
			Operation:  "save certificate (legacy)",
			StatusCode: resp.StatusCode,
			Snippet:    snippet(body),
		}
	}

	outcome := SaveOutcome{
		Endpoint:     "legacy",
		Warning:      saveWarning(body),
		SSLRequested: c.cfg.SSLEnableMode != config.SSLEnableNever,
	}
	// The legacy form itself requests SSL enablement via toggleSSLEnableFlag;
	// there is no separate toggle call.
	return outcome, nil
}

func (c *Client) toggleUISSL(ctx context.Context) error {
	const body = `{"toggleSSLEnableFlag": true}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.JoinPath(pathToggleSSL).String(), strings.NewReader(body))
	if err != nil {
		return fmt.Errorf("toggle UI SSL: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.do(req)
	if err != nil {
		return fmt.Errorf("toggle UI SSL: %w", err)
	}
	respBody, readErr := readCapped(resp.Body, maxResponseBody)
	drainAndClose(resp)
	if readErr != nil {
		return fmt.Errorf("toggle UI SSL: read response: %w", readErr)
	}
	if err := authResponseError(resp); err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return fmt.Errorf("%w: toggle UI SSL returned status %d", ErrUnsupported, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &SaveError{
			Operation:  "toggle UI SSL",
			StatusCode: resp.StatusCode,
			Snippet:    snippet(respBody),
		}
	}
	return nil
}

// Reboot requests a hub reboot. A dropped connection, EOF, or per-call timeout
// is treated as "reboot initiated" because the hub may close the connection
// while restarting.
func (c *Client) Reboot(ctx context.Context) error {
	const body = `{"rebuildDatabase":false,"purgeLogs":false}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.JoinPath(pathReboot).String(), strings.NewReader(body))
	if err != nil {
		return fmt.Errorf("reboot: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if isRebootDrop(err) {
			c.log.Debug("reboot connection dropped; treating as initiated")
			return nil
		}
		return fmt.Errorf("reboot: %w", err)
	}
	respBody, readErr := readCapped(resp.Body, maxResponseBody)
	drainAndClose(resp)
	if readErr != nil {
		if isRebootDrop(readErr) {
			return nil
		}
		return fmt.Errorf("reboot: read response: %w", readErr)
	}
	if err := authResponseError(resp); err != nil {
		return err
	}
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		return nil
	}
	return &RebootError{StatusCode: resp.StatusCode, Snippet: snippet(respBody)}
}

// Status fetches and decodes GET /hubStatus.
func (c *Client) Status(ctx context.Context) (Status, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base.JoinPath(pathStatus).String(), nil)
	if err != nil {
		return Status{}, fmt.Errorf("status request: %w", err)
	}
	resp, err := c.do(req)
	if err != nil {
		return Status{}, fmt.Errorf("status: %w", err)
	}
	body, readErr := readCapped(resp.Body, maxResponseBody)
	drainAndClose(resp)
	if readErr != nil {
		return Status{}, fmt.Errorf("status: read response: %w", readErr)
	}
	if err := authResponseError(resp); err != nil {
		return Status{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Status{}, &SaveError{
			Operation:  "status",
			StatusCode: resp.StatusCode,
			Snippet:    snippet(body),
		}
	}
	var st Status
	if err := json.Unmarshal(body, &st); err != nil {
		return Status{}, fmt.Errorf("status: decode response: %w", err)
	}
	return st, nil
}

func (c *Client) postForm(ctx context.Context, path string, values url.Values) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.JoinPath(path).String(), strings.NewReader(values.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.do(req)
}

func (c *Client) do(req *http.Request) (*http.Response, error) {
	start := time.Now()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.log.Debug("hubitat request failed", "method", req.Method, "path", req.URL.Path, "duration", time.Since(start))
		return nil, err
	}
	c.log.Debug("hubitat request",
		"method", req.Method,
		"path", req.URL.Path,
		"status", resp.StatusCode,
		"duration", time.Since(start),
	)
	return resp, nil
}

func readCapped(r io.Reader, max int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, max))
}

func drainAndClose(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBody))
	_ = resp.Body.Close()
}

func snippet(body []byte) string {
	if len(body) > maxSnippet {
		body = body[:maxSnippet]
	}
	s := string(body)
	if strings.Contains(s, "-----BEGIN") || strings.Contains(s, "PRIVATE KEY") {
		return "[redacted PEM]"
	}
	return strings.TrimSpace(s)
}

func saveWarning(body []byte) string {
	if strings.Contains(strings.ToLower(string(body)), "unable to save key pair") {
		return `hub reported "unable to save key pair" despite a 2xx response`
	}
	return ""
}

// authResponseError classifies a response as an authentication failure when the
// hub rejects the session or redirects it to the login page.
func authResponseError(resp *http.Response) error {
	if resp == nil {
		return nil
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w: authentication required (status %d)", ErrAuth, resp.StatusCode)
	}
	if resp.Request != nil && isLoginPath(resp.Request.URL.Path) {
		return fmt.Errorf("%w: hub redirected to the login page", ErrAuth)
	}
	return nil
}

func isLoginPath(path string) bool {
	return strings.Contains(strings.ToLower(path), "login")
}

func appendWarning(existing, next string) string {
	if existing == "" {
		return next
	}
	return existing + "; " + next
}

func isRebootDrop(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Err != nil && strings.Contains(opErr.Err.Error(), "connection reset") {
		return true
	}
	return false
}
