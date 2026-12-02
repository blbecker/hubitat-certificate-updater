package runner

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blbecker/hubitat-certificate-updater/internal/certutil"
	"github.com/blbecker/hubitat-certificate-updater/internal/config"
	"github.com/blbecker/hubitat-certificate-updater/internal/hubitat"
	"github.com/blbecker/hubitat-certificate-updater/internal/verify"
)

type fakeHub struct {
	loginCalls  int
	saveCalls   int
	rebootCalls int
	statusCalls int

	loginErr  error
	saveErr   error
	rebootErr error

	outcome  hubitat.SaveOutcome
	statusFn func(call int) (hubitat.Status, error)
}

func (f *fakeHub) Login(context.Context) error {
	f.loginCalls++
	return f.loginErr
}

func (f *fakeHub) SaveCertificate(context.Context, []byte, []byte) (hubitat.SaveOutcome, error) {
	f.saveCalls++
	if f.saveErr != nil {
		return hubitat.SaveOutcome{}, f.saveErr
	}
	if f.outcome.Endpoint == "" {
		return hubitat.SaveOutcome{Endpoint: "json"}, nil
	}
	return f.outcome, nil
}

func (f *fakeHub) Reboot(context.Context) error {
	f.rebootCalls++
	return f.rebootErr
}

func (f *fakeHub) Status(context.Context) (hubitat.Status, error) {
	call := f.statusCalls
	f.statusCalls++
	return f.statusFn(call)
}

type fakeProber struct {
	current    [32]byte
	currentErr error
	wait       [32]byte
	waitErr    error
	waitCalls  int
}

func (f *fakeProber) CurrentFingerprint(context.Context) ([32]byte, error) {
	return f.current, f.currentErr
}

func (f *fakeProber) WaitForFingerprint(context.Context, [32]byte) ([32]byte, error) {
	f.waitCalls++
	return f.wait, f.waitErr
}

func testConfig() config.Config {
	return config.Config{
		SkipIfMatch:            true,
		HubSaveAPI:             config.SaveAPIAuto,
		SSLEnableMode:          config.SSLEnableAuto,
		PollInterval:           5 * time.Millisecond,
		RebootTimeout:          300 * time.Millisecond,
		VerifyTimeout:          300 * time.Millisecond,
		VerifyPollInterval:     5 * time.Millisecond,
		StatusObservationGrace: 20 * time.Millisecond,
	}
}

func testMaterial(fp [32]byte) *certutil.Material {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "hub.example.test"},
		DNSNames: []string{"hub.example.test"},
		NotAfter: time.Now().Add(24 * time.Hour),
		Raw:      []byte("leaf"),
	}
	return &certutil.Material{
		Leaf:          cert,
		Chain:         []*x509.Certificate{cert},
		CertPEM:       []byte("cert"),
		KeyPEM:        []byte("key"),
		SubmitCertPEM: []byte("cert\r\n"),
		Fingerprint:   fp,
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func runningHub() *fakeHub {
	return &fakeHub{
		statusFn: func(int) (hubitat.Status, error) {
			return hubitat.Status{Status: "running", ServerInitPercentage: 100}, nil
		},
	}
}

func exitCode(err error) int {
	var step *StepError
	if errors.As(err, &step) {
		return step.Code
	}
	return -1
}

func TestRunSkipsWhenAlreadyCurrent(t *testing.T) {
	fp := [32]byte{1, 2, 3}
	cfg := testConfig()
	hub := runningHub()
	prober := &fakeProber{current: fp}

	if err := Run(context.Background(), cfg, testMaterial(fp), hub, prober, discardLogger()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if hub.loginCalls != 0 || hub.saveCalls != 0 || hub.rebootCalls != 0 {
		t.Fatalf("unexpected mutating calls: login=%d save=%d reboot=%d",
			hub.loginCalls, hub.saveCalls, hub.rebootCalls)
	}
	if prober.waitCalls != 0 {
		t.Fatalf("WaitForFingerprint called %d times, want 0", prober.waitCalls)
	}
}

func TestRunFullSequenceWhenSkipDisabled(t *testing.T) {
	fp := [32]byte{4, 5, 6}
	cfg := testConfig()
	cfg.SkipIfMatch = false
	hub := runningHub()
	prober := &fakeProber{current: fp, wait: fp}

	if err := Run(context.Background(), cfg, testMaterial(fp), hub, prober, discardLogger()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if hub.loginCalls != 1 || hub.saveCalls != 1 || hub.rebootCalls != 1 {
		t.Fatalf("calls = login:%d save:%d reboot:%d, want 1 each",
			hub.loginCalls, hub.saveCalls, hub.rebootCalls)
	}
	if prober.waitCalls != 1 {
		t.Fatalf("WaitForFingerprint calls = %d, want 1", prober.waitCalls)
	}
}

func TestRunSaveFailureDoesNotReboot(t *testing.T) {
	fp := [32]byte{7}
	hub := runningHub()
	hub.saveErr = &hubitat.SaveError{Operation: "save certificate (json)", StatusCode: 500}
	prober := &fakeProber{}

	err := Run(context.Background(), testConfig(), testMaterial(fp), hub, prober, discardLogger())
	if err == nil {
		t.Fatal("Run() succeeded, want save error")
	}
	if got := exitCode(err); got != ExitSave {
		t.Fatalf("exit code = %d, want %d", got, ExitSave)
	}
	if hub.rebootCalls != 0 {
		t.Fatalf("Reboot called %d times after save failure, want 0", hub.rebootCalls)
	}
	if prober.waitCalls != 0 {
		t.Fatalf("verification attempted after save failure")
	}
}

func TestRunToggleFailureDoesNotReboot(t *testing.T) {
	fp := [32]byte{8}
	hub := runningHub()
	hub.saveErr = &hubitat.SaveError{Operation: "toggle UI SSL", StatusCode: 500}

	err := Run(context.Background(), testConfig(), testMaterial(fp), hub, &fakeProber{}, discardLogger())
	if got := exitCode(err); got != ExitSave {
		t.Fatalf("exit code = %d, want %d", got, ExitSave)
	}
	if hub.rebootCalls != 0 {
		t.Fatalf("Reboot called after toggle failure")
	}
}

func TestRunLoginFailure(t *testing.T) {
	fp := [32]byte{9}
	hub := runningHub()
	hub.loginErr = hubitat.ErrAuth

	err := Run(context.Background(), testConfig(), testMaterial(fp), hub, &fakeProber{}, discardLogger())
	if got := exitCode(err); got != ExitAuth {
		t.Fatalf("exit code = %d, want %d", got, ExitAuth)
	}
	if hub.saveCalls != 0 || hub.rebootCalls != 0 {
		t.Fatalf("save/reboot called after login failure")
	}
}

func TestRunRebootFailure(t *testing.T) {
	fp := [32]byte{10}
	hub := runningHub()
	hub.rebootErr = errors.New("reboot rejected")

	err := Run(context.Background(), testConfig(), testMaterial(fp), hub, &fakeProber{}, discardLogger())
	if got := exitCode(err); got != ExitReboot {
		t.Fatalf("exit code = %d, want %d", got, ExitReboot)
	}
}

func TestRunSaveAuthFailureMapsToExitAuth(t *testing.T) {
	fp := [32]byte{17}
	hub := runningHub()
	hub.saveErr = hubitat.ErrAuth

	err := Run(context.Background(), testConfig(), testMaterial(fp), hub, &fakeProber{}, discardLogger())
	if got := exitCode(err); got != ExitAuth {
		t.Fatalf("exit code = %d, want %d", got, ExitAuth)
	}
	if hub.rebootCalls != 0 {
		t.Fatal("Reboot called after authentication failure")
	}
}

func TestRunRebootAuthFailureMapsToExitAuth(t *testing.T) {
	fp := [32]byte{18}
	hub := runningHub()
	hub.rebootErr = hubitat.ErrAuth

	err := Run(context.Background(), testConfig(), testMaterial(fp), hub, &fakeProber{}, discardLogger())
	if got := exitCode(err); got != ExitAuth {
		t.Fatalf("exit code = %d, want %d", got, ExitAuth)
	}
}

func TestRunStatusNeverRunning(t *testing.T) {
	fp := [32]byte{11}
	cfg := testConfig()
	cfg.RebootTimeout = 100 * time.Millisecond
	cfg.PollInterval = 10 * time.Millisecond

	hub := &fakeHub{
		statusFn: func(int) (hubitat.Status, error) {
			return hubitat.Status{Status: "initializing", ServerInitPercentage: 40}, nil
		},
	}

	err := Run(context.Background(), cfg, testMaterial(fp), hub, &fakeProber{}, discardLogger())
	if got := exitCode(err); got != ExitReboot {
		t.Fatalf("exit code = %d, want %d", got, ExitReboot)
	}
}

func TestRunVerificationFailure(t *testing.T) {
	fp := [32]byte{12}
	other := [32]byte{13}
	hub := runningHub()
	prober := &fakeProber{
		wait:    other,
		waitErr: &verify.MismatchError{Want: fp, Last: other, Observed: true, Err: context.DeadlineExceeded},
	}

	err := Run(context.Background(), testConfig(), testMaterial(fp), hub, prober, discardLogger())
	if got := exitCode(err); got != ExitVerify {
		t.Fatalf("exit code = %d, want %d", got, ExitVerify)
	}
}

func TestRunReloginDuringStatusPoll(t *testing.T) {
	fp := [32]byte{14}
	hub := &fakeHub{
		statusFn: func(call int) (hubitat.Status, error) {
			if call == 0 {
				return hubitat.Status{}, hubitat.ErrAuth
			}
			return hubitat.Status{Status: "running", ServerInitPercentage: 100}, nil
		},
	}
	prober := &fakeProber{wait: fp}

	if err := Run(context.Background(), testConfig(), testMaterial(fp), hub, prober, discardLogger()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if hub.loginCalls != 2 {
		t.Fatalf("Login calls = %d, want 2 (initial + re-login)", hub.loginCalls)
	}
}

func TestRunReloginWhenStatusRedirectsToLogin(t *testing.T) {
	fp := [32]byte{19}
	var loginCalls atomic.Int32
	var rebooted atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		n := loginCalls.Add(1)
		value := "old"
		if n >= 2 {
			value = "renewed"
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: value, Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/advanced/certificate/saveJson", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/toggleUISSLEnabled", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/reboot", func(w http.ResponseWriter, _ *http.Request) {
		rebooted.Store(true)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hubStatus", func(w http.ResponseWriter, r *http.Request) {
		if !rebooted.Load() {
			http.Error(w, "not rebooted", http.StatusInternalServerError)
			return
		}
		cookie, err := r.Cookie("session")
		if err != nil || cookie.Value != "renewed" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"status":"running","serverInitPercentage":100}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := config.Config{
		HubBaseURL:             srv.URL,
		HubUsername:            "admin",
		HubPassword:            "hunter2",
		HubInsecureSkipVerify:  true,
		HubSaveAPI:             config.SaveAPIAuto,
		SSLEnableMode:          config.SSLEnableAuto,
		HTTPTimeout:            time.Second,
		SkipIfMatch:            false,
		PollInterval:           5 * time.Millisecond,
		RebootTimeout:          time.Second,
		VerifyTimeout:          time.Second,
		StatusObservationGrace: 10 * time.Millisecond,
	}
	client, err := hubitat.New(cfg, discardLogger())
	if err != nil {
		t.Fatalf("hubitat.New() error: %v", err)
	}
	prober := &fakeProber{wait: fp}

	if err := Run(context.Background(), cfg, testMaterial(fp), client, prober, discardLogger()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if got := loginCalls.Load(); got != 2 {
		t.Fatalf("login calls = %d, want 2 (initial + re-login)", got)
	}
}

func TestRunWaitsForRebootToInterruptStaleRunningState(t *testing.T) {
	fp := [32]byte{20}
	hub := &fakeHub{
		statusFn: func(call int) (hubitat.Status, error) {
			switch call {
			case 0, 1:
				return hubitat.Status{Status: "running", ServerInitPercentage: 100}, nil
			case 2:
				return hubitat.Status{Status: "initializing", ServerInitPercentage: 10}, nil
			default:
				return hubitat.Status{Status: "running", ServerInitPercentage: 100}, nil
			}
		},
	}
	cfg := testConfig()
	cfg.StatusObservationGrace = 200 * time.Millisecond
	prober := &fakeProber{wait: fp}

	if err := Run(context.Background(), cfg, testMaterial(fp), hub, prober, discardLogger()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if hub.statusCalls < 4 {
		t.Fatalf("status calls = %d, want at least 4 (stale running state was accepted)", hub.statusCalls)
	}
}

func TestRunProceedsAfterObservationGraceIfStillRunning(t *testing.T) {
	fp := [32]byte{21}
	hub := runningHub()
	cfg := testConfig()
	cfg.StatusObservationGrace = 20 * time.Millisecond
	prober := &fakeProber{wait: fp}

	if err := Run(context.Background(), cfg, testMaterial(fp), hub, prober, discardLogger()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if hub.statusCalls < 3 {
		t.Fatalf("status calls = %d, want repeated polls during grace", hub.statusCalls)
	}
}

func TestRunDryRunMakesNoChanges(t *testing.T) {
	fp := [32]byte{15}
	cfg := testConfig()
	cfg.DryRun = true
	hub := runningHub()
	prober := &fakeProber{currentErr: errors.New("connection refused")}

	if err := Run(context.Background(), cfg, testMaterial(fp), hub, prober, discardLogger()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if hub.loginCalls != 0 || hub.saveCalls != 0 || hub.rebootCalls != 0 || hub.statusCalls != 0 {
		t.Fatalf("dry run made mutating calls: %+v", hub)
	}
	if prober.waitCalls != 0 {
		t.Fatal("dry run called WaitForFingerprint")
	}
}

func TestRunProbeErrorContinues(t *testing.T) {
	fp := [32]byte{16}
	hub := runningHub()
	prober := &fakeProber{
		currentErr: errors.New("connection refused"),
		wait:       fp,
	}

	if err := Run(context.Background(), testConfig(), testMaterial(fp), hub, prober, discardLogger()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if hub.loginCalls != 1 || hub.saveCalls != 1 || hub.rebootCalls != 1 {
		t.Fatalf("probe failure prevented the full sequence")
	}
}
