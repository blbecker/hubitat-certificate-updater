package hubitat

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blbecker/hubitat-certificate-updater/internal/config"
)

const testCertPEM = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
const testKeyPEM = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n"

func testConfig(baseURL string) config.Config {
	return config.Config{
		HubBaseURL:            baseURL,
		HubUsername:           "admin",
		HubPassword:           "hunter2",
		HubTLSServerName:      "127.0.0.1",
		HubInsecureSkipVerify: true,
		HubSaveAPI:            config.SaveAPIAuto,
		SSLEnableMode:         config.SSLEnableAuto,
		HTTPTimeout:           2 * time.Second,
	}
}

func newTestClient(t *testing.T, cfg config.Config) *Client {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(cfg, logger)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	return c
}

func TestLogin(t *testing.T) {
	var mu sync.Mutex
	sawCookie := false
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "pre", Value: "cookie", Path: "/"})
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method != http.MethodPost {
			t.Errorf("login method = %s, want POST", r.Method)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
			t.Errorf("Content-Type = %q", ct)
		}
		if pre, err := r.Cookie("pre"); err != nil || pre.Value != "cookie" {
			t.Errorf("pre-login cookie not preserved: %v", err)
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		if got := r.PostForm.Get("username"); got != "admin" {
			t.Errorf("username = %q", got)
		}
		if got := r.PostForm.Get("password"); got != "hunter2" {
			t.Errorf("password = %q", got)
		}
		if got := r.PostForm.Get("submit"); got != "Login" {
			t.Errorf("submit = %q", got)
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123", Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/advanced/certificate/saveJson", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session")
		if err != nil || cookie.Value != "abc123" {
			t.Errorf("session cookie not propagated: %v", err)
		}
		mu.Lock()
		sawCookie = true
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("Login() error: %v", err)
	}
	if _, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM)); err != nil {
		t.Fatalf("SaveCertificate() error: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !sawCookie {
		t.Fatal("save request did not carry the session cookie")
	}
}

func TestLoginFailures(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "unauthorized",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			},
		},
		{
			name: "forbidden",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
		},
		{
			name: "redirect back to login",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.WriteHeader(http.StatusOK)
					return
				}
				http.Redirect(w, r, "/login", http.StatusFound)
			},
		},
		{
			name: "cookie but no root redirect",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123", Path: "/"})
					w.WriteHeader(http.StatusOK)
					return
				}
				w.WriteHeader(http.StatusOK)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			client := newTestClient(t, testConfig(srv.URL))
			err := client.Login(context.Background())
			if err == nil {
				t.Fatal("Login() succeeded, want authentication error")
			}
			if !errors.Is(err, ErrAuth) {
				t.Fatalf("Login() error = %v, want ErrAuth", err)
			}
		})
	}
}

func TestLoginGetsPageBeforePosting(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	record := func(method string) {
		mu.Lock()
		calls = append(calls, method)
		mu.Unlock()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			record("GET")
			http.SetCookie(w, &http.Cookie{Name: "pre", Value: "1", Path: "/"})
			w.WriteHeader(http.StatusOK)
			return
		}
		record("POST")
		if pre, err := r.Cookie("pre"); err != nil || pre.Value != "1" {
			t.Errorf("GET /login cookie missing from POST: %v", err)
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("Login() error: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(calls) != fmt.Sprint([]string{"GET", "POST"}) {
		t.Fatalf("login calls = %v, want GET then POST", calls)
	}
}

func TestLoginProbeRedirectToLoginFails(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123", Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/advanced/certificate", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	err := client.Login(context.Background())
	if err == nil {
		t.Fatal("Login() succeeded, want authentication error")
	}
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("Login() error = %v, want ErrAuth", err)
	}
}

func TestLoginProbeCrossHostRedirectIsAuthFailure(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123", Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(pathCertPage, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1), http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	if err := client.Login(context.Background()); !errors.Is(err, ErrAuth) {
		t.Fatalf("Login() error = %v, want ErrAuth for a policy-refused probe redirect", err)
	}
}

func TestLoginProbeRedirectLoopIsAuthFailure(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123", Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(pathCertPage, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, pathCertPage, http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	if err := client.Login(context.Background()); !errors.Is(err, ErrAuth) {
		t.Fatalf("Login() error = %v, want ErrAuth for a probe redirect loop", err)
	}
}

func TestLoginRotatedUnrelatedCookieDoesNotMaskFailure(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "pre", Value: "old", Path: "/"})
			w.WriteHeader(http.StatusOK)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "pre", Value: "rotated", Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/advanced/certificate", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	if err := client.Login(context.Background()); !errors.Is(err, ErrAuth) {
		t.Fatalf("Login() error = %v, want ErrAuth despite a rotated pre-session cookie", err)
	}
}

func TestLoginProbeNotFoundIsAccepted(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123", Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/advanced/certificate", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("Login() error = %v, want success for a missing probe endpoint", err)
	}
}

func TestLoginProbeStatusClassification(t *testing.T) {
	tests := []struct {
		name         string
		handler      http.HandlerFunc
		transportErr bool
		wantAuth     bool
	}{
		{
			name: "unauthorized",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			},
			wantAuth: true,
		},
		{
			name: "forbidden",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
			wantAuth: true,
		},
		{
			name: "redirect to login",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/login", http.StatusFound)
			},
			wantAuth: true,
		},
		{
			name: "not found",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
			},
		},
		{
			name: "method not allowed",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusMethodNotAllowed)
			},
		},
		{
			name: "server error",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
		},
		{
			name:         "transport error",
			transportErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.WriteHeader(http.StatusOK)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123", Path: "/"})
				http.Redirect(w, r, "/", http.StatusFound)
			})
			mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			if tc.handler != nil {
				mux.HandleFunc(pathCertPage, tc.handler)
			}
			srv := httptest.NewServer(mux)
			defer srv.Close()

			client := newTestClient(t, testConfig(srv.URL))
			if tc.transportErr {
				baseTransport := client.httpClient.Transport
				client.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Path == pathCertPage {
						return nil, errors.New("probe transport failure")
					}
					return baseTransport.RoundTrip(req)
				})
			}

			err := client.Login(context.Background())
			if tc.wantAuth {
				if !errors.Is(err, ErrAuth) {
					t.Fatalf("Login() error = %v, want ErrAuth", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Login() error = %v, want probe response accepted", err)
			}
		})
	}
}

func TestLoginDebugCookieCountUsesProbeURL(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123", Path: "/hub"})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(pathCertPage, func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session")
		if err != nil || cookie.Value != "abc123" {
			t.Errorf("probe session cookie = %v, %v", cookie, err)
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := New(testConfig(srv.URL), logger)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("Login() error: %v", err)
	}
	if !strings.Contains(buf.String(), "cookie_count=1") {
		t.Fatalf("debug log does not count probe-scoped cookies: %s", buf.String())
	}
}

func TestLoginProbeAcceptsSameValueAndSubpathCookies(t *testing.T) {
	tests := []struct {
		name       string
		getCookie  *http.Cookie
		postCookie *http.Cookie
	}{
		{
			name:       "re-set same cookie value",
			getCookie:  &http.Cookie{Name: "session", Value: "same", Path: "/"},
			postCookie: &http.Cookie{Name: "session", Value: "same", Path: "/"},
		},
		{
			name:       "session scoped to subpath",
			postCookie: &http.Cookie{Name: "session", Value: "same", Path: "/hub"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					if tc.getCookie != nil {
						http.SetCookie(w, tc.getCookie)
					}
					w.WriteHeader(http.StatusOK)
					return
				}
				http.SetCookie(w, tc.postCookie)
				http.Redirect(w, r, "/", http.StatusFound)
			})
			mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			mux.HandleFunc("/hub/advanced/certificate", func(w http.ResponseWriter, r *http.Request) {
				cookie, err := r.Cookie("session")
				if err != nil || cookie.Value != "same" {
					t.Errorf("probe session cookie = %v, %v; want same", cookie, err)
				}
				w.WriteHeader(http.StatusOK)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			client := newTestClient(t, testConfig(srv.URL))
			if err := client.Login(context.Background()); err != nil {
				t.Fatalf("Login() error: %v", err)
			}
		})
	}
}

func TestSaveJSONSuccess(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hub/advanced/certificate/saveJson", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		cert := r.PostForm.Get("certificate")
		if !strings.Contains(cert, "\r\n") {
			t.Errorf("certificate field has no CRLF: %q", cert)
		}
		if strings.Contains(strings.ReplaceAll(cert, "\r\n", ""), "\n") {
			t.Errorf("certificate field has a bare LF: %q", cert)
		}
		key := r.PostForm.Get("privateKey")
		if !strings.Contains(key, "\r\n") {
			t.Errorf("privateKey field has no CRLF: %q", key)
		}
		if strings.Contains(strings.ReplaceAll(key, "\r\n", ""), "\n") {
			t.Errorf("privateKey field has a bare LF: %q", key)
		}
		_, _ = w.Write([]byte("saved"))
	})
	mux.HandleFunc("/hub/toggleUISSLEnabled", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	outcome, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
	if err != nil {
		t.Fatalf("SaveCertificate() error: %v", err)
	}
	if outcome.Endpoint != "json" {
		t.Fatalf("Endpoint = %q, want json", outcome.Endpoint)
	}
	if outcome.Warning != "" {
		t.Fatalf("unexpected warning: %q", outcome.Warning)
	}
}

func TestSaveJSONWarningIsNotFatal(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hub/advanced/certificate/saveJson", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("Unable to save key pair"))
	})
	mux.HandleFunc("/hub/toggleUISSLEnabled", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	outcome, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
	if err != nil {
		t.Fatalf("SaveCertificate() error: %v", err)
	}
	if outcome.Warning == "" {
		t.Fatal("expected a warning for 'unable to save key pair'")
	}
}

func TestSaveJSONFallbackToLegacyUsesFormFlag(t *testing.T) {
	var calls []string
	var mu sync.Mutex
	record := func(name string) {
		mu.Lock()
		calls = append(calls, name)
		mu.Unlock()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/hub/advanced/certificate/saveJson", func(w http.ResponseWriter, _ *http.Request) {
		record("saveJson")
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/hub/advanced/certificate/save", func(w http.ResponseWriter, r *http.Request) {
		record("save")
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		if got := r.PostForm.Get("_action_update"); got != "Save key pair" {
			t.Errorf("_action_update = %q", got)
		}
		if got := r.PostForm.Get("toggleSSLEnableFlag"); got != "on" {
			t.Errorf("toggleSSLEnableFlag = %q, want on", got)
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/hub/toggleUISSLEnabled", func(w http.ResponseWriter, _ *http.Request) {
		record("toggle")
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	outcome, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
	if err != nil {
		t.Fatalf("SaveCertificate() error: %v", err)
	}
	if outcome.Endpoint != "legacy" {
		t.Fatalf("Endpoint = %q, want legacy", outcome.Endpoint)
	}
	if !outcome.SSLRequested {
		t.Fatal("SSLRequested = false; legacy form should have requested SSL")
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"saveJson", "save"}
	if fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Fatalf("call order = %v, want %v (legacy form already enables SSL)", calls, want)
	}
}

func TestSaveJSONServerErrorDoesNotFallBack(t *testing.T) {
	var legacyCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/hub/advanced/certificate/saveJson", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	})
	mux.HandleFunc("/hub/advanced/certificate/save", func(w http.ResponseWriter, _ *http.Request) {
		legacyCalls++
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	_, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
	if err == nil {
		t.Fatal("SaveCertificate() succeeded, want error")
	}
	var saveErr *SaveError
	if !errors.As(err, &saveErr) {
		t.Fatalf("error type = %T, want *SaveError", err)
	}
	if saveErr.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", saveErr.StatusCode)
	}
	if legacyCalls != 0 {
		t.Fatalf("legacy endpoint called %d times after a 500", legacyCalls)
	}
}

func TestSaveJSONModeDoesNotFallBack(t *testing.T) {
	var legacyCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/hub/advanced/certificate/saveJson", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/hub/advanced/certificate/save", func(w http.ResponseWriter, _ *http.Request) {
		legacyCalls++
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := testConfig(srv.URL)
	cfg.HubSaveAPI = config.SaveAPIJSON
	client := newTestClient(t, cfg)
	_, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
	if err == nil {
		t.Fatal("SaveCertificate() succeeded, want error")
	}
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("error = %v, want ErrUnsupported", err)
	}
	if legacyCalls != 0 {
		t.Fatalf("legacy endpoint called in json-only mode")
	}
}

func TestLegacyModeAndSSLNever(t *testing.T) {
	var toggleCalls int
	var legacyToggleFlag string
	mux := http.NewServeMux()
	mux.HandleFunc("/hub/advanced/certificate/save", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		legacyToggleFlag = r.PostForm.Get("toggleSSLEnableFlag")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/toggleUISSLEnabled", func(w http.ResponseWriter, _ *http.Request) {
		toggleCalls++
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := testConfig(srv.URL)
	cfg.HubSaveAPI = config.SaveAPILegacy
	cfg.SSLEnableMode = config.SSLEnableNever
	client := newTestClient(t, cfg)

	outcome, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
	if err != nil {
		t.Fatalf("SaveCertificate() error: %v", err)
	}
	if outcome.Endpoint != "legacy" {
		t.Fatalf("Endpoint = %q", outcome.Endpoint)
	}
	if legacyToggleFlag != "" {
		t.Fatalf("toggleSSLEnableFlag = %q, want absent", legacyToggleFlag)
	}
	if toggleCalls != 0 {
		t.Fatalf("toggle called %d times with SSL_ENABLE_MODE=never", toggleCalls)
	}
}

func TestJSONSaveTogglesInAutoAndAlways(t *testing.T) {
	for _, mode := range []config.SSLEnableMode{config.SSLEnableAuto, config.SSLEnableAlways} {
		t.Run(string(mode), func(t *testing.T) {
			var toggleCalls int
			mux := http.NewServeMux()
			mux.HandleFunc("/hub/advanced/certificate/saveJson", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			mux.HandleFunc("/hub/toggleUISSLEnabled", func(w http.ResponseWriter, r *http.Request) {
				toggleCalls++
				if r.Method != http.MethodPost {
					t.Errorf("toggle method = %s", r.Method)
				}
				if ct := r.Header.Get("Content-Type"); ct != "application/json" {
					t.Errorf("toggle Content-Type = %q", ct)
				}
				body, _ := io.ReadAll(r.Body)
				if string(body) != `{"toggleSSLEnableFlag": true}` {
					t.Errorf("toggle body = %q", body)
				}
				w.WriteHeader(http.StatusOK)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			cfg := testConfig(srv.URL)
			cfg.SSLEnableMode = mode
			client := newTestClient(t, cfg)
			outcome, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
			if err != nil {
				t.Fatalf("SaveCertificate() error: %v", err)
			}
			if toggleCalls != 1 {
				t.Fatalf("toggle calls = %d, want 1", toggleCalls)
			}
			if !outcome.SSLRequested {
				t.Fatal("SSLRequested = false")
			}
		})
	}
}

func TestLegacySaveAlwaysUsesFormFlag(t *testing.T) {
	var toggleCalls int
	var formToggleFlag string
	mux := http.NewServeMux()
	mux.HandleFunc("/hub/advanced/certificate/save", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		formToggleFlag = r.PostForm.Get("toggleSSLEnableFlag")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/toggleUISSLEnabled", func(w http.ResponseWriter, _ *http.Request) {
		toggleCalls++
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := testConfig(srv.URL)
	cfg.HubSaveAPI = config.SaveAPILegacy
	cfg.SSLEnableMode = config.SSLEnableAlways
	client := newTestClient(t, cfg)
	outcome, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
	if err != nil {
		t.Fatalf("SaveCertificate() error: %v", err)
	}
	if formToggleFlag != "on" {
		t.Fatalf("toggleSSLEnableFlag = %q, want on", formToggleFlag)
	}
	if toggleCalls != 0 {
		t.Fatalf("separate toggle calls = %d, want 0 after legacy save", toggleCalls)
	}
	if !outcome.SSLRequested {
		t.Fatal("SSLRequested = false")
	}
}

func TestToggleUnsupportedIsWarningInAlways(t *testing.T) {
	var calls []string
	var mu sync.Mutex
	record := func(name string) {
		mu.Lock()
		calls = append(calls, name)
		mu.Unlock()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/hub/advanced/certificate/saveJson", func(w http.ResponseWriter, _ *http.Request) {
		record("saveJson")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/toggleUISSLEnabled", func(w http.ResponseWriter, _ *http.Request) {
		record("toggle")
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := testConfig(srv.URL)
	cfg.SSLEnableMode = config.SSLEnableAlways
	client := newTestClient(t, cfg)
	outcome, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
	if err != nil {
		t.Fatalf("SaveCertificate() error: %v", err)
	}
	if outcome.SSLRequested {
		t.Fatal("SSLRequested = true despite unsupported toggle")
	}
	if !strings.Contains(outcome.Warning, "toggle") {
		t.Fatalf("Warning = %q, want unsupported toggle warning", outcome.Warning)
	}
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(calls) != fmt.Sprint([]string{"saveJson", "toggle"}) {
		t.Fatalf("call order = %v, want saveJson then toggle", calls)
	}
}

func TestSaveJSONAutoFallsBackToLegacyWhenToggleUnsupported(t *testing.T) {
	var calls []string
	var mu sync.Mutex
	record := func(name string) {
		mu.Lock()
		calls = append(calls, name)
		mu.Unlock()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/hub/advanced/certificate/saveJson", func(w http.ResponseWriter, _ *http.Request) {
		record("saveJson")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/toggleUISSLEnabled", func(w http.ResponseWriter, _ *http.Request) {
		record("toggle")
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/hub/advanced/certificate/save", func(w http.ResponseWriter, r *http.Request) {
		record("save")
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		if got := r.PostForm.Get("toggleSSLEnableFlag"); got != "on" {
			t.Errorf("toggleSSLEnableFlag = %q, want on", got)
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	outcome, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
	if err != nil {
		t.Fatalf("SaveCertificate() error: %v", err)
	}
	if outcome.Endpoint != "legacy" {
		t.Fatalf("Endpoint = %q, want legacy", outcome.Endpoint)
	}
	if !outcome.SSLRequested {
		t.Fatal("SSLRequested = false; legacy form should have requested SSL")
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"saveJson", "toggle", "save"}
	if fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Fatalf("call order = %v, want %v", calls, want)
	}
}

func TestSaveAuthFailures(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "unauthorized",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			},
		},
		{
			name: "forbidden",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
		},
		{
			name: "redirect to login",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/login", http.StatusFound)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/hub/advanced/certificate/saveJson", tc.handler)
			mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			client := newTestClient(t, testConfig(srv.URL))
			_, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
			if !errors.Is(err, ErrAuth) {
				t.Fatalf("SaveCertificate() error = %v, want ErrAuth", err)
			}
		})
	}
}

func TestRebootAuthFailures(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "unauthorized",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			},
		},
		{
			name: "redirect to login",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/login", http.StatusFound)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/hub/reboot", tc.handler)
			mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			client := newTestClient(t, testConfig(srv.URL))
			if err := client.Reboot(context.Background()); !errors.Is(err, ErrAuth) {
				t.Fatalf("Reboot() error = %v, want ErrAuth", err)
			}
		})
	}
}

func TestStatusAuthFailures(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "unauthorized",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			},
		},
		{
			name: "forbidden",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
		},
		{
			name: "redirect to login",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/login", http.StatusFound)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/hubStatus", tc.handler)
			mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			client := newTestClient(t, testConfig(srv.URL))
			if _, err := client.Status(context.Background()); !errors.Is(err, ErrAuth) {
				t.Fatalf("Status() error = %v, want ErrAuth", err)
			}
		})
	}
}

func TestHTTPSDowngradeRedirectRefused(t *testing.T) {
	insecure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer insecure.Close()

	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, insecure.URL, http.StatusFound)
	}))
	defer secure.Close()

	client := newTestClient(t, testConfig(secure.URL))
	err := client.Login(context.Background())
	if err == nil {
		t.Fatal("Login() followed an https-to-http redirect")
	}
	if !strings.Contains(err.Error(), "https-to-http") {
		t.Fatalf("Login() error = %v, want downgrade refusal", err)
	}
}

func TestReboot(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hub/reboot", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"rebuildDatabase":false,"purgeLogs":false}` {
			t.Errorf("body = %q", body)
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	if err := client.Reboot(context.Background()); err != nil {
		t.Fatalf("Reboot() error: %v", err)
	}
}

func TestRebootConnectionDropIsAccepted(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hub/reboot", func(w http.ResponseWriter, _ *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("hijacking unsupported")
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		_ = conn.Close()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	if err := client.Reboot(context.Background()); err != nil {
		t.Fatalf("Reboot() error after connection drop: %v", err)
	}
}

func TestRebootTimeoutIsAccepted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := testConfig(srv.URL)
	cfg.HTTPTimeout = 50 * time.Millisecond
	client := newTestClient(t, cfg)
	if err := client.Reboot(context.Background()); err != nil {
		t.Fatalf("Reboot() error after per-call timeout: %v", err)
	}
}

func TestRebootRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("no"))
	}))
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	err := client.Reboot(context.Background())
	if err == nil {
		t.Fatal("Reboot() succeeded, want error")
	}
	var rbErr *RebootError
	if !errors.As(err, &rbErr) {
		t.Fatalf("error type = %T, want *RebootError", err)
	}
	if rbErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", rbErr.StatusCode)
	}
}

func TestStatus(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantStatus string
		wantPct    float64
	}{
		{"number", `{"status":"initializing","serverInitPercentage":42,"serverInitDetails":"booting"}`, "initializing", 42},
		{"quoted number", `{"status":"running","serverInitPercentage":"100"}`, "running", 100},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			client := newTestClient(t, testConfig(srv.URL))
			st, err := client.Status(context.Background())
			if err != nil {
				t.Fatalf("Status() error: %v", err)
			}
			if st.Status != tc.wantStatus {
				t.Errorf("Status = %q, want %q", st.Status, tc.wantStatus)
			}
			if st.ServerInitPercentage.Float64() != tc.wantPct {
				t.Errorf("ServerInitPercentage = %v, want %v", st.ServerInitPercentage, tc.wantPct)
			}
		})
	}
}

func TestStatusHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	if _, err := client.Status(context.Background()); err == nil {
		t.Fatal("Status() succeeded, want error")
	}
}

func TestCrossHostRedirectRefused(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	target := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusFound)
	}))
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	if err := client.Login(context.Background()); err == nil {
		t.Fatal("Login() followed a cross-host redirect")
	}
}

func TestSnippetRedactsPEMAndTruncates(t *testing.T) {
	long := strings.Repeat("x", maxSnippet*2)
	if got := snippet([]byte(long)); len(got) != maxSnippet {
		t.Fatalf("snippet length = %d, want %d", len(got), maxSnippet)
	}
	if got := snippet([]byte("oops -----BEGIN CERTIFICATE----- abc")); got != "[redacted PEM]" {
		t.Fatalf("snippet = %q, want redaction", got)
	}
}

func TestDebugLogsContainNoSecrets(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			if r.Method == http.MethodPost {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "top-secret-cookie", Path: "/"})
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client, err := New(testConfig(srv.URL), logger)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("Login() error: %v", err)
	}
	if _, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM)); err != nil {
		t.Fatalf("SaveCertificate() error: %v", err)
	}

	logs := buf.String()
	for _, secret := range []string{"hunter2", "top-secret-cookie", testKeyPEM, "-----BEGIN", "BBBB"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("logs contain secret %q: %s", secret, logs)
		}
	}
}

func TestFlexNumberInvalid(t *testing.T) {
	var n FlexNumber
	if err := json.Unmarshal([]byte(`"not-a-number"`), &n); err == nil {
		t.Fatal("Unmarshal succeeded, want error")
	}
}

func TestToggleFailure(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hub/advanced/certificate/saveJson", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hub/toggleUISSLEnabled", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("toggle failed"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := testConfig(srv.URL)
	cfg.SSLEnableMode = config.SSLEnableAlways
	client := newTestClient(t, cfg)
	_, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
	if err == nil {
		t.Fatal("SaveCertificate() succeeded, want toggle error")
	}
	var saveErr *SaveError
	if !errors.As(err, &saveErr) {
		t.Fatalf("error type = %T, want *SaveError", err)
	}
	if saveErr.Operation != "toggle UI SSL" {
		t.Fatalf("Operation = %q", saveErr.Operation)
	}
}

func TestLegacySaveFailure(t *testing.T) {
	var toggleCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/hub/advanced/certificate/save", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("save failed"))
	})
	mux.HandleFunc("/hub/toggleUISSLEnabled", func(w http.ResponseWriter, _ *http.Request) {
		toggleCalls++
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := testConfig(srv.URL)
	cfg.HubSaveAPI = config.SaveAPILegacy
	client := newTestClient(t, cfg)
	_, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM))
	if err == nil {
		t.Fatal("SaveCertificate() succeeded, want error")
	}
	var saveErr *SaveError
	if !errors.As(err, &saveErr) {
		t.Fatalf("error type = %T, want *SaveError", err)
	}
	if toggleCalls != 0 {
		t.Fatalf("toggle called after failed legacy save")
	}
}

func TestStatusDecodeError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	client := newTestClient(t, testConfig(srv.URL))
	if _, err := client.Status(context.Background()); err == nil {
		t.Fatal("Status() succeeded, want decode error")
	}
}

func TestTransportErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	base := srv.URL
	srv.Close()

	client := newTestClient(t, testConfig(base))
	if err := client.Login(context.Background()); !errors.Is(err, ErrAuth) {
		t.Fatalf("Login() error = %v, want ErrAuth", err)
	}
	if _, err := client.SaveCertificate(context.Background(), []byte(testCertPEM), []byte(testKeyPEM)); err == nil {
		t.Fatal("SaveCertificate() succeeded against a closed server")
	}
	if err := client.Reboot(context.Background()); err == nil {
		t.Fatal("Reboot() succeeded against a closed server")
	}
	if _, err := client.Status(context.Background()); err == nil {
		t.Fatal("Status() succeeded against a closed server")
	}
}

func TestNewWithCAFile(t *testing.T) {
	cert := generateCA(t)
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, cert, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig("https://hub.example.test")
	cfg.HubCAFile = caPath
	cfg.HubInsecureSkipVerify = true // CA file must override this
	if _, err := New(cfg, nil); err != nil {
		t.Fatalf("New() with CA file error: %v", err)
	}

	t.Run("missing file", func(t *testing.T) {
		cfg := testConfig("https://hub.example.test")
		cfg.HubCAFile = filepath.Join(dir, "missing.pem")
		if _, err := New(cfg, nil); err == nil {
			t.Fatal("New() succeeded with a missing CA file")
		}
	})

	t.Run("invalid pem", func(t *testing.T) {
		badPath := filepath.Join(dir, "bad.pem")
		if err := os.WriteFile(badPath, []byte("not a cert"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := testConfig("https://hub.example.test")
		cfg.HubCAFile = badPath
		if _, err := New(cfg, nil); err == nil {
			t.Fatal("New() succeeded with an invalid CA file")
		}
	})

	t.Run("invalid base URL", func(t *testing.T) {
		cfg := testConfig("://bad")
		if _, err := New(cfg, nil); err == nil {
			t.Fatal("New() succeeded with an invalid base URL")
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func generateCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
