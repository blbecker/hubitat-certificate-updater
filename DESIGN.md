# Design: `hubitat-cert-updater`

A one-shot, statically linked Go container that installs a TLS certificate/key pair on a
Hubitat hub, reboots it, and proves the hub is serving the uploaded leaf certificate.

Status: design specification only. No feature code is implemented here.

---

## 1. Overview

### 1.1 Problem

A Kubernetes workload (cert-manager or similar) maintains a standard TLS Secret containing
`tls.crt` (leaf + intermediates, PEM) and `tls.key` (PEM). The Hubitat hub does not
automatically consume that Secret, and its UI certificate upload is unreliable: it can
report failure after a successful save and only activates the certificate after a reboot.
The updater must therefore:

1. Validate the mounted key pair locally (never upload something that can brick the hub).
2. Skip everything if the hub already serves the same leaf (idempotency).
3. Log in with the local admin account (cookie session).
4. Upload the certificate and key (modern JSON endpoint, legacy fallback).
5. Optionally ensure UI SSL is enabled.
6. Reboot the hub.
7. Poll `/hubStatus` until the hub is running again.
8. Fetch the TLS leaf and compare its SHA-256 fingerprint with the uploaded leaf.
9. Exit `0` only after that post-reboot verification succeeds.

The upload response is *not* authoritative. The post-reboot TLS fingerprint is.

### 1.2 Why these choices

| Decision | Rationale |
|---|---|
| Go, stdlib only | One static binary, no dependency/vulnerability churn, tiny image. |
| Fingerprint pinning for verification | The hub may serve a self-signed/private-CA cert, and the old cert may be untrusted. Pinning the exact leaf DER hash is trust-independent and stronger than "TLS handshake succeeded". |
| Local preflight validation | Hubitat has no rollback API. Key/cert mismatch, expired cert, or wrong SAN must be caught before the hub is touched. |
| Env-only configuration | Matches the Kubernetes Job use case, no flags/files/args, secrets injected via Secret refs. |
| Env-only, no `_FILE` variants | Keeps the contract single-source. Credentials come from a Secret mounted as env vars; the TLS key pair is already file-mounted. |
| Distroless static base | CA bundle, nonroot user, no shell/package manager, maintained base. `scratch` is possible but must hand-copy CAs and `/etc/passwd`. |
| Skip-if-match defaults to `true` | A daily CronJob should be a cheap no-op unless the Secret changed. |

### 1.3 Behavior flow

```
start
  │
  ├─ parse + validate env ──────────────── fail → exit 2
  ├─ set up logger, total timeout, signal handling
  ├─ load /tls/tls.crt + /tls/tls.key ──── fail → exit 2
  ├─ validate key pair (tls.X509KeyPair) ─ fail → exit 2
  ├─ validate leaf: not expired/not-yet-valid, SAN matches, size limits
  ├─ fingerprint = SHA-256(leaf.Raw); log subject/SAN/expiry/fingerprint
  │
  ├─ if DRY_RUN ─────────────────────────── log probe result, exit 0
  │
  ├─ probe current TLS leaf on HUB_TLS_ADDR
  │    ├─ match + SKIP_IF_MATCH ─────────── log "already current", exit 0
  │    └─ mismatch / no TLS / unreachable ─ continue
  │
  ├─ login (GET /login, then POST /login) ─── fail → exit 3
  ├─ POST /hub/advanced/certificate/saveJson
  │    ├─ 2xx ───────────────────────────── saved; auto: toggle (unsupported → legacy fallback);
  │    │                                              always: toggle (404/405 → warning)
  │    ├─ 401/403 or login redirect ─────── fail → exit 3
  │    ├─ 404/405 ───────────────────────── legacy save (form enables SSL unless never)
  │    └─ other non-2xx ─────────────────── fail → exit 4
  ├─ SSL enable (per SSL_ENABLE_MODE) ───── fail → exit 4 (auto unsupported toggle → legacy;
  │                                              always toggle 404/405 → warning)
  ├─ POST /hub/reboot ───────────────────── fail → exit 5 (401/403 → exit 3)
  ├─ poll GET /hubStatus until "running" ── timeout → exit 5
  └─ poll TLS fingerprint until match ───── timeout/mismatch → exit 6
       │
       └─ success → exit 0
```

### 1.4 Failure and rollback considerations

There is no supported "restore previous certificate" API, so the design is
**fail-before-touch** rather than rollback-based:

- All parsing/validation happens before login. No request is sent if the key pair is
  invalid, the key does not match the leaf, the leaf is expired/not yet valid, or the leaf
  does not cover the hub hostname (unless explicitly allowed).
- A failed upload never reboots. A failed login never uploads.
- A reboot is only requested after a successful save (and successful SSL enable, if used).
- The reboot POST is treated as "initiated" on connection reset/EOF/timeout, because the
  hub may drop the connection while rebooting. Status polling then decides.
- If save succeeded but verification fails, the hub may be in a degraded state. Recovery is
  manual: re-run the Job with a known-good Secret (keep the previous key pair backed up),
  or use local/physical Hubitat recovery. This is documented as the residual risk and is
  why preflight validation is strict.
- Re-running is always safe: upload is idempotent by content, and `SKIP_IF_MATCH` prevents
  an unnecessary reboot if the hub is already correct.
- The app never runs two operations concurrently; Kubernetes CronJob uses
  `concurrencyPolicy: Forbid`. Users must not run the Job during a firmware update.

### 1.5 Exit codes

| Code | Meaning | Typical cause |
|---:|---|---|
| 0 | Success | Uploaded + rebooted + verified, or already current (skip) |
| 1 | Internal/unexpected | Bug, context cancelled, I/O error not otherwise classified |
| 2 | Configuration/input error | Missing env, malformed URL/duration, missing file, PEM parse, key mismatch, expired cert, SAN mismatch |
| 3 | Authentication failure | Bad credentials, login page returned, 401/403 from save/reboot/status |
| 4 | Certificate save/enable failure | Non-2xx save, both endpoints unsupported, fatal toggle failure (`auto` falls back to legacy on toggle 404/405; `always` treats toggle 404/405 as a warning) |
| 5 | Reboot/status failure | Reboot rejected, hub never returns `status == "running"` |
| 6 | Post-reboot verification failure | Fingerprint mismatch/timeout, optional chain validation failure |

Kubernetes only distinguishes zero/non-zero, but the distinct codes make logs and
`kubectl describe pod` actionable. `main` logs the code and calls `os.Exit` exactly once.

---

## 2. Environment variable contract

All configuration comes from the process environment. Unknown variables are ignored.
Empty string is treated as unset unless stated otherwise.

### 2.1 Required

| Variable | Default | Secret | Description |
|---|---|---|---|
| `HUB_BASE_URL` | — | no | Hub base URL, e.g. `https://hubitat.tartarus.us`. Scheme `http` or `https`, host required, no path/query/fragment/userinfo, trailing slash stripped. `http` is allowed for bootstrap/SSL-disabled hubs but logs a warning. |
| `HUB_USERNAME` | — | **yes** | Local Hubitat admin username. Never logged. |
| `HUB_PASSWORD` | — | **yes** | Local Hubitat admin password. Never logged. |

`HUB_USERNAME`/`HUB_PASSWORD` are not required when `DRY_RUN=true` (used by CI/image
smoke tests).

### 2.2 Certificate input

| Variable | Default | Description |
|---|---|---|
| `TLS_CERT_FILE` | `/tls/tls.crt` | PEM full chain; first `CERTIFICATE` block is the leaf. Read-only mount. |
| `TLS_KEY_FILE` | `/tls/tls.key` | PEM private key (`PRIVATE KEY`, `RSA PRIVATE KEY`, or `EC PRIVATE KEY`). |

Size limits (fixed, not configurable): cert file ≤ 1 MiB, key file ≤ 64 KiB.

### 2.3 Hub connection / TLS

| Variable | Default | Description |
|---|---|---|
| `HUB_INSECURE_SKIP_VERIFY` | `true` | Skip certificate-chain verification for **API calls to the hub**. Default is `true` because the pre-update hub cert is typically self-signed and the entire task is to replace it. Verification of the *result* is fingerprint-based and unaffected. Set `false` when `HUB_CA_FILE` is set or the current cert is publicly trusted. |
| `HUB_CA_FILE` | unset | Optional PEM bundle of CAs used for API calls (implies chain verification for the API, overriding skip-verify). Also used for `VERIFY_TRUST_CHAIN`. |
| `HUB_TLS_ADDR` | derived | `host:port` probed for the served leaf. Derived from `HUB_BASE_URL`: for `https`, its explicit port if present, else `443`; for `http`, always `443` (the API port is not the TLS port). Set explicitly to override. |
| `HUB_TLS_SERVER_NAME` | derived | SNI/verification name, default `HUB_BASE_URL` hostname. Also used for the preflight SAN check. |

### 2.4 Behavior

| Variable | Default | Description |
|---|---|---|
| `SKIP_IF_MATCH` | `true` | If the hub already serves the desired leaf fingerprint, log and exit 0 without logging in. Set `false` to force upload/reboot. |
| `DRY_RUN` | `false` | Validate inputs, log the desired fingerprint, probe the current leaf, and exit 0 without any mutating request. Credentials optional. Probe failures are warnings in this mode. |
| `HUB_SAVE_API` | `auto` | `auto` = try `saveJson`, fall back to legacy on 404/405. `json` = only modern endpoint. `legacy` = only legacy endpoint. |
| `SSL_ENABLE_MODE` | `auto` | `auto` = after a successful `saveJson`, POST `/hub/toggleUISSLEnabled`; if the toggle is unsupported (404/405), fall back to the legacy save, which sets `toggleSSLEnableFlag=on`. `always` = attempt the toggle after a successful `saveJson`, treating toggle 404/405 as a warning. Legacy saves always request SSL via the form when mode != `never` and never issue a separate toggle. `never` = never request SSL enablement. |
| `ALLOW_SAN_MISMATCH` | `false` | If `false`, preflight fails when the leaf does not cover `HUB_TLS_SERVER_NAME`. |
| `STRICT_CHAIN` | `false` | If `true`, a chain whose issuer/subject links do not line up is fatal instead of a warning. |
| `VERIFY_TRUST_CHAIN` | `false` | After reboot, additionally verify the served chain against system roots or `HUB_CA_FILE` (with `HUB_TLS_SERVER_NAME`). Fingerprint match is always required regardless. |
| `MIN_CERT_VALIDITY` | `0s` | If > 0, preflight fails when the leaf expires sooner than this. `0` disables; expiration itself is always fatal. |

### 2.5 Timeouts

| Variable | Default | Description |
|---|---|---|
| `HTTP_TIMEOUT` | `30s` | Per-request timeout for login/save/toggle. |
| `REBOOT_TIMEOUT` | `5m` | Maximum time after the reboot request to reach `status == "running"`. |
| `VERIFY_TIMEOUT` | `2m` | Maximum time after "running" to observe the desired fingerprint. |
| `POLL_INTERVAL` | `5s` | `/hubStatus` poll interval. |
| `VERIFY_POLL_INTERVAL` | `3s` | TLS verification retry interval. |
| `REBOOT_DELAY` | `2s` | Pause after the save/toggle before sending reboot, to let the hub flush config. |
| `TOTAL_TIMEOUT` | `10m` | Overall budget, enforced with `context.WithTimeout`. Should exceed reboot + verify budgets; a warning is logged otherwise. |

All durations use Go syntax (`30s`, `5m`). Invalid values are exit 2.

### 2.6 Logging

| Variable | Default | Description |
|---|---|---|
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. |
| `LOG_FORMAT` | `text` | `text` or `json`. JSON recommended in Kubernetes. |

No variable enables HTTP body/header dumps. Debug logging may show method, URL path,
status code, and truncated response snippets (≤256 bytes), never credentials, cookies,
form values, or key material.

### 2.7 Secret handling rules

- `HUB_PASSWORD`, `HUB_USERNAME`, and the private key are never passed to the logger.
  The config type implements a `Redacted()`/`String()` that prints only presence, and no
  code path formats the config with `%+v`.
- Login uses `url.Values.Encode()`; form bodies are not logged.
- `Set-Cookie` headers and cookie values are never logged; only a cookie count.
- The private key is kept in memory only as long as needed and best-effort zeroed after
  the upload; Go makes no hard guarantee because form encoding creates internal copies.
- Error wrapping never includes form bodies. Hub response snippets are truncated and
  redacted of anything resembling a key block.
- In Kubernetes the credentials Secret is referenced via `secretKeyRef`/`envFrom`, so the
  Pod spec and `kubectl describe` show names, not values. Anyone who can read Pods or
  exec in the namespace can read env vars; use RBAC and a dedicated namespace.

---

## 3. Project layout

```
.
├── .github/
│   └── workflows/
│       └── ci.yml                          # build/publish split, GitVersion, GHCR
├── go.mod                                  # module github.com/<owner>/hubitat-certificate-updater; go 1.24
├── GitVersion.yml                          # TrunkBased/preview1 versioning
├── .gitignore
├── .dockerignore
├── Dockerfile
├── Makefile                                # build, test, vet, image, smoke
├── README.md                               # usage + full env table + troubleshooting
├── DESIGN.md                               # this document
├── cmd/
│   └── hubitat-cert-updater/
│       └── main.go                         # wiring only: env → config → logger → runner → exit code
├── internal/
│   ├── config/
│   │   ├── config.go                       # Config, Load(getenv func(string) string), parsers, validation
│   │   └── config_test.go                  # table-driven defaults/invalid/required/URL cases
│   ├── certutil/
│   │   ├── certutil.go                     # Material, Load, Validate, Fingerprint, NormalizePEMCRLF
│   │   └── certutil_test.go                # generated certs, key mismatch, expiry, SAN, chain, CRLF
│   ├── hubitat/
│   │   ├── client.go                       # cookie-jar client: Login, SaveCertificate, Reboot, Status
│   │   ├── errors.go                       # sentinel/typed errors: ErrAuth, ErrUnsupported, StepError
│   │   └── client_test.go                  # httptest: login, save, toggle, reboot, status
│   ├── verify/
│   │   ├── verify.go                       # Prober: CurrentFingerprint, WaitForFingerprint, trust check
│   │   └── verify_test.go                  # custom TLS server certs; match/mismatch/timeout
│   └── runner/
│       ├── runner.go                       # orchestration over interfaces, idempotency, exit mapping
│       ├── exitcode.go                     # exit code constants
│       └── runner_test.go                  # fakes: skip, upload, failures, no-reboot-on-save-error
```

### 3.1 Package responsibilities

- **`config`**: pure env parsing. No globals, no `os.Getenv` inside; `Load` takes a
  `func(string) string` so tests pass a map closure. Validates URL shape, durations > 0,
  bools, derived `TLSAddr`/`TLSServerName`, and conditional credential requirement.
- **`certutil`**: filesystem input and cryptographic preflight. Returns a `Material`
  with `Leaf *x509.Certificate`, `Chain []*x509.Certificate`, `CertPEM []byte` (original),
  `KeyPEM []byte`, `SubmitCertPEM []byte` (CRLF-normalized), `Fingerprint [32]byte`,
  and warnings `[]string`. No HTTP knowledge.
- **`hubitat`**: HTTP transport, cookie jar, redirect policy, response limits, endpoint
  calls. It knows the Hubitat wire protocol but not the overall workflow.
- **`verify`**: TLS dialing and fingerprint comparison only. Always uses
  `InsecureSkipVerify: true` for pinning; optional chain validation is a separate step.
- **`runner`**: the state machine. Depends on small interfaces so tests use fakes:
  ```go
  type Hub interface {
      Login(ctx context.Context) error
      SaveCertificate(ctx context.Context, certPEM, keyPEM []byte) (SaveOutcome, error)
      Reboot(ctx context.Context) error
      Status(ctx context.Context) (hubitat.Status, error)
  }
  type Prober interface {
      CurrentFingerprint(ctx context.Context) ([32]byte, error)
      WaitForFingerprint(ctx context.Context, want [32]byte) ([32]byte, error)
  }
  ```
  `main` constructs the concrete client/prober and calls `runner.Run`.

### 3.2 `main` shape

```go
func main() {
    os.Exit(run())
}

func run() int {
    // signal.NotifyContext(SIGINT, SIGTERM) + TOTAL_TIMEOUT
    // config.Load(os.Getenv) → exit 2 on error
    // logger from LOG_LEVEL/LOG_FORMAT
    // certutil.Load → exit 2
    // runner.Run → map error to exit code
}
```

`os.Exit` is only called from `main`; `run` returns the code so it is testable.

---

## 4. Step-by-step implementation plan

Implement in dependency order. Each step ends with `go test ./...` and `go vet ./...`
clean.

1. **Scaffold**: `go mod init`, `go.mod` with `go 1.24`, `.gitignore` (`bin/`, `dist/`,
   `coverage.out`, `*.test`), `Makefile` targets (`build`, `test`, `test-race`, `vet`,
   `fmt`, `image`, `smoke`). No external modules.
2. **`internal/config`**:
   - Define `Config` with all fields from §2, plus `Redacted()`.
   - `Load(getenv func(string) string) (Config, error)`.
   - Helpers: `stringVar`, `boolVar` (`strconv.ParseBool`), `durationVar`
     (`time.ParseDuration`, require > 0), `urlVar` (scheme http/https, host, no path
     beyond `/`, strip trailing slash), `deriveTLSAddr` (`net.JoinHostPort`, IPv6-safe).
   - Validate `HUB_SAVE_API` and `SSL_ENABLE_MODE` enums; warn on `http` base URL;
     warn if `TOTAL_TIMEOUT <= REBOOT_TIMEOUT + VERIFY_TIMEOUT`.
   - Credentials required unless `DRY_RUN`.
   - Tests: every default, every invalid value, missing required, trailing slash,
     custom port, IPv6, `_FILE`-less secret redaction.
3. **`internal/certutil`**:
   - `Load(certPath, keyPath string) (*Material, []string, error)` with size checks.
   - `tls.X509KeyPair` for key/match validation; `x509.ParseCertificate` for the leaf
     and each chain element.
   - `Fingerprint = sha256.Sum256(leaf.Raw)`.
   - Preflight: expired/not-yet-valid → error; `MIN_CERT_VALIDITY`; `VerifyHostname`
     unless `ALLOW_SAN_MISMATCH`; chain link warnings (`RawIssuer`/`RawSubject`) and
     `STRICT_CHAIN`; warnings for expiring < 7 days, leaf `IsCA`, missing server-auth
     EKU, RSA < 2048, SHA-1 signature.
   - `NormalizePEMCRLF`: CRLF/CR → LF, trim outer whitespace, rejoin with `\r\n`,
     ensure trailing `\r\n`; idempotent; preserves block boundaries/blank lines.
   - Tests with generated ECDSA certs (fast): valid, key mismatch, garbage PEM, missing
     key block, expired, not-yet-valid, SAN wildcard/IP, chain order, CRLF output
     contains `\r\n` and no bare `\n`.
4. **`internal/hubitat`**:
   - `New(cfg, logger)` builds `http.Client` with `cookiejar.New(nil)`, a
     `tls.Config` (MinVersion TLS 1.2, `InsecureSkipVerify`, optional `RootCAs`,
     `ServerName`), `HTTP_TIMEOUT`, and a `CheckRedirect` that allows ≤10 hops,
     only same-host redirects, and refuses an `https` → `http` downgrade. Both
     refusal paths wrap a package sentinel so callers can distinguish policy
     failures from transport failures.
   - `Login`: GET `/login` first (preserving any pre-session/CSRF cookie), then
     POST `/login` form `username`, `password`, `submit=Login`; success requires
     an explicit 2xx, final path exactly `/`, and an authenticated probe of
     GET `/hub/advanced/certificate` that does not redirect to the login page or
     return 401/403. A refused probe redirect is also an authentication failure.
     Probe 404/405 and other non-auth responses are logged and accepted because
     older firmware may not expose the page; genuine transport errors are
     accepted and the save step surfaces real failures. 401/403 or a final login
     page → `ErrAuth`.
   - `SaveCertificate`: normalizes **both** `certificate` and `privateKey` to
     CRLF. `HUB_SAVE_API` selection; `saveJson` form fields `certificate`,
     `privateKey`; 2xx success; 401/403 or a final login-page redirect →
     `ErrAuth`; 404/405 → legacy path if `auto`; other non-2xx → typed save
     error including status and ≤256-byte redacted snippet. Case-insensitive
     `"unable to save key pair"` in a 2xx body sets `SaveOutcome.Warning` but
     is **not** fatal (known Hubitat bug).
   - SSL toggle: `/hub/toggleUISSLEnabled`, POST JSON
     `{"toggleSSLEnableFlag": true}`. `auto` calls it only after a successful
     `saveJson`; if the toggle returns 404/405, fall back to the legacy save so
     SSL is enabled by the form. `always` calls it after a successful `saveJson`
     and treats 404/405 as a warning. `never` never calls it.
   - Legacy: POST `/hub/advanced/certificate/save` with `certificate`,
     `privateKey`, `_action_update=Save key pair`, plus
     `toggleSSLEnableFlag=on` when mode != `never`. No separate toggle is sent
     after a legacy save, in any mode.
   - `Reboot`: POST `/hub/reboot`, JSON `{"rebuildDatabase": false, "purgeLogs": false}`;
     accept 2xx, EOF, reset, and per-call timeout as "initiated"; 401/403 or a
     login redirect → `ErrAuth`; reject other statuses.
   - `Status`: GET `/hubStatus`, limit body 1 MiB, decode `status`,
     `serverInitPercentage` (tolerant `json.Number`), `serverInitDetails`.
     401/403 or a login redirect → `ErrAuth`, so post-reboot re-login works.
   - Tests: `httptest` server asserting form fields, certificate and key CRLF,
     cookie propagation, GET-before-POST login, probe status classification,
     policy-refused probe redirects, redirect policy including no downgrade,
     fallback call order, auto/always toggle paths and bodies, legacy
     no-duplicate-toggle, auth redirects from save/reboot/status, reboot body,
     status JSON, 401 handling, body truncation, and cross-host redirect refusal.
5. **`internal/verify`**:
   - `Prober{Addr, ServerName, Roots, TrustChain, DialTimeout, Logger}`.
   - `CurrentFingerprint`: `tls.Dialer` with `InsecureSkipVerify: true`, MinVersion 1.2,
     `ServerName`; return `sha256(peer[0].Raw)`.
   - `WaitForFingerprint`: retry until context deadline; compare with
     `subtle.ConstantTimeCompare`; on `TrustChain`, run `leaf.Verify` with roots and
     intermediates; return last observed fingerprint in a typed mismatch/timeout error.
   - Tests: custom `httptest.NewUnstartedServer` with generated cert A/B; match, mismatch
     timeout, connection-refused retry, trust-chain pass/fail, context cancellation.
6. **`internal/runner`**:
   - `Run(ctx, cfg, material, hub, prober, logger) error` with `StepError{Code, Step, Err}`.
   - Steps exactly as §1.3. On pre-check probe error: log at info and continue (expected
     when SSL is off). On match + `SKIP_IF_MATCH`: return nil. On `DRY_RUN`: log and
     return nil.
   - `waitForRunning`: poll with per-attempt 10 s context; retry all errors except
     cancellation; on `ErrAuth` (session lost across reboot) call `Login` once (ignore
     failure and keep polling, with a rate limit so it does not hammer).
   - `REBOOT_DELAY` before status polling.
   - Map each failure to its exit code; log duration and final fingerprint.
   - Tests with fakes for every branch, including "save fails ⇒ reboot never called" and
     "skip ⇒ login never called".
7. **`cmd/hubitat-cert-updater/main.go`**: wire everything, set `slog` handler,
   `signal.NotifyContext`, log version from `debug.ReadBuildInfo()` plus ldflags, map
   errors to codes, exit once.
8. **Containerization**: `Dockerfile`, `.dockerignore`, local build; verify
   `CGO_ENABLED=0`, `ldd` fails / `file` says static, image user `65532`, no shell,
   image < ~25 MB.
9. **Deployment + docs**: `README.md` with env table, security notes, and
   troubleshooting (save warning, slow reboot, HTTP bootstrap, SAN/chain issues,
   rollback via previous Secret). Container publishing is CI-driven and deployment is
   left to the user's GitOps tooling.
10. **CI** (`.github/workflows/ci.yml`): two jobs. `build` runs for pull requests and
    pushes to `main`, checks gofmt/vet/tests, runs GitVersion
    (`gittools/actions/gitversion/*`, `6.6.x`), stamps the static build with the
    `semVer`, and builds an image without logging in or pushing; pull requests load the
    image and assert no `/bin/sh` and user `65532:65532`. `publish` runs only for pushes
    to `main`, rebuilds and pushes semver/`sha-*`/`latest` tags to GHCR, and
    force-updates the major, major.minor, and semVer Git tags. Integration tests can
    live behind `//go:build integration` and skip without `HUB_BASE_URL`.

---

## 5. Container strategy

### 5.1 `Dockerfile`

```dockerfile
# syntax=docker/dockerfile:1

# ---- build ----
FROM golang:1.24-bookworm@sha256:1a6d4452c65dea36aac2e2d606b01b4a029ec90cc1ae53890540ce6173ea77ac AS build
WORKDIR /src

# Stdlib-only today; keep go.sum handling future-proof.
COPY go.mod ./
COPY . .

ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH

RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -buildvcs=false \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/hubitat-cert-updater ./cmd/hubitat-cert-updater

# ---- runtime ----
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

LABEL org.opencontainers.image.title="hubitat-cert-updater" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/<owner>/hubitat-certificate-updater"

COPY --from=build /out/hubitat-cert-updater /usr/local/bin/hubitat-cert-updater

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/hubitat-cert-updater"]
```

Notes:

- `CGO_ENABLED=0` + pure Go → static binary, no libc. `-trimpath -buildvcs=false` for
  reproducibility; `-s -w` strips symbols.
- `distroless/static-debian12:nonroot` provides `/etc/ssl/certs/ca-certificates.crt`
  (needed if `VERIFY_TRUST_CHAIN=true` or `HUB_CA_FILE` is hashed against system roots),
  tzdata, `/etc/passwd`, and UID/GID 65532. No shell, no package manager.
- Both base images are pinned by digest; refresh those pins deliberately.
- Multi-arch: `docker buildx build --platform linux/amd64,linux/arm64`.
- `scratch` alternative: copy the binary and `ca-certificates.crt` from the build stage,
  add `/etc/passwd` with `nonroot:x:65532:65532`, set `USER 65532:65532`. More moving
  parts, same attack surface; distroless is preferred.
- No `EXPOSE`, no `HEALTHCHECK`, no volumes declared: the app is one-shot and writes
  nothing. It is compatible with `readOnlyRootFilesystem: true`.
- The build context excludes documentation and CI metadata. Pull-request CI also runs
  `docker run --rm --entrypoint /bin/sh <image>` and expects failure.

### 5.2 `.dockerignore`

```
.git
.github
bin
dist
coverage.out
*.test
*.out
README.md
DESIGN.md
Dockerfile
.dockerignore
```

Keep only `go.mod`, `go.sum` (if ever), `cmd/`, and `internal/` in context.

---

## 6. Testing strategy

No live hub exists in CI. All protocol behavior is tested against `httptest`; TLS behavior
against locally generated certificates.

### 6.1 Unit tests

**`config`** (table-driven):
- All defaults with only required vars set.
- Each bool/duration/enum invalid value → error naming the variable.
- Missing required vars; credentials optional under `DRY_RUN`.
- URL normalization: trailing slash, custom port, IPv6 literal, rejected path/query.
- Derived `HUB_TLS_ADDR` for `http://h`, `http://h:8080` (always 443),
  `https://h`, `https://h:8443`, `https://[::1]:8443`, plus explicit override.
- `Redacted()` does not contain username/password.

**`certutil`**:
- Generate ECDSA P-256 self-signed certs in memory (`crypto/x509.CreateCertificate`),
  with configurable DNS names, IPs, validity, and chain.
- Valid leaf+key; mismatched key; malformed PEM; missing key; RSA and PKCS#8 keys.
- Expired, not-yet-valid, `MIN_CERT_VALIDITY`.
- SAN: exact DNS, wildcard, IP, mismatch, `ALLOW_SAN_MISMATCH`.
- Chain: correct order passes; broken order warns; `STRICT_CHAIN` fails.
- Fingerprint deterministic; `NormalizePEMCRLF` idempotent, CRLF-only, trailing CRLF,
  block order preserved.

**`hubitat`** (`httptest`):
- Login performs GET `/login` before POST, preserving cookies from both; the POST
  handler checks form values and `Content-Type`, sets a cookie, 302 → `/`; assert a
  later request carries the cookie. Authenticated probe GET
  `/hub/advanced/certificate`: 200 succeeds; redirect to `/login`, a refused
  redirect, or 401/403 fails; 404/405/500 and genuine transport errors are
  accepted.
- Bad login (302 → `/login`, 401, or no root redirect) → `ErrAuth`; a rotated
  unrelated pre-session cookie does not mask an unauthenticated probe. A valid
  login that re-sets the same cookie value or scopes the session to a subpath
  still succeeds.
- `saveJson` 200 → `SaveOutcome{Endpoint: "json"}`; handler asserts CRLF in both
  `certificate` and `privateKey` fields; `auto`/`always` call the toggle once.
- `saveJson` 200 with `"unable to save key pair"` → outcome warning, no error.
- `saveJson` 404 → legacy save called with `_action_update=Save key pair` and
  `toggleSSLEnableFlag=on`, with **no** extra toggle call; assert call order.
- `saveJson` toggle 404 in `auto` → legacy save with `toggleSSLEnableFlag=on`
  (call order `saveJson`, `toggle`, `save`).
- `saveJson` 500 → save error; fallback not attempted.
- `always` + `saveJson` toggle 404/405 → warning, not fatal.
- Legacy save in any SSL mode → no separate toggle; the form flag reflects
  `SSL_ENABLE_MODE != never`.
- `HUB_SAVE_API=json` returns 404 → no fallback, error.
- 401/403 or a login redirect from `saveJson`, `Reboot`, or `Status` → `ErrAuth`.
- Reboot: POST body is `{"rebuildDatabase":false,"purgeLogs":false}`; handler closes the
  connection → treated as initiated.
- Status: returns `{"status":"initializing",...}` then `{"status":"running",
  "serverInitPercentage":100}`.
- Cross-host redirect refused; `https`→`http` redirect refused; a policy-refused probe
  redirect is `ErrAuth`; response bodies capped; snippets truncated.
- Debug logs contain no password/cookie/key markers.

**`verify`**:
- Custom TLS server with cert A; `CurrentFingerprint` equals `sha256(A.Raw)`.
- `WaitForFingerprint(A)` succeeds; `WaitForFingerprint(B)` against A times out with the
  last observed fingerprint in the error.
- Server initially down, then up on the same address (start/stop `httptest` server) →
  retries succeed.
- `VERIFY_TRUST_CHAIN`: public/system-root case is hard to test offline; instead use a
  generated CA, sign a leaf, point `Roots` at it, and assert pass; use a different CA for
  fail. Also assert trust failure is retried until timeout.

**`runner`** (fakes):
- Desired fingerprint already served + skip → zero login/save/reboot calls, nil.
- Skip disabled → full sequence.
- Save error → no reboot; exit 4.
- Toggle error → no reboot; exit 4.
- Reboot error → exit 5.
- Status never running → exit 5.
- Verification mismatch/timeout → exit 6.
- `ErrAuth` during status poll → one re-login, then continue.
- `DRY_RUN` → no mutating calls.

**`main`/`run`**:
- Env map-driven: valid case, missing env (exit 2), bad duration (exit 2).
- Golden log check: run a failing fake and assert the output contains no password,
  no `-----BEGIN`, no cookie value, and contains `exit_code`.

### 6.2 Static/integration checks

- `go vet ./...`, `gofmt -l`, `go test -race ./...`, `staticcheck`, `govulncheck`.
- `//go:build integration` tests read `HUB_BASE_URL`, `HUB_USERNAME`, `HUB_PASSWORD`,
  `TLS_CERT_FILE`, `TLS_KEY_FILE` and are skipped by default/CI.
- Container smoke test:
  ```
  docker run --rm --read-only --user 65532:65532 \
    -v "$PWD/testdata/tls:/tls:ro" \
    -e HUB_BASE_URL=https://127.0.0.1:9 -e DRY_RUN=true \
    hubitat-cert-updater:test
  ```
  Must exit 0 after validation and log the fingerprint without network success.
- No-shell check: `docker run --rm --entrypoint /bin/sh image` must fail.
- `docker inspect` shows `User=65532`; image size budget < 25 MB.

Coverage goal: ≥ 80% in `config`, `certutil`, `hubitat`, `verify`, `runner`.

---

## 7. Deployment

GitVersion (`GitVersion.yml`, `TrunkBased/preview1`) computes the artifact version from
full git history. CI builds the container and, on pushes to `main`, publishes semver,
`sha-*`, and `latest` tags to GHCR plus forced major, major.minor, and semVer Git tags.
The repository intentionally contains no Kubernetes manifests; deployment is handled by
the user's GitOps tooling and can pin the exact semVer image tag or follow a stable
major/major.minor Git tag.

A Kubernetes workload mounts a standard TLS Secret at `/tls` containing `tls.crt` and
`tls.key`. Run the image as a one-shot Job, or as a CronJob with
`concurrencyPolicy: Forbid` for renewal propagation. Keep credentials in a Secret
(`envFrom`/`secretKeyRef`), run as UID/GID `65532`, disable the service-account token,
drop all capabilities, use `RuntimeDefault` seccomp, and set
`readOnlyRootFilesystem: true`. When the fingerprint matches, the steady-state run is a
single TLS connection and no reboot; a real renewal causes one reboot.

---

## 8. Acceptance criteria

Behavior:

- [ ] With a matching leaf already served and `SKIP_IF_MATCH=true`, the binary exits 0
      and issues **no** login/save/reboot requests (verified by test).
- [ ] With a new valid key pair, the binary logs in, saves, reboots, waits for
      `status == "running"`, observes the new fingerprint, and exits 0.
- [ ] `saveJson` 404/405 triggers the legacy endpoint (whose form enables SSL); no
      duplicate toggle is sent. `auto` toggles after a successful `saveJson` and falls
      back to legacy when that toggle is unsupported; `always` treats a JSON toggle
      404/405 as a warning. Legacy saves never send a separate toggle. Call order and
      bodies are asserted.
- [ ] A 2xx save response containing "unable to save key pair" does not abort; the
      reboot/verify path still runs.
- [ ] Both the `certificate` and `privateKey` form fields use CRLF line endings.
- [ ] Bad credentials exit 3 and never upload or reboot.
- [ ] Missing/invalid env, unreadable files, malformed PEM, key mismatch, expired leaf,
      or SAN mismatch exit 2 before any network mutation.
- [ ] Save failure exits 4 and no reboot request is made.
- [ ] Hub never reaches `running` before `REBOOT_TIMEOUT` exits 5.
- [ ] Hub runs but serves a different leaf through `VERIFY_TIMEOUT` exits 6, and the log
      shows expected vs. last observed fingerprint.
- [ ] `DRY_RUN=true` performs validation/probe only and exits 0 with credentials absent.
- [ ] SIGTERM/cancel is honored and the process exits non-zero promptly.

Build and image:

- [ ] `go build ./...` succeeds with an empty `require` block (stdlib only).
- [ ] `go vet ./...`, `gofmt -l`, `go test -race ./...` clean.
- [ ] Binary is static (`file`/`ldd`), image runs as UID 65532, has no shell, no package
      manager, and is < 25 MB.
- [ ] Image works with `readOnlyRootFilesystem: true` and a read-only `/tls` mount.
- [ ] Smoke test in §6.2 passes.

Observability and security:

- [ ] Logs include step, duration, certificate subject/SAN/expiry, and fingerprints.
- [ ] Logs never contain `HUB_PASSWORD`, the private key, PEM markers, cookie values, or
      full form bodies (grep-based test).
- [ ] Error messages are actionable but redacted.
- [ ] Container securityContext drops all capabilities, disallows privilege escalation,
      uses RuntimeDefault seccomp, and does not mount a service account token.

Deployment:

- [ ] Job completes with `kubectl wait --for=condition=complete`.
- [ ] CronJob with `concurrencyPolicy: Forbid` does not overlap.
- [ ] `kubectl logs` on a skip path shows "already current" without a reboot.

---

## 9. Security notes

1. **No secret logging.** Password, username, private key, cookies, and form bodies are
   excluded from logs and error text. Redaction is enforced by construction (typed
   helpers), not by regex after the fact. Response snippets are truncated.
2. **Least privilege.** Non-root UID/GID 65532, read-only root filesystem, all
   capabilities dropped, no privilege escalation, RuntimeDefault seccomp, no service
   account token, egress restricted by NetworkPolicy.
3. **Untrusted hub TLS is acknowledged.** `HUB_INSECURE_SKIP_VERIFY=true` is the default
   because the pre-update hub cert is typically self-signed. This makes the login
   vulnerable to an on-path attacker on an untrusted network. Mitigations: run on a
   trusted LAN/VPN, set `HUB_CA_FILE`, or set `HUB_INSECURE_SKIP_VERIFY=false` when the
   current cert is trusted. **The success decision never depends on this flag**; it is
   always the pinned leaf SHA-256 after reboot.
4. **Prevent bricking.** Local key/cert match, PEM validity, expiry, SAN coverage, chain
   sanity, and size limits are checked before login. `ALLOW_SAN_MISMATCH` exists but
   should stay `false`.
5. **Secrets at rest/in transit.** Use a Kubernetes Secret (ideally External Secrets),
   restrict RBAC to the namespace, and avoid `kubectl describe`/debug dumps that show env
   values. The TLS key file is mounted `0440` with `fsGroup` and is only read.
6. **Supply chain.** Pin base images by digest, rebuild regularly for Go security fixes,
   run `govulncheck`, generate an SBOM, and optionally sign the image (cosign). No
   third-party Go modules means a very small dependency surface.
7. **Response handling.** Cap response bodies at 1 MiB, truncate logged snippets, and
   restrict redirects to the same host to avoid cookie leakage.
8. **Operational safety.** A reboot interrupts Hubitat automations; schedule it and
   forbid concurrent runs. Keep the previous `tls.crt`/`tls.key` backed up because there
   is no API rollback path.
9. **Log hygiene in Kubernetes.** JSON logs to stdout; no host paths beyond the configured
   file paths; no certificate contents (public, but unnecessary and large).

---

## 10. Assumptions and open questions

Assumptions (all overridable by env, none blocking):

- `HUB_BASE_URL` points at the hub's local UI and is reachable from the cluster; HTTPS is
  preferred, HTTP is supported for bootstrap when UI SSL is still disabled.
- The mounted leaf covers `hubitat.tartarus.us` (or `ALLOW_SAN_MISMATCH=true` is set).
- The hub firmware supports `saveJson`; otherwise `auto` falls back to the legacy
  endpoint. Very old firmware may need `HUB_SAVE_API=legacy`; the legacy form enables SSL
  itself, so no separate toggle is sent in any mode.
- The uploaded chain can include intermediates; the hub serves what it is given.
- A reboot is acceptable and takes under `REBOOT_TIMEOUT` (5m default).
- The certificate is either publicly trusted (`VERIFY_TRUST_CHAIN=true` possible) or
  private/self-signed (fingerprint-only verification).

Decisions that could be revisited if requirements change:

- Credentials are env-only per the requirements. If secret-file mounting is preferred,
  add optional `HUB_USERNAME_FILE`/`HUB_PASSWORD_FILE` with file-over-env precedence.
- No automatic rollback is implemented because no supported API is known; a future
  enhancement could archive the previously served leaf (public only, no key) for audit.
- A Kubernetes controller watching the Secret (instead of a CronJob) would remove the
  up-to-24h propagation delay, but adds significant complexity and is out of scope.
