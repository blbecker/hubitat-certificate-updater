# hubitat-cert-updater

A one-shot, stdlib-only Go program and hardened container that installs a TLS
certificate/key pair on a Hubitat hub, reboots it, and verifies that the hub is
actually serving the uploaded leaf certificate.

The upload response is not authoritative. Success is declared only after the
hub restarts and its TLS endpoint serves the expected leaf SHA-256
fingerprint.

Design specification: [DESIGN.md](DESIGN.md).

## What it does

1. Reads `tls.crt` / `tls.key` from a mounted Kubernetes TLS Secret.
2. Validates the pair locally: PEM parsing, key match, expiry, SAN coverage,
   chain link sanity, and size limits. Nothing is sent to the hub if this fails.
3. Probes the hub's current TLS leaf. If it already matches and
   `SKIP_IF_MATCH=true`, exits `0` without logging in or rebooting.
4. Logs in with the local Hubitat admin account: fetches `/login`, posts the
   credentials, requires the POST to land on the hub root (`/`), then probes the
   protected `/hub/advanced/certificate` page to confirm the session is
   authenticated. Uploads the pair to
   `/hub/advanced/certificate/saveJson`, falling back to the legacy form
   endpoint on `404`/`405`. In `auto` mode, a successful JSON save is followed
   by `/hub/toggleUISSLEnabled`; if that toggle is unsupported, the legacy form
   is used and enables SSL itself. The legacy form also enables SSL itself, so
   no separate toggle follows it.
5. Requests a hub reboot, then polls `/hubStatus` until `status == "running"`.
6. Reconnects to the TLS endpoint and compares the served leaf fingerprint.
7. Exits `0` only after the fingerprint matches (and, if enabled, the chain
   validates).

There is no rollback API. The design is deliberately *fail-before-touch*:
invalid input can never reach the hub, and a failed save never reboots.

## Configuration

All configuration comes from environment variables. Empty strings are treated
as unset (except where noted). Unknown variables are ignored. Durations use Go
syntax (`30s`, `5m`).

### Required

| Variable | Default | Secret | Description |
|---|---|---|---|
| `HUB_BASE_URL` | — | no | Hub base URL, e.g. `https://hubitat.tartarus.us`. `http` or `https`, host required, no path/query/fragment/userinfo, trailing slash stripped. `http` is allowed for bootstrap but logs a warning. |
| `HUB_USERNAME` | — | **yes** | Local Hubitat admin username. Never logged. Required unless `DRY_RUN=true`. |
| `HUB_PASSWORD` | — | **yes** | Local Hubitat admin password. Never logged. Required unless `DRY_RUN=true`. |

### Certificate input

| Variable | Default | Description |
|---|---|---|
| `TLS_CERT_FILE` | `/tls/tls.crt` | PEM full chain; the first `CERTIFICATE` block is the leaf. Max 1 MiB. |
| `TLS_KEY_FILE` | `/tls/tls.key` | PEM private key (`PRIVATE KEY`, `RSA PRIVATE KEY`, or `EC PRIVATE KEY`). Max 64 KiB. |

The certificate and key are never written anywhere; the private key is kept in
memory only.

### Hub connection / TLS

| Variable | Default | Description |
|---|---|---|
| `HUB_INSECURE_SKIP_VERIFY` | `true` | Skip chain verification for **API calls to the hub**. Defaults to `true` because the pre-update certificate is usually self-signed. The success decision is always fingerprint-based and is unaffected. |
| `HUB_CA_FILE` | unset | Optional PEM CA bundle for API calls. Setting it implies chain verification and overrides `HUB_INSECURE_SKIP_VERIFY`. Also used by `VERIFY_TRUST_CHAIN` when set. |
| `HUB_TLS_ADDR` | derived | `host:port` probed for the served leaf. For an `https` base URL, uses its explicit port if present, otherwise `443`; for an `http` base URL, always `443` (the API port is not the TLS port). Set explicitly to override. |
| `HUB_TLS_SERVER_NAME` | derived | SNI name and preflight SAN target. Defaults to the `HUB_BASE_URL` hostname. |

### Behavior

| Variable | Default | Description |
|---|---|---|
| `SKIP_IF_MATCH` | `true` | Exit `0` without logging in when the hub already serves the desired leaf. Set `false` to force upload/reboot. |
| `DRY_RUN` | `false` | Validate inputs, log the desired fingerprint, probe the current leaf, and exit `0` with no mutating request. Credentials optional. |
| `HUB_SAVE_API` | `auto` | `auto` tries `saveJson` and falls back to legacy on `404`/`405`; `json` uses only the modern endpoint; `legacy` uses only the legacy endpoint. |
| `SSL_ENABLE_MODE` | `auto` | `auto` posts `/hub/toggleUISSLEnabled` after a successful `saveJson`; if that endpoint is unsupported (`404`/`405`), it falls back to the legacy save, whose form sets `toggleSSLEnableFlag=on`. `always` attempts the toggle after a successful `saveJson` and treats toggle `404`/`405` as a warning. Legacy saves always request SSL via the form when mode is not `never` and never send a separate toggle. `never` never requests SSL enablement. |
| `ALLOW_SAN_MISMATCH` | `false` | Allow a leaf that does not cover `HUB_TLS_SERVER_NAME`. Keep `false`. |
| `STRICT_CHAIN` | `false` | Treat broken issuer/subject links in the uploaded chain as fatal instead of a warning. |
| `VERIFY_TRUST_CHAIN` | `false` | After reboot, additionally verify the served chain against system roots or `HUB_CA_FILE`. Fingerprint matching is always required. |
| `MIN_CERT_VALIDITY` | `0s` | If greater than zero, fail preflight when the leaf expires sooner than this. Expiry itself is always fatal. |

### Timeouts

| Variable | Default | Description |
|---|---|---|
| `HTTP_TIMEOUT` | `30s` | Per-request timeout for login/save/toggle. |
| `REBOOT_TIMEOUT` | `5m` | Maximum time after the reboot request to observe `status == "running"`. |
| `VERIFY_TIMEOUT` | `2m` | Maximum time after "running" to observe the desired fingerprint. |
| `POLL_INTERVAL` | `5s` | `/hubStatus` poll interval. |
| `VERIFY_POLL_INTERVAL` | `3s` | TLS verification retry interval. |
| `REBOOT_DELAY` | `2s` | Pause after save/toggle before requesting reboot. |
| `TOTAL_TIMEOUT` | `10m` | Overall budget, enforced with `context.WithTimeout`. Should exceed `REBOOT_TIMEOUT + VERIFY_TIMEOUT`. |

### Logging

| Variable | Default | Description |
|---|---|---|
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. |
| `LOG_FORMAT` | `text` | `text` or `json`. JSON is recommended in Kubernetes. |

Debug logs record request method, path, status, duration, and cookie count.
They never include credentials, cookies, form bodies, or key material.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Success: uploaded + rebooted + verified, or already current |
| `1` | Internal/unexpected error, cancellation, or I/O error |
| `2` | Configuration or input error (env, files, PEM, key mismatch, expiry, SAN) |
| `3` | Authentication failure (login, or save/reboot/status returning 401/403 or a login page) |
| `4` | Certificate save or SSL-enable failure (`auto` falls back to legacy on toggle 404/405; `always` tolerates toggle 404/405) |
| `5` | Reboot or hub-status failure |
| `6` | Post-reboot fingerprint/chain verification failure |

The process logs the final `exit_code` field and calls `os.Exit` exactly once.

## Build and test

```sh
make build          # static binary in bin/
make test           # go test ./...
make test-race      # go test -race ./...
make vet
make check          # gofmt check + vet + test
make image          # docker build
make smoke          # build image, run DRY_RUN smoke test
```

The binary is built with `CGO_ENABLED=0` and has no third-party dependencies.
Local builds use the `Makefile` defaults and do not invoke GitVersion.

## Versioning and CI

[GitVersion](https://gitversion.net/) derives the semantic version from git
history using `GitVersion.yml` (`TrunkBased/preview1`). CI has two jobs:

- `build` runs for pull requests and pushes to `main`. It checks formatting,
  runs vet and tests, computes the GitVersion `semVer`, builds a version-stamped
  static binary and container image, but never logs in or pushes. Pull requests
  also load the image and verify that it has no shell and runs as
  `65532:65532`.
- `publish` runs only for pushes to `main`. It rebuilds and pushes
  `ghcr.io/<owner>/<repo>` with the semver tag plus a `sha-*` tag and `latest`,
  then force-updates the major, major.minor, and semVer Git tags.

## Container

The runtime image is `gcr.io/distroless/static-debian12:nonroot`:

- runs as UID/GID `65532`,
- has no shell or package manager,
- includes CA certificates for `VERIFY_TRUST_CHAIN`,
- works with `readOnlyRootFilesystem: true`,
- writes nothing to disk.

```sh
docker build -t hubitat-cert-updater:dev .
docker run --rm --read-only --user 65532:65532 \
  -v "$PWD/tls:/tls:ro" \
  -e HUB_BASE_URL=https://hubitat.example.test \
  -e HUB_USERNAME=admin \
  -e HUB_PASSWORD=secret \
  hubitat-cert-updater:dev
```

## Deployment

CI publishes semver-tagged images to GHCR, and the workload is deployed by the
user's GitOps tooling; this repository intentionally contains no Kubernetes
manifests. Deployments can pin the exact semVer tag or follow the major or
major.minor Git tag.

The workload mounts a standard Kubernetes TLS Secret at `/tls` containing
`tls.crt` and `tls.key`. A one-shot Job or a CronJob with
`concurrencyPolicy: Forbid` is appropriate. When the fingerprint matches, the
steady-state run is a single TLS connection and no reboot. Schedule runs outside
automation-critical windows: a real renewal causes one reboot.

## Security notes

- Credentials and the private key are never logged. `Config` implements
  `Redacted()`/`String()` and no code formats it with `%+v`.
- `HUB_INSECURE_SKIP_VERIFY=true` is the default because the old hub
  certificate is usually self-signed. Run on a trusted LAN/VPN, set
  `HUB_CA_FILE`, or set the flag to `false` when the current certificate is
  trusted. Verification of the result never depends on this flag.
- Preflight validation prevents uploading an invalid or mismatched pair; there
  is no rollback API.
- Keep the previous `tls.crt`/`tls.key` backed up. Recovery from a bad
  certificate is manual.
- Use RBAC-limited namespaces and External Secrets/Sealed Secrets/SOPS. The
  container base images are pinned by digest; refresh those pins deliberately.

## Troubleshooting

**"hub reported unable to save key pair"** — a known Hubitat bug: the hub may
return HTTP 2xx with that warning after a successful save. The updater logs a
warning but continues to reboot and verify. If verification then fails, the save
really did fail; re-run with a known-good Secret.

**Hub takes a long time to return** — increase `REBOOT_TIMEOUT` and keep
`TOTAL_TIMEOUT` larger than `REBOOT_TIMEOUT + VERIFY_TIMEOUT`.

**SSL is disabled / bootstrap over HTTP** — set
`HUB_BASE_URL=http://host` and optionally `HUB_TLS_ADDR=host:443`. An HTTP base
URL logs a warning and defaults the TLS probe to port `443` (never the HTTP API
port). `SSL_ENABLE_MODE=always` attempts the UI SSL toggle after a successful
`saveJson`; legacy saves enable SSL through their form.

**SAN mismatch** — the leaf must cover `HUB_TLS_SERVER_NAME` (default: the
`HUB_BASE_URL` hostname). Fix the certificate; only use
`ALLOW_SAN_MISMATCH=true` temporarily.

**Chain warnings** — the uploaded PEM should be leaf first, then intermediates.
`STRICT_CHAIN=true` promotes ordering problems to errors.

**Verification fails with different fingerprints** — the log shows expected and
last observed SHA-256. Confirm the Secret was updated, the hub actually rebooted,
and polling reaches the intended address. `VERIFY_TRUST_CHAIN=true` additionally
requires the served chain to be trusted by the system roots or `HUB_CA_FILE`.

**Firmware update in progress** — do not run the Job during a firmware update.
Never run two updater instances concurrently; use
`concurrencyPolicy: Forbid` or a job lock.
