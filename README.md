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
history using `GitVersion.yml` (`TrunkBased/preview1`). CI has three jobs:

- `build` runs for pull requests and pushes to `main`. It checks formatting,
  runs vet and tests with coverage, enforces the coverage gate, computes the
  GitVersion `semVer`, builds a version-stamped static binary and container
  image, and exports the coverage and image artifacts. It never logs in or
  pushes. Pull requests also verify the image has no shell and runs as
  `65532:65532`.
- `scan` runs after `build` for pull requests and pushes to `main`. It scans the
  exact image built by `build` with Trivy, uploads SARIF to code scanning, and
  publishes a CycloneDX SBOM artifact.
- `publish` runs only for pushes to `main`. It rebuilds and pushes
  `ghcr.io/<owner>/<repo>` with the semver tag plus a `sha-*` tag and `latest`,
  then force-updates the major, major.minor, and semVer Git tags.

### Coverage gate

`build` runs:

```sh
go test -count=1 -covermode=atomic -coverprofile=coverage.out ./...
```

Total coverage is the statement ratio across every block in the merged profile:
`100 * covered statements / total statements`. The gate compares the exact
integer ratio (`covered * 100 >= 80.0 * statements`); it does not compare the
rounded percentages shown in the table. Displayed values are rounded to one
decimal, so a raw ratio just below `80.0%` can display as `80.0%` but still
fail. Packages with no tests contribute uncovered statements; zero-statement
packages are omitted from both numerator and denominator. There is no
per-package threshold. A total of exactly `80.0%` passes; anything lower fails
the `build` check with an `::error::` annotation.

The run summary includes a per-package table. The `coverage-report` artifact is
retained for 14 days and contains `coverage.out`, `coverage.txt`,
`coverage.html`, `coverage-by-package.tsv`, and `coverage-total.txt`.
`coverage-total.txt` stores the raw covered and total statement counts used by
the exact gate.

To reproduce locally:

```sh
go test -count=1 -covermode=atomic -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
go tool cover -html=coverage.out -o coverage.html

covered="$(awk 'NR > 1 && $3 + 0 > 0 { covered += $2 } END { print covered + 0 }' coverage.out)"
statements="$(awk 'NR > 1 { statements += $2 } END { print statements + 0 }' coverage.out)"
awk -v c="${covered}" -v s="${statements}" -v m="80.0" 'BEGIN {
  if (s + 0 <= 0) {
    print "no statements found"
    exit 1
  }
  if (c * 100 < m * s) {
    printf "exact coverage %.2f%% (%d/%d statements) is below %.1f%%\n", 100 * c / s, c, s, m
    exit 1
  }
  printf "exact coverage %.2f%% (%d/%d statements) meets %.1f%%\n", 100 * c / s, c, s, m
}'
```

Set `m` to a value above the current total, such as `99.9`, to verify the
failure path. The threshold logic is inline in the workflow; there is no helper
script.

### Image scan and SBOM

`build` saves and uploads the loaded image as the `container-image` artifact
(1-day retention). `scan` downloads and loads that exact artifact, so it does
not rebuild or mutate the image.

Trivy scans the image for `CRITICAL` and `HIGH` vulnerabilities, ignoring
unfixed findings, and is report-only by default (`exit-code: "0"`). Results are
uploaded to code scanning as SARIF with category `trivy-image` for pushes and
same-repository pull requests. The `trivy-sarif` artifact (14 days) is uploaded
from the scan job when available; its `if-no-files-found: warn` setting avoids
masking the primary scan result with another failure.

The second Trivy pass emits a validated CycloneDX JSON SBOM, uploaded as the
`sbom-cyclonedx` artifact (30 days). The SARIF upload and fallback artifact run
first; the SBOM steps then run independently with `if: ${{ !cancelled() }}`, so
a SARIF upload failure cannot suppress the SBOM, and an SBOM failure cannot undo
the already-completed SARIF upload. The SBOM upload uses
`if-no-files-found: warn` so a generation or validation failure does not add a
secondary missing-artifact error. The SBOM is not submitted to code scanning or
GitHub dependency submission; this module is stdlib-only and GitHub already
parses `go.mod` for its dependency graph.

Code scanning requires a public repository or GitHub Advanced Security on a
private repository. Set the repository variable
`CODE_SCANNING_ENABLED=false` to skip the SARIF upload while keeping the
artifact. Fork pull requests also skip the upload because their
`GITHUB_TOKEN` is read-only, but Trivy still runs and the SARIF artifact is
available.

To make vulnerability findings a gate later, change the Trivy SARIF step's
`exit-code` to `"1"` and use a combined upload condition that preserves the
existing guards:

```yaml
if: ${{ !cancelled() && vars.CODE_SCANNING_ENABLED != 'false' && (github.event_name == 'push' || github.event.pull_request.head.repo.full_name == github.repository) }}
```

This uploads findings after a non-zero Trivy exit while still skipping code
scanning when it is disabled or unavailable to fork pull requests.

CI uses only `GITHUB_TOKEN` plus the optional `CODE_SCANNING_ENABLED`
repository variable; no new secrets are required. Permissions are limited per
job:

| Job | `contents` | `actions` | `security-events` | `packages` |
|---|---|---|---|---|
| workflow default | read | — | — | — |
| `build` | read | — | — | — |
| `scan` | read | read | write | — |
| `publish` | write | — | — | write |

To reproduce the scan locally:

```sh
docker build --build-arg VERSION=test -t hubitat-cert-updater:test .
trivy image --scanners vuln --severity CRITICAL,HIGH --ignore-unfixed \
  --format sarif --output trivy-results.sarif hubitat-cert-updater:test
trivy image --format cyclonedx --output sbom.cdx.json hubitat-cert-updater:test
jq -e '.version == "2.1.0"' trivy-results.sarif
jq -e '.bomFormat == "CycloneDX"' sbom.cdx.json
```

Generated coverage and scan files are ignored by git.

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
