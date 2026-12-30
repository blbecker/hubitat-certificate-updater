# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# ---- build ----
FROM golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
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

ARG VERSION=dev

LABEL org.opencontainers.image.title="hubitat-cert-updater" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/blbecker/hubitat-certificate-updater"

COPY --from=build /out/hubitat-cert-updater /usr/local/bin/hubitat-cert-updater

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/hubitat-cert-updater"]
