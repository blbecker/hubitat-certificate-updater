IMAGE ?= hubitat-cert-updater:dev
VERSION ?= dev
GO ?= go
BIN := bin/hubitat-cert-updater

.PHONY: all build test test-race vet fmt check image smoke clean

all: check build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false \
		-ldflags="-s -w -X main.version=$(VERSION)" \
		-o $(BIN) ./cmd/hubitat-cert-updater

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

check:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	$(GO) vet ./...
	$(GO) test ./...

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

smoke: image
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	openssl req -x509 -newkey rsa:2048 -nodes \
		-keyout "$$tmp/tls.key" -out "$$tmp/tls.crt" -days 2 \
		-subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1; \
	chmod 755 "$$tmp"; chmod 644 "$$tmp/tls.crt" "$$tmp/tls.key"; \
	docker run --rm --read-only --user 65532:65532 \
		-v "$$tmp":/tls:ro \
		-e HUB_BASE_URL=https://127.0.0.1:9 -e DRY_RUN=true \
		$(IMAGE); \
	if docker run --rm --entrypoint /bin/sh $(IMAGE) -c true >/dev/null 2>&1; then \
		echo "image unexpectedly contains a shell"; exit 1; \
	fi; \
	echo "smoke: ok"

clean:
	rm -rf bin dist coverage.out
