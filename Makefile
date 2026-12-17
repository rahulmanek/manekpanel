export PATH := $(HOME)/.local/go/bin:$(HOME)/.local/node/bin:$(HOME)/go/bin:$(PATH)

PANEL_VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 1.0.0)
PANEL_COMMIT  ?= $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo dev)
BUILD_DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
VER_PKG       := github.com/rahulmanek/manekpanel/internal/version
GO_LDFLAGS    := -s -w -X $(VER_PKG).Version=$(PANEL_VERSION) -X $(VER_PKG).Commit=$(PANEL_COMMIT) -X $(VER_PKG).BuildDate=$(BUILD_DATE)

.PHONY: sqlc openapi-ts build-web build-api build-agent build-cli build-sftp build-all install-bins validate-deploy test

sqlc:
	cd internal/db && sqlc generate

build-web:
	cd web && (pnpm install --frozen-lockfile || pnpm install)
	cd web && pnpm build
	rm -rf apps/manekpanel-api/webdist && mkdir -p apps/manekpanel-api/webdist
	cp -r web/dist/* apps/manekpanel-api/webdist/

build-api:
	cd apps/manekpanel-api && CGO_ENABLED=0 go build -ldflags "$(GO_LDFLAGS)" -o ../../bin/manekpanel-api .

build-agent:
	cd apps/manekpanel-agent && CGO_ENABLED=0 go build -ldflags "$(GO_LDFLAGS)" -o ../../bin/manekpanel-agent .

build-cli:
	cd apps/manekpanel && CGO_ENABLED=0 go build -ldflags "$(GO_LDFLAGS)" -o ../../bin/manekpanel .

build-sftp:
	cd apps/manekpanel-sftp && CGO_ENABLED=0 go build -ldflags "$(GO_LDFLAGS)" -o ../../bin/manekpanel-sftp .

build-all: build-web build-api build-agent build-cli build-sftp

install-bins:
	install -m 0755 bin/manekpanel-api /usr/local/bin/manekpanel-api
	install -m 0755 bin/manekpanel-agent /usr/local/bin/manekpanel-agent
	install -m 0755 bin/manekpanel /usr/local/bin/manekpanel
	install -m 0755 bin/manekpanel-sftp /usr/local/bin/manekpanel-sftp
	install -m 0755 deploy/update.sh /usr/local/bin/manekpanel-update

validate-deploy:
	bash -n deploy/install.sh deploy/update.sh deploy/bulwark/build-lite.sh
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck deploy/install.sh deploy/update.sh deploy/bulwark/build-lite.sh; else echo "[SKIP] shellcheck not installed"; fi

openapi-ts:
	cd apps/manekpanel-api && go run . --dump-openapi ../../web/openapi.json
	cd web && pnpm openapi-typescript openapi.json -o src/api/schema.d.ts

test:
	go test -v ./internal/... ./apps/manekpanel-api/... ./apps/manekpanel-agent/... ./apps/manekpanel-sftp/... ./apps/manekpanel/...
