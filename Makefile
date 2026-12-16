.PHONY: build test test-race lint vuln web check-assets e2e e2e-playground test-integration docker docs demo

# Printed by `wetsign version` (main.version)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

# The web component is not rebuilt here: gate/assets/wetsign.js is committed (`make web` regenerates it).
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/wetsign ./cmd/wetsign

test:
	go test ./...
	cd web && npm test

test-race:
	go test -race ./...

lint:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	go vet ./...
	go mod tidy -diff
	cd web && npm run lint && npm run typecheck

# govulncheck must be built with the Go that builds this module (`go run pkg@version` would otherwise pick the Go
# its own go.mod names, which cannot read newer standard library sources).
vuln:
	GOTOOLCHAIN=$$(go env GOVERSION) go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
	cd web && npm audit --omit=dev

# The web component (web/), built into gate/assets/wetsign.js, which the Go library embeds.
web:
	cd web && npm ci && npm run build

# gate/assets/wetsign.js is generated but committed: fail when it differs from a fresh build of web/.
check-assets: web
	@git diff --exit-code gate/assets/wetsign.js || \
		(echo "gate/assets/wetsign.js is out of date: run make web and commit it"; exit 1)

# The demo in a real browser (needs Playwright and Chromium available to Node, from e2e/).
e2e: build
	node e2e/run.cjs

# Adapters against real Redis or Valkey, Postgres, Vault, Keycloak, Envoy, Traefik and OPA in local containers.
# Needs Docker; `make test` skips these tests.
test-integration:
	WETSIGN_INTEGRATION=1 go test -count=1 -run Integration ./...

docker:
	docker build -t wetsign --build-arg VERSION=$(VERSION) .

# The documentation site (pip install -r docs/requirements.txt). The "Try it" page (docs/playground/) needs the
# browser bundle next to it; it is copied in, never committed twice. Try it with: cd site && python3 -m http.server
docs:
	mkdocs build --strict
	cp gate/assets/wetsign.js site/playground/wetsign.js

# The "Try it" page in a real browser, served under /wetsign/ as on GitHub Pages (needs Playwright, from e2e/).
e2e-playground: docs
	node e2e/playground.cjs site

demo:
	go run ./cmd/wetsign demo
