# Install

wetsign is one program, `wetsign`, with seven subcommands, a container image, a Go module, and npm packages for
Node, React and plain pages. Pick what fits where it will run.

| You want | Get |
| --- | --- |
| Protection inside a Node (Express) app | `npm install @cb-sigma/wetsign-node` ([Node and React](node-react.md)) |
| The page side in a React app | `npm install @cb-sigma/wetsign-react` |
| The page side in a page without React | `npm install @cb-sigma/wetsign`, or the copy the server serves at `{prefix}wetsign.js` |
| The proxy or the authorizer, on a server | the binary or the container image |
| Protection inside a Go application | the Go module |

## The binary

Each [GitHub release](https://github.com/cB-Sigma/wetsign/releases) has `wetsign` for Linux, macOS and Windows on
amd64 and arm64, with a `checksums.txt`. The install script downloads the archive for your system, checks it against
`checksums.txt` and puts `wetsign` in `~/.local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wetsign/main/scripts/install.sh | sh
```

Settings go on the `sh` side of the pipe:

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wetsign/main/scripts/install.sh | VERSION=v0.1.0 sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wetsign/main/scripts/install.sh | sudo env BINDIR=/usr/local/bin sh
```

Without `VERSION` the script installs the latest release, which never names a prerelease. On Windows, download
`wetsign_<version>_windows_<arch>.zip` from the release page and check it against `checksums.txt` yourself.

With Go 1.26 or newer, `go install` works too (it reports its version as `dev`):

```sh
go install github.com/cB-Sigma/wetsign/cmd/wetsign@v0.1.0
```

## Subcommands

| Command | What it does |
| --- | --- |
| `wetsign proxy -config FILE` | runs the gate as the reverse proxy in front of the application ([in-path mode](../how-it-works/deployment-modes.md)) |
| `wetsign authorizer -config FILE` | runs the gate as Envoy's or Traefik's external authorizer |
| `wetsign engine -config -` | the local helper the Node module starts for you; not run by hand ([engine](../how-it-works/deployment-modes.md#the-node-module-engine)) |
| `wetsign demo` | runs Driftwood, a small pretend product, to try it on ([quick start](quickstart.md)) |
| `wetsign keygen -out FILE` | writes a new Ed25519 private key (PKCS#8 PEM, owner-only) for `receipts.key_file` or `hop_key_file` |
| `wetsign verify-receipt -keys URL\|FILE` | checks a receipt read from standard input against the gate's keys ([receipts](../integrations/receipts.md)) |
| `wetsign version` | prints the version |

`proxy` and `authorizer` read `/etc/wetsign/config.yaml` unless `-config` says otherwise. The configuration's `mode`
must match the subcommand. `-check` loads and builds the configuration, prints `configuration ok` and exits. The
[configuration reference](../reference/configuration.md) lists every key.

## The container image

The image is `ghcr.io/cb-sigma/wetsign`, for linux/amd64 and linux/arm64. Each release is tagged `:X.Y.Z`, `:X.Y`
and `:latest`; a prerelease such as `1.2.3-rc.1` gets only its own tag. Pin a version. It is distroless, runs as
`nonroot` (65532), exposes 8080, and by default runs `wetsign proxy -config /etc/wetsign/config.yaml`:

```sh
docker run --rm -p 8080:8080 \
  -v "$PWD/wetsign.yaml:/etc/wetsign/config.yaml:ro" \
  ghcr.io/cb-sigma/wetsign:0.1.0
```

For authorizer mode, pass the subcommand: `... ghcr.io/cb-sigma/wetsign:0.1.0 authorizer -config
/etc/wetsign/config.yaml`, and publish the check endpoint's port only where the proxy can reach it.

Key and secret files named in the configuration (`hop_key_file`, `receipts.key_file`, token and password files) must
be mounted too. Key files must be readable by their owner only.

## The Go module

```sh
go get github.com/cB-Sigma/wetsign@v0.1.0
```

The module path is `github.com/cB-Sigma/wetsign`. It needs Go 1.26. See the [Go API](../reference/go-api.md).

## The npm packages

| Package | What it is |
| --- | --- |
| `@cb-sigma/wetsign-node` | Express middleware. Node 20 or later. It installs the `wetsign` program for your computer as an optional dependency: one of `@cb-sigma/wetsign-linux-x64`, `-linux-arm64`, `-darwin-x64`, `-darwin-arm64`, `-win32-x64` or `-win32-arm64`. |
| `@cb-sigma/wetsign-react` | React 18 or 19 components and hooks. It brings in `@cb-sigma/wetsign`. |
| `@cb-sigma/wetsign` | The plain browser package: `wetsignFetch` and the custom elements. |

If your install leaves optional dependencies out, the Node module cannot find the program. Set `WETSIGN_BIN` to
its path, or install with optional dependencies. In Docker, install inside the image, so that the Linux program is
the one installed.

Without a bundler, load the copy the server serves: `<script src="/.wetsign/wetsign.js"></script>`. See the
[web component](../reference/web-component.md).

## Build from source

With Go 1.26 (and Node 24 for the web component):

```sh
make build      # bin/wetsign; the web component is not rebuilt: gate/assets/wetsign.js is committed
make web        # rebuild gate/assets/wetsign.js from web/
make docker     # the image, as the release builds it
make test       # Go tests and the web component's tests
make e2e        # the demo in Chromium (needs Playwright)
```

`make test-integration` runs the adapters against real Redis or Valkey, Postgres, Vault, Keycloak, Envoy, Traefik
and OPA in local containers; it needs Docker. `make test` skips those tests.
