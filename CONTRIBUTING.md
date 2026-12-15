# Contributing to wetsign

Thanks for taking the time. Bug reports, documentation fixes and code are all welcome.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Please report security problems privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Reporting a problem

The most useful bug report contains:

- what you did, what you expected and what happened, with the message the page showed if there was one,
- the version (`wetsign version`, the Go module version in your `go.mod`, or the npm package version),
- your browser and operating system,
- how wetsign is set up: the Go library, `wetsign proxy` or `wetsign authorizer`, and which approvers and integrations are switched on. Name the settings that are set, never their values if they are secrets,
- the log lines around the problem. They never contain secrets or tokens, but check for host and user names you would rather not share.

## Development setup

You need Go 1.26 (`go.mod` has the exact version) and Node 24.22.1 or newer. No identity provider, approver service or database is required: tests use in-process fakes.

```sh
git clone https://github.com/cB-Sigma/wetsign.git
cd wetsign
make build         # bin/wetsign
make demo          # the demo, on your machine
```

`gate/assets/wetsign.js`, the web component the library embeds, is committed. After changing anything in `web/`, run `make web` and commit the regenerated file with your change.

### Checks

```sh
make lint              # gofmt, go vet, go mod tidy -diff, eslint, tsc
make test              # go test ./... and the web component's tests
make vuln              # govulncheck and npm audit
make check-assets      # gate/assets/wetsign.js matches a fresh build of web/
make e2e               # the demo in Chromium (needs Playwright and Chromium available to Node, from e2e/)
make test-integration  # adapters against real Redis or Valkey, Postgres, Vault, Keycloak, Envoy, Traefik, OPA (needs Docker)
make docs              # the documentation site (pip install -r docs/requirements.txt)
```

CI runs all of these except `make docs`, which the Docs workflow builds. Run `make e2e` for anything that changes the web component, the demo or the gate's flow, and `make test-integration` for changes to an adapter.

## Project layout

| Path | What lives there |
| --- | --- |
| `gate/` | The core: the middleware, the canonical action, the challenge, the store and tiers. `gate/assets/wetsign.js` is generated from `web/`. |
| `approver/` | The approvers: the built-in one and the adapters. |
| `receipt/`, `audit/`, `httpsig/` | Signed receipts, audit events, HTTP message signatures. |
| `cmd/wetsign` | The binary: `proxy`, `authorizer`, `demo`, `version`. |
| `web/` | The web component (TypeScript, no framework), published to npm as `@cb-sigma/wetsign`. |
| `e2e/` | The end-to-end suite against the demo (Playwright and Chromium). |
| `docs/` | The documentation site and the specification (`docs/spec/`). |

## Guidelines

[AGENTS.md](AGENTS.md) holds the rules every change follows. In short:

- **The core's four duties are never loosened.** Store the canonical action, bind the challenge to it, consume the approval once, execute only the stored action.
- **The specification is versioned.** Hash raw bytes; anything hashed or sent over the wire changes only with a new version of `docs/spec/`.
- **Approvers are graded.** Configuration can lower an approver's maximum tier, never raise it, and nothing falls back downwards.
- **Integrations are optional and fail closed.** An error, a timeout or an unexpected answer is a refusal.
- **Tests contact nothing real.** Use in-process fakes; real services only in `make test-integration`.
- **Claims are honest.** Nothing has been tested against a real computer-use agent yet; say so, and label untested behaviour experimental.
- **Text only.** No binary files in the repository.

## Pull requests

1. Open an issue first for anything larger than a small fix, so the approach can be agreed before you invest time.
2. Create a branch, make focused commits, and run the checks above.
3. Open the pull request against `main` and fill in the template. CI must be green.

Commit messages: a short imperative subject (`Refuse an approval for a changed action`), and a body explaining why when it is not obvious.

## Releasing (maintainers)

First add a section `## X.Y.Z` to [CHANGELOG.md](CHANGELOG.md) on `main`: the release is refused without one, and that section becomes the GitHub release's notes (`scripts/release-notes.sh X.Y.Z` prints it). Then tag `vX.Y.Z` on `main` and push the tag, or run the Release workflow on `main` with the version. The release workflow runs the checks, publishes the container image to `ghcr.io/cb-sigma/wetsign`, creates a GitHub release with the `wetsign` binary for Linux, macOS and Windows, and publishes the web component to npm as `@cb-sigma/wetsign` (a prerelease under the dist-tag `next`) when the `NPM_TOKEN` secret is set.

## License

By contributing you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
