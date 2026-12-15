# Configuration

`wetsign proxy` and `wetsign authorizer` read one YAML file (`-config`, default `/etc/wetsign/config.yaml`).
`-check` loads it, builds everything, prints `configuration ok` and exits. `wetsign engine`, which the Node module
starts for you, reads the same format; see [engine mode](#engine-mode).

- **Unknown keys are errors**, so a misspelt setting never silently leaves an integration off.
- **Every integration is its own section** and is off until that section is present. A section that is present
  but incomplete is an error at start-up, never a half-enabled integration.
- **Secrets live in files** (`*_file`), read at start, trimmed of surrounding whitespace. Key files (`hop_key_file`,
  `receipts.key_file`) must be readable by their owner only.
- **Durations** are Go durations: `90s`, `3m`, `24h`.

The Go library takes the same settings as structs ([Go API](go-api.md)). The OTP and UPI approvers are Go library
only: they have no YAML section.

A complete example: [examples/config/proxy.yaml](https://github.com/cB-Sigma/wetsign/blob/main/examples/config/proxy.yaml).

## Top level

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `site` | string | **required** | Names the requester in every approval summary; the default receipt issuer. |
| `mode` | `proxy`, `authorizer` or `engine` | **required** | Must match the subcommand. |
| `listen` | address | `:8080`; `127.0.0.1:0` in engine mode | The public listener: in proxy mode everything, in authorizer mode the gate's own endpoints, in engine mode the local API (loopback only). |
| `origins` | list of origins | **required** | The origins your pages are served from (`https://portal.example`). State-changing calls to the gate must carry one of them as `Origin`. The first is the OIDC redirect origin and the default phone origin. |
| `prefix` | path | `/.wetsign/` | The public path of the gate's own endpoints. Starts and ends with `/`. |
| `upstream` | URL | required in proxy mode | The application. Not allowed in authorizer mode. |
| `preserve_host` | bool | `false` | Proxy mode: send the original `Host` to the application instead of the upstream's. |
| `authorizer` | section | required in authorizer mode | See [authorizer](#authorizer). Not allowed in proxy mode. |
| `identity` | section | **required** (not in engine mode) | Who is signed in. See [identity](#identity). |
| `routes` | list | none (not in engine mode) | The protected routes. See [routes](#routes). With none, everything passes through (a warning is logged). |
| `challenge_ttl` | duration | `3m` (at most `15m`) | How long an approval may take. |
| `redeem_window` | duration | `60s` | How long after approval the retry must arrive. |
| `max_body` | bytes | `1048576` (1 MiB) | The largest protected request body. Larger requests are refused (`413 too_large`), never passed. |
| `max_per_minute` | int | `20` | Challenges per subject per minute, per replica. |
| `approvers` | section | none | See [approvers](#approvers). With none, every protected action is refused (a warning is logged). |
| `caps` | map of approver ID to 1, 2 or 3 | none | Lowers an approver's maximum tier. A cap above the approver's own maximum has no effect; nothing raises one. An unknown ID is an error. |
| `state` | section | memory | Shared state. See [state](#state). |
| `receipts` | section | a key generated at start | See [receipts](#receipts). |
| `hop_key_file` | path | a key generated at start | Ed25519 private key (PKCS#8 PEM, owner-only) that signs released requests, bring-your-own approver calls and audit webhooks. `wetsign keygen` makes one. |
| `audit` | section | standard output | See [audit](#audit). |
| `policy` | section | none | See [policy](#policy). |
| `score` | section | the page's own evidence | What decides whether a request looks automated, for routes with `when: suspected`. See [score](#score). |

## authorizer

Authorizer mode only ([proxies](../integrations/proxies.md)).

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `authorizer.dialect` | `envoy` or `traefik` | **required** | How the check request describes the original request. |
| `authorizer.path_prefix` | path | none | Envoy only: `http_service.path_prefix`. Starts with `/`, does not end with one. |
| `authorizer.listen` | address | **required** | The check endpoint. It believes what the check request says: bind it where only the proxy can reach it. |

## identity

Exactly one of `header` or `endpoint`. wetsign has no users of its own.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `identity.header.subject` | header name | **required** | A header set by the authenticating proxy in front (oauth2-proxy, an ingress with OIDC). Safe only if that proxy removes it from client requests and nothing else can reach the gate. Exactly one value is accepted. |
| `identity.header.auth_time` | header name | none | A header with the last interactive sign-in, Unix seconds. Without it, enrolment in the built-in approver is refused. |
| `identity.endpoint.url` | URL | **required** | A "who am I" URL, asked with `GET` for every protected request. `200` with JSON for a signed-in user; anything else refuses. |
| `identity.endpoint.forward` | list of header names | `Cookie`, `Authorization` | The request headers passed on to the URL. |
| `identity.endpoint.subject_field` | string | `sub` | The JSON member holding the subject. |
| `identity.endpoint.auth_time_field` | string | `auth_time` | The JSON member holding the last sign-in, Unix seconds. |
| `identity.endpoint.timeout` | duration | `3s` | Bounds each call. |

## routes

Each route protects one method and path.

```yaml
routes:
  - match: DELETE /api/projects/{id}
    tier: 1
    message: "Delete project {{.path.id}} permanently"
    risk: delete
  - match: POST /api/admins
    tier: 1
    message: "Add {{.json.email}} as an admin"
    risk: change
    when: suspected
```

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `routes[].match` | `"METHOD /path"` | **required** | A Go `net/http` pattern with a method: `POST /api/admins`, `DELETE /api/projects/{id}`. Listing the same pattern twice is an error. |
| `routes[].tier` | 1, 2 or 3 | **required** | How the person must approve: **1** a passkey on this computer, **2** a security key, **3** their phone ([tiers](../how-it-works/tiers.md)). Policy can raise it. |
| `routes[].verified_separation` | bool | `false` | With tier 2: only a security key the gate has checked is a genuine hardware key will do. |
| `routes[].message` | template | **required** | The sentence the person approves, in plain words: `"Delete project {{.path.id}} permanently"`. At most 120 characters after rendering. |
| `routes[].risk` | string | none | `delete`, `change`, `sign`, `submit`, `payment` or `other`. |
| `routes[].fields[].label` | string | | A fixed label, no template, at most 40 characters. |
| `routes[].fields[].value` | template | | At most 200 characters. Up to 12 fields. |
| `routes[].allow_unshown_body` | bool | `false` | A route whose message and fields read nothing from the body refuses a request with a body, because a body the person is not shown is a parameter they never see. Set this to accept one all the same. |
| `routes[].bind_headers` | list of strings | | Request headers that are part of the action: stored, compared on the retry and forwarded from the stored copy. List every header the application reads to decide what it acts on (an account or tenant header). Headers not listed come from the retry and are not part of what was approved. Up to 16. `Wetsign-Approval`, `Wetsign-Receipt`, `Wetsign-Evidence` and `Wetsign-Captcha` cannot be bound: a route that lists one refuses every request as `misconfigured`. |
| `routes[].when` | `always` or `suspected` | `always` | `always`: the person approves every time. `suspected`: only when the request looks automated ([when to ask](../how-it-works/when-to-ask.md)). Any other value is an error at start. |
| `routes[].threshold` | 1 to 100 | `50` | With `when: suspected`: the score at or above which the person is asked. |

`message`, `risk`, `fields` and `allow_unshown_body` sit directly on the route. Older examples nested them under a
`summary:` key; that key is not accepted.

Message and field templates are Go text templates over `.form` (an `application/x-www-form-urlencoded` body),
`.json` (a JSON object body; nested members by dotted access, numbers as written), `.query` (the query parameters)
and `.path` (the pattern's wildcards). A route reads its body as a form or as JSON, not both. The parse is strict: a
name that is missing or repeated, a value of the wrong shape, a body of another content type or an encoded body is
refused, never guessed at. Control and format characters are removed and whitespace collapsed before the summary
is stored.

## approvers

### approvers.builtin

The built-in WebAuthn approver ([built-in](../approvers/builtin.md)). Its origins are the top-level `origins`.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `rp_id` | domain | **required** | The WebAuthn relying party ID: your site's domain. |
| `rp_name` | string | `site` | Shown by authenticators. |
| `phone_origin` | origin | the first of `origins` | The origin phones reach the gate on. Must also be in `origins`. |
| `passkey` | bool | `true` | The passkey mode (tier 1). |
| `phone` | bool | `true` | The phone mode (tier 3, asserted). |
| `cool_down` | duration | `24h` | How long a new credential waits before it can approve anything. |
| `no_cool_down` | bool | `false` | A new credential can approve at once. **For demos and local trials only**: with it, a session that can add a credential can approve with it straight away. |
| `fresh_sign_in` | duration | `5m` | How recent the sign-in must be to add or remove a credential. |
| `hardware_keys.roots_file` | path | **required** with `hardware_keys` | PEM attestation root certificates of the key makers you accept. |
| `hardware_keys.aaguids` | list of UUIDs | **required** with `hardware_keys` | The authenticator models you accept. |
| `hardware_keys.require_user_verification` | bool | `false` | Also ask for the key's PIN or fingerprint. |
| `refuse_phone_in_signed_in_browser` | bool | `false` | Refuse the phone page in a browser that carries a signed-in session of the site. |
| `credentials` | `memory`, `file` or `postgres` | `memory` | Where enrolled public keys are kept. `memory` is lost on restart (a warning is logged). `postgres` needs `state.postgres`. |
| `credentials_file` | path | required with `credentials: file` | The JSON file, written owner-only. |

The security-key mode (tier 2, verified) is on only with `hardware_keys`.

### approvers.oidc

A list; each entry is one OpenID Connect provider ([OIDC](../approvers/oidc.md)). The provider's discovery document is
read at start-up.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `id` | string | `oidc` | The approver's ID. The callback is `{first origin}{prefix}x/oidc-{id}/callback`. |
| `label` | string | `Sign in again` | Shown on the button. |
| `issuer` | URL | **required** | The provider's issuer. https unless localhost. |
| `client_id` | string | **required** | |
| `client_secret_file` | path | none | The client secret (`client_secret_basic`). Without it, a public client; PKCE S256 is used either way. |
| `scopes` | list | `openid` | `openid` is always included. |
| `acr_values` | list | none | Requested as `acr_values` and as an essential claim; the exact set accepted back. Without them there is no `acr` check and the approver stays tier 1. |
| `acr_claim` | `acr` or `acrs` | `acr` | `acrs` reads an array (Entra authentication contexts). |
| `accept_amr` | list | none | At least one of these must be in the token's `amr`. |
| `subject_claim` | string | `sub` | The claim that must equal the gate's subject. |
| `pinned` | bool | `false` | Your assertion that `acr_values` mean a hardware key or a phone factor. With `acr_values`, raises the maximum to tier 2, separation asserted. |
| `par` | `auto`, `required` or `off` | `auto` | Pushed authorization requests: when advertised, always (fail without), or never. |
| `timeout` | duration | `10s` | Bounds each call to the provider. |

### approvers.duo

One Duo Auth API application ([Duo](../approvers/duo.md), experimental).

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `id` | string | `duo` | The approver's ID. |
| `api_host` | host | **required** | `api-XXXXXXXX.duosecurity.com`. |
| `integration_key` | string | **required** | |
| `secret_key_file` | path | **required** | The secret key. Never logged or returned. |
| `timeout` | duration | `10s` | Bounds each call. |

Verified Duo Push is always on from YAML.

### approvers.byo

A list; each entry is one service implementing the bring-your-own contract ([bring your own](../approvers/byo.md)).
Requests are signed with the hop key.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `id` | string | `byo` | The approver's ID. |
| `label` | string | `Approve in your organisation's app` | Shown on the button. |
| `url` | URL | **required** | The service's base URL. https unless localhost or loopback. |
| `tier` | 1, 2 or 3 | **required** | The most the service can prove, in your judgement. A ceiling. |
| `verify_key` | base64url | none | The service's Ed25519 public key. With it, every approval must carry a signature over the challenge, and the binding is verified. |
| `require_different_approver` | bool | `false` | Demand an `approver_subject` different from the requester. |
| `timeout` | duration | `10s` | Bounds each call. |

## state

One of `redis` or `postgres` ([state](../integrations/state.md)). Both only when Postgres holds the built-in approver's
credentials (`credentials: postgres`): pending approvals then go to Redis.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `state.redis.address` | `host:port` | **required** | Redis 6.2 or later, or Valkey. |
| `state.redis.username` | string | none | |
| `state.redis.password_file` | path | none | |
| `state.redis.db` | int | `0` | The database number. |
| `state.redis.tls` | bool | `false` | TLS 1.2 or later. |
| `state.redis.key_prefix` | string | `wetsign:` | Put in front of every key. |
| `state.postgres.dsn_file` | path | none | A file holding the connection string. Preferred over `dsn`. |
| `state.postgres.dsn` | string | none | The connection string, inline. |
| `state.postgres.table_prefix` | string | `wetsign_` | Tables `{prefix}kv` and `{prefix}credentials`, created at start-up. |

## receipts

`key_file` or `transit`, not both ([receipts](../integrations/receipts.md)).

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `receipts.issuer` | string | `site` | The receipt's `iss`. |
| `receipts.key_file` | path | none | Ed25519 private key, PKCS#8 PEM, owner-only. |
| `receipts.transit.address` | URL | **required** | Vault or OpenBao. |
| `receipts.transit.mount` | string | `transit` | Where the Transit engine is mounted. |
| `receipts.transit.key` | string | **required** | The Transit key: `ed25519` or `ecdsa-p256`. |
| `receipts.transit.token_file` | path | **required** | Read on every request, so a renewed token is picked up. |
| `receipts.transit.namespace` | string | none | Sent as `X-Vault-Namespace`. |
| `receipts.transit.timeout` | duration | `5s` | Bounds each request. |

## audit

At least one sink is required ([audit](../integrations/audit.md)).

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `audit.stdout` | bool | `true` | One JSON line per event on standard output. |
| `audit.webhook.url` | URL | **required** with `webhook` | Signed POSTs. https unless localhost or loopback. |
| `audit.webhook.timeout` | duration | `5s` | Bounds one delivery, and the synchronous delivery of a release event. |

## policy

Exactly one of `opa` or `authzen` ([policy](../integrations/policy.md)).

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `policy.opa.url` | URL | **required** | OPA's base URL. https unless localhost or loopback. |
| `policy.opa.path` | string | `wetsign/decision` | The decision document under `/v1/data`. |
| `policy.opa.token_file` | path | none | A bearer token, read on every call. |
| `policy.opa.timeout` | duration | `2s` | Bounds one evaluation. |
| `policy.authzen.url` | URL | **required** | The decision point's base URL; the gate posts to `/access/v1/evaluation`. https unless localhost or loopback. |
| `policy.authzen.token_file` | path | none | A bearer token, read on every call. |
| `policy.authzen.timeout` | duration | `2s` | Bounds one evaluation. Experimental. |

## score

What decides whether a request looks automated, on routes with `when: suspected`. Experimental
([CAPTCHA scores](../integrations/captcha-scores.md)).

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `score.builtin` | bool | `true` | The gate's own reading of the page's evidence. With `false`, at least one source is required. |
| `score.sources[].type` | string | **required** | `recaptcha` (v3), `turnstile` or `hcaptcha`. |
| `score.sources[].secret_env` | string | | The name of an environment variable holding the secret key. Exactly one of this or `secret_file`. |
| `score.sources[].secret_file` | path | | A file holding the secret key. |
| `score.sources[].hostnames` | list of strings | **required** | The sites the token may have been solved on. |
| `score.sources[].action` | string | none | When set, the action the service reports must equal it. |
| `score.sources[].site_key` | string | none | hCaptcha only: sent so hCaptcha refuses a token for another site key. |
| `score.sources[].max_age` | duration | `2m` | How long ago the challenge may have been solved. |
| `score.sources[].timeout` | duration | `5s` | Bounds one call to the service. |
| `score.sources[].endpoint` | URL | the service's | A regional or test verification URL. https unless loopback. |

## engine mode

`mode: engine` is the gate as a local helper for the [Node module](../how-it-works/deployment-modes.md#the-node-module-engine).
You do not write this file or run the command yourself: `createWetsign(...)` writes the configuration from its
options, starts `wetsign engine -config -`, and passes it on standard input as one line of JSON.

- `identity`, `routes`, `upstream` and `authorizer` are not allowed: the application's own code says who is signed
  in and which requests are protected.
- `listen` must be a loopback address; the default is `127.0.0.1:0` (a random port). The engine refuses to start
  on any other address.
- The secret every call must carry comes from the `WETSIGN_ENGINE_SECRET` environment variable (at least 32
  characters), never from the file.
- Everything else (`site`, `origins`, `prefix`, `approvers`, `state`, `receipts`, `audit`, `policy`, `score` and the
  limits) means what it means in the other modes. The Node module's options map onto these keys in camelCase, and
  its `engineConfig` option takes any of them in the file's own spelling.

## Not in the YAML

Settable in Go only: the gate's `MaxAttempts` (failed attempts per approval, default 5) and `Scorer` (your own
scoring of page evidence), the built-in approver's `MaxCredentials` (10), Duo's `Label`, `Username` and `VerifiedPush`, OIDC's `SubjectMap` and
`ClockSkew`, Redis clusters and Sentinel, the webhook's queue and retries, and the OTP and UPI approvers.

## What a summary template refuses

A summary is built from a parse of the request, and two parsers can read the same bytes differently. So the
gate refuses, on a protected route: a `Content-Type` with any parameter other than `charset=utf-8`; names that are
equal, or equal without regard to case; parameter names with characters outside `A-Z a-z 0-9 _ -`; a name that
is both in the query and at the top level of the body; and a value that is not one plain value where the
template prints it (an array, an object, `true`, `false`, `null`, or a number such as `5e3`). A summary shows
only what its template names: name every parameter that changes what the action does.
