# CAPTCHA scores

**Experimental.** Tested only against in-process fakes of each service's verification API, never against the real
reCAPTCHA, Turnstile or hCaptcha.

A route with `when: suspected` asks a person only when the request looks automated. By default the gate decides
that from what its own page code observed. If you already run a CAPTCHA service, its verdict can count too: the
gate asks the service about the token the page sends and takes the worst of all the scores. A source can only make
the gate ask more often, never less.

| Service | `type` | What the gate uses |
| --- | --- | --- |
| Google reCAPTCHA v3 | `recaptcha` | The score. reCAPTCHA's 1.0 (likely a person) becomes 0, 0.0 (likely a bot) becomes 100. |
| Cloudflare Turnstile | `turnstile` | Pass or fail only: 0 or 100. |
| hCaptcha | `hcaptcha` | Pass or fail, or the score on plans that return one. hCaptcha's score runs the other way from reCAPTCHA's: 0.0 is no risk, 1.0 a confirmed threat, so 0.3 becomes 30. |

Scores run from 0 (nothing unusual) to 100 (automated). A route asks the person at its `threshold`, 50 by default.

## Configuration

```yaml
score:
  builtin: true          # the gate's own page evidence; set false to rely on the sources alone
  sources:
    - type: turnstile
      secret_env: TURNSTILE_SECRET     # or secret_file: /run/secrets/turnstile
      hostnames: [portal.example]
      action: save-note                # optional: the action the widget was given
      max_age: 2m                      # optional: how old a solved challenge may be (default 2m)
      timeout: 5s                      # optional (default 5s)

routes:
  - match: POST /api/notes
    tier: 1
    message: "Save a note"
    when: suspected
```

| Key | Meaning |
| --- | --- |
| `type` | `recaptcha`, `turnstile` or `hcaptcha`. Required. |
| `secret_env` or `secret_file` | Where the service's secret key is: an environment variable's name, or a file. Exactly one. The secret is sent to the service only and never logged. |
| `hostnames` | The sites the token may have been solved on. Required. |
| `action` | When set, the action the service reports must be this one. Recommended for reCAPTCHA. Not for hCaptcha, which reports none. |
| `site_key` | hCaptcha only: sent to hCaptcha, which then refuses a token made for another site key. |
| `max_age` | How long ago the challenge may have been solved. Default `2m`. |
| `timeout` | How long to wait for the service. Default `5s`. |
| `endpoint` | Replaces the service's verification URL, for a regional endpoint or a local test fake. https only, except on the loopback interface. |

With `builtin: false` at least one source is required. A mistake in this section stops wetsign at start.

The section is the same in every mode. In the Node module it is the `score` option, in camelCase:
`score: { sources: [{ type: 'turnstile', secretEnv: 'TURNSTILE_SECRET', hostnames: ['portal.example'] }] }`.
In Go, set `gate.Config.RiskSources` to sources from `score/recaptcha`, `score/turnstile` or `score/hcaptcha`, and
`gate.Config.NoBuiltinEvidence` for `builtin: false`.

## What the page sends

Run the service's widget on the page as you do today, and send its token with the protected request in the
`Wetsign-Captcha` header:

```http
POST /api/notes
Wetsign-Captcha: <the token the widget gave you>
```

One header, one token, at most 4096 bytes. A token can be checked only once, so get a fresh one for each protected
request. The gate removes the header before the request reaches your application. Behind Envoy or Traefik
(authorizer mode), the proxy must pass the header to wetsign and drop it from what it forwards; the
[proxy examples](proxies.md) do both.

## When a source says 100

The gate fails closed. Each of these is a score of 100, recorded with a short reason in the audit event:

| Reason | When |
| --- | --- |
| `missing_token` | No `Wetsign-Captcha` header, more than one, or one over 4096 bytes. The service is not asked. |
| `rejected` | The service said the token is not valid (bad, expired or already used). |
| `wrong_hostname` | The token was solved on a site not in `hostnames`. |
| `wrong_action` | `action` is set and the service reported another one, or none. |
| `stale` | The challenge is older than `max_age`, the timestamp is missing or unreadable, or it is in the future. |
| `bad_score` | reCAPTCHA sent no score, or a score outside 0.0 to 1.0. |
| `unavailable` | The service could not be reached, took too long, redirected, or answered with something other than a readable 200. |

Reasons are fixed words. The token, the secret and the service's own messages are never written anywhere. Verdicts
are not cached. The end user's IP address is not sent to the service, although all three accept it.

## What a CAPTCHA score is, and is not

- A score says "probably a bot" or "probably a person". It is not proof either way.
- An agent that drives the person's own browser on their own computer, with their history and cookies, may well
  score as a person. A CAPTCHA does not stop that; an approval does.
- Keep `when: always`, the default, for anything you could not undo: payments, deletes, changes to who can sign in.

See also the `score` settings in the [configuration reference](../reference/configuration.md#score).
