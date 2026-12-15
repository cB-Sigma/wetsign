# Receipts

Every release produces one signed receipt that says who approved what, when, how, and what that approval proved.
Without a receipt nothing is released: a key that cannot sign, or a signature that does not verify against the
key's own public half, refuses the action.

## The format

A JWS in compact serialisation, `typ` `wetsign-receipt+jws`, signed with EdDSA (Ed25519) or ES256. Its payload:

```json
{
  "jti": "receipt id", "iss": "Example portal", "iat": 1797346900, "sub": "alice",
  "action": {
    "method": "POST", "host": "portal.example", "path": "/api/projects/delete", "query": "",
    "content_type": "application/x-www-form-urlencoded", "content_encoding": "",
    "content_digest": "sha-256=:...:", "content_length": 14,
    "summary": {"message": "Delete project Harbor permanently", "risk": "delete", "site": "Example portal", "fields": [...]},
    "digest": "base64url action digest", "digest_alg": "wetsign-action-v1"
  },
  "challenge": {"id": "approval id", "nonce": "base64url", "value": "base64url", "alg": "wetsign-challenge-v1"},
  "approval": {
    "approver": "passkey", "kind": "webauthn",
    "grade": {"tier": 1, "binding": "verified", "separation": "none", "display": "none"},
    "required": {"tier": 1},
    "evidence": {}
  },
  "times": {"requested": 1797346800, "approved": 1797346890, "released": 1797346900},
  "policy": "decision reference, when a policy engine was asked",
  "mode": "middleware"
}
```

- `iss` is `receipts.issuer`, or the site's name.
- `grade` is what the approval proved after capping; `required` is what the route (and policy) demanded.
- `evidence` is what the approver returned. For a WebAuthn approval it holds the credential's public key, the
  authenticator data, the client data JSON and the signature, so anyone can check the assertion again, and that it
  covers `challenge.value`, without trusting the gate's key. It never holds a secret or a code.
- `mode` says how far the gate's guarantee reached: `middleware`, `proxy` or `authorizer`
  ([deployment modes](../how-it-works/deployment-modes.md)).

The full definition is in the [wire contract](../spec/wire-contract.md#7-receipts).

## Where receipts go

- On the released request, in the `Wetsign-Receipt` header (middleware, proxy, and authorizer mode through the
  proxy).
- In the audit stream, on the `wetsign.released` event (`receipt` and `receipt_id`).
- To the handler in Go, through `gate.Released(ctx).Receipt` and `.Claims`.

## Verifying one

The gate's public keys are a JWK set at `{prefix}keys`: `use: "sig"` signs receipts, `use: "hop"` signs
server-to-server requests. `wetsign verify-receipt` reads a receipt from standard input, checks it against the
`sig` keys, and prints the payload:

```sh
echo "$RECEIPT" | wetsign verify-receipt -keys https://portal.example/.wetsign/keys
wetsign verify-receipt -keys keys.json < receipt.txt     # a saved copy of the keys
```

A receipt that does not verify is an error (exit status 1). The default receipt key is generated at start, so a
receipt made before a restart verifies only against a saved copy of the old keys. For receipts that must verify
later, keep the key in a file or in Transit.

In Go: `receipt.Verify(compact, keys)`.

## Checking a released request

In **proxy mode** the application can check that a request really is an action the gate released, so that "only
reachable through the gate" is a check rather than a network promise. `release.Verify` checks the RFC 9421 signature
of the gate's hop key (tag `wetsign-release`), the receipt, and that the receipt describes this very request:
method, path, query, content type, body digest and length, and freshness.

```go
rc, err := release.Verify(r, body, release.Options{Keys: keys}) // keys: the JWK set from {prefix}keys
if err != nil {
	http.Error(w, "not released by the gate", http.StatusForbidden)
	return
}
```

`Options.Seen` can remember receipt IDs, so a captured request sent again is refused.

In **authorizer mode** there is no signature on the forwarded request, only the receipt. Verify it with
`receipt.Verify` and compare its `action` with the request in front of you (method, path, query,
`content_digest`).

## Keys

| Key | Default | Alternatives |
| --- | --- | --- |
| Receipt key | Ed25519, generated at start, in memory | `receipts.key_file` (Ed25519, PKCS#8 PEM, owner-only); Vault or OpenBao Transit |
| Hop key | Ed25519, generated at start, in memory | `hop_key_file` (Ed25519, PKCS#8 PEM, owner-only) |

`wetsign keygen -out FILE` writes a suitable key with owner-only permissions and refuses to overwrite a file.

## Vault or OpenBao Transit

The receipt key can live in the Vault or OpenBao you already run, so the private key never leaves it. Tested
against real Vault 1.18.5 and OpenBao 2.7.3.

```sh
vault secrets enable transit
vault write -f transit/keys/wetsign-receipts type=ed25519     # or ecdsa-p256 for ES256
```

```yaml
receipts:
  issuer: portal.example
  transit:
    address: https://vault.example:8200
    mount: transit                          # the default
    key: wetsign-receipts
    token_file: /run/secrets/vault-token    # read on every request, so a renewed token is picked up
    # namespace: team-a                     # sent as X-Vault-Namespace
    # timeout: 5s
```

The token needs to read the key and sign with it (`transit/keys/<key>` and `transit/sign/<key>`).

- Two key types: `ed25519` (EdDSA) and `ecdsa-p256` (ES256).
- The receipt's `kid` is `{key}-v{version}`, and Transit is asked to sign with exactly that version, so a rotated key
  is picked up (the public key is cached for 30 seconds) and a receipt always names the key that signed it.
- Fails closed: a non-200 answer, a timeout, a malformed body, another key type, a signature from another version,
  or one that does not verify is an error, and **a Transit outage means no receipt and no release**.
- Redirects are not followed, and the token never appears in an error or a log.

`receipts` takes `key_file` or `transit`, not both.
