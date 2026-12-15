# State

The gate keeps pending approvals, retry-token hashes and the built-in approver's short-lived enrolment state in a
small key/value store. By default that is memory: correct for one replica, lost on restart (a restart voids
pending approvals, which fails closed). With more than one replica, use a store they share: the Redis, Valkey or
Postgres you already run.

| Store | Package | Tested against |
| --- | --- | --- |
| Memory (default) | `gate.MemoryStore` | unit tests |
| Redis 6.2 or later, or Valkey | `store/redis` | real Redis 7.0.15 and Valkey 8.1.13 |
| Postgres | `store/postgres` | real Postgres 16.15 |

## The contract

Every store implements five atomic operations (`gate.Store`): `Create` (fails if the key exists), `Get`, `Swap`
(compare and replace, keeping the expiry), `Take` (return and delete in one step) and `Delete`. An expired key
behaves exactly like a missing one.

`Take` is the single-use guarantee: of any number of concurrent retries, at most one gets the token. Any error other
than "not found" is an outage, and an outage refuses.

## Redis or Valkey

```yaml
state:
  redis:
    address: redis:6379
    username: wetsign                        # optional
    password_file: /run/secrets/redis-password
    db: 0
    tls: true                                # TLS 1.2 or later
    key_prefix: "wetsign:"                   # the default
```

Each operation is one server command: `Create` is `SET NX PXAT`, `Take` is `GETDEL`, `Swap` a short script that
compares and replaces. Expiry is the server's own. A nil reply is the only answer read as "not found"; a timeout
(2 seconds per operation), a connection error or an unexpected answer refuses.

The YAML takes one address. Clusters and Sentinel groups are supported in Go (`redis.Options.Addrs`, `MasterName`,
or a ready `Client`).

## Postgres

```yaml
state:
  postgres:
    dsn_file: /run/secrets/postgres-dsn      # or dsn: "postgres://..." (keep passwords out of this file)
    table_prefix: wetsign_                   # the default: tables wetsign_kv and wetsign_credentials
```

wetsign creates its tables at start-up if they do not exist. Each operation is a single SQL statement. Expiry is
compared with the database clock only. Expired rows are invisible to every operation; `Store.Sweep` deletes them,
and the `wetsign` server does not run it on a schedule, so call it from Go or delete rows with `expires_at <= now()`
now and then.

Postgres can also hold the built-in approver's credential table, so that every replica sees the same credentials:

```yaml
approvers:
  builtin:
    rp_id: portal.example
    credentials: postgres
```

`state` takes one of `redis` or `postgres`. Both may be listed only when Postgres is there to hold the credentials:
pending approvals then go to Redis, credentials to Postgres.

## What is stored

| Key | Holds | Lives |
| --- | --- | --- |
| an approval | the canonical action, the challenge, the state, the approver's own state, and in proxy and middleware mode the body | the challenge TTL (3 minutes by default), plus the redeem window |
| a retry token | its SHA-256 hash, pointing at the approval | the redeem window (60 seconds by default) |
| an extension's state (`x:` keys) | enrolment and phone tokens, as hashes | minutes |

No secret, retry token or phone token is stored in clear. The credential table holds public keys and flags only.
