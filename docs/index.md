---
title: wetsign
description: A human signature on every high-risk action, wired into what you already run.
---

# wetsign

**A human signature on every high-risk action, wired into what you already run.**

A submit, a payment, a delete or a signature on your website cannot complete without a fresh approval by a person,
bound to that exact action. wetsign plugs into what you already run: your sign-in, passkeys, your identity provider
or Duo, Redis, Valkey or Postgres, Envoy, Traefik or your Go code, your policy engine and your logs. No new user
directory, no audit store of its own, no vendor.

AI computer-use agents drive the user's own logged-in browser. The server sees an ordinary session with the right
cookies. wetsign does not try to tell the agent from the person. It gates the action: the first request is always
refused, the server keeps its own copy of the action, and only that copy runs, once, after a person approved
exactly it.

!!! warning "What has been proven, and what has not"
    Nothing in wetsign has been tested against OpenAI Skydive or any other real computer-use agent. One claim is
    enforceable: an action that requires an **attested hardware security key** cannot be completed without the key.
    It is the only tier a site can enforce cryptographically. The **phone page** and the **same-device passkey**
    remove silent completion: strong friction, pending the hands-on tests in the
    [agent test plan](security/agent-test-plan.md). Read the [threat model](security/threat-model.md) before you
    rely on any tier.

## Plugs into what you already run

Each integration is optional, switched on by its own settings, only narrows, and fails closed.

<div class="grid cards" markdown>

-   :material-account-key: **Your sign-in**

    ---

    Who the person is comes from your application, a trusted header from your authenticating proxy, or a "who am
    I" URL. wetsign has no users of its own.

    [:octicons-arrow-right-24: Deployment modes](how-it-works/deployment-modes.md)

-   :material-fingerprint: **Passkeys, your identity provider, Duo or your own app**

    ---

    The built-in WebAuthn approver, OpenID Connect step-up (Keycloak, Entra ID), Duo push, or four signed HTTP
    operations to an app you already run.

    [:octicons-arrow-right-24: Built-in](approvers/builtin.md) · [OIDC](approvers/oidc.md) · [Duo](approvers/duo.md) · [Bring your own](approvers/byo.md)

-   :material-database: **Your Redis, Valkey or Postgres**

    ---

    Pending approvals shared between replicas. Postgres can also hold the built-in approver's credentials.

    [:octicons-arrow-right-24: State](integrations/state.md)

-   :material-lan: **Your proxy or your Go code**

    ---

    Go middleware, an in-path proxy behind nginx or Caddy, or an external authorizer for Envoy and Traefik.

    [:octicons-arrow-right-24: Proxies](integrations/proxies.md)

-   :material-scale-balance: **Your policy engine**

    ---

    Open Policy Agent or an AuthZEN decision point decides which actions need more. It can raise the tier or deny,
    never lower or allow.

    [:octicons-arrow-right-24: Policy](integrations/policy.md)

-   :material-text-search: **Your logs, and Vault for receipts**

    ---

    One JSON line per event, signed webhooks, and receipts signed by Vault or OpenBao Transit if you like.

    [:octicons-arrow-right-24: Audit](integrations/audit.md) · [Receipts](integrations/receipts.md)

</div>

## How it works, in one picture

```mermaid
sequenceDiagram
    autonumber
    actor H as Person
    participant D as Desktop browser (an agent may drive it)
    participant G as wetsign gate
    participant K as Security key or phone
    participant A as Application

    D->>G: The action (for example POST /api/pay)
    G->>G: Store the action with a random nonce
    G-->>D: 401 with the challenge and the server's summary
    D-->>H: Shows the summary
    H->>K: Touches the key, or approves on the phone
    K->>G: Signature over the challenge
    G-->>D: Single-use retry token
    D->>G: The same request again, with Wetsign-Approval
    G->>G: Take the token once, recompute and compare, sign the receipt, audit
    G->>A: The stored action, with its receipt
```

Read the [overview](how-it-works/overview.md) next, or go straight to the [quick start](getting-started/quickstart.md).

## Where to go next

<div class="grid cards" markdown>

-   [:octicons-rocket-24: **Quick start**](getting-started/quickstart.md): the demo, then proxy mode, then Go.
-   [:octicons-stack-24: **Tiers**](how-it-works/tiers.md): what each approval proves, and what it does not.
-   [:octicons-shield-check-24: **Threat model**](security/threat-model.md): the adversary, and what stops what.
-   [:octicons-gear-24: **Configuration**](reference/configuration.md): every YAML key.
-   [:octicons-file-code-24: **Wire contract**](spec/wire-contract.md): the open specification, version 1.

</div>

The [research reports](research/01-skydive-safe-web-actions.md) are the dated design record. They predate the
code, and where they differ from it, the code and the pages above are what holds.
