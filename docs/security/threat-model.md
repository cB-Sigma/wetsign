# Threat model

wetsign exists for one situation: something other than the account's owner is driving the owner's own
logged-in browser. The clearest case is an AI computer-use agent, which sees the whole desktop and acts through
the pointer and keyboard. The server sees an ordinary session. On a route that always asks (the default), wetsign does not try to detect
the agent. It makes a gated action impossible to complete without a fresh approval bound to that one action, and it
grades each approval by what the approval actually proves.

!!! warning "Nothing here has been tested against a real agent"
    No part of wetsign has been tested against OpenAI Skydive or any other computer-use agent. The tier
    assignments rest on documented properties of authenticators and on reasoning, not on observation. The
    [agent test plan](agent-test-plan.md) lists the tests that decide them. Until they are run, read tier 1 and
    tier 3 as friction, and only an attested hardware key as something the site can enforce.

## What is protected

One thing: **a gated action runs only if a human-approval step was completed for exactly that action, once.**
"Exactly that action" means method, host, path, query string, content type, content encoding, the raw body
bytes, the signed-in subject and the summary the human was shown.

This holds for every route that always asks. A route set to ask only when a request looks automated
(`when: suspected`) gives it up for the requests it lets through: see
[below](#asking-only-when-a-request-looks-automated).

wetsign does not protect the session, the account, or actions that are not gated.

## The adversary

**In scope: an agent on the user's desktop.** It can:

- see everything on every screen of that computer, including other windows, notifications and mirrored devices;
- move the pointer, click and type, at machine speed, with events the page cannot tell from a person's;
- read, script, skip or repaint any page, including wetsign's own dialog;
- send any HTTP request with the session's cookies, in any order, any number of times, concurrently;
- open any URL shown on the desktop, including a QR code's target, in the same or another browser;
- read email, chat and SMS that reach the desktop.

It is assumed that it **cannot**:

- produce a touch on a hardware security key, or a biometric on a separate phone;
- operate a phone that is not mirrored to, or controllable from, the desktop;
- read the gate's server-side state or keys.

The agent may be well-meaning and mistaken, pushed off course by injected text, or run by someone else. wetsign
treats all three alike.

**Also in scope:** a page script or extension doing the same things; replay of anything captured from the
browser; a user who approves one action and whose approval something tries to spend on another.

**Out of scope:**

- An attacker who controls the server, the gate's store or its keys.
- An attacker who has the user's phone *and* desktop, or malware on the phone.
- A person talked into approving. A correct display does not stop a coached or careless approver; banks' own
  figures show that most payment-fraud losses now come from payments the user was tricked into making.
- Denial of service. An agent can always make an action fail.
- Whether the user *should* do the action. That is policy, and wetsign only asks a policy engine if one is
  configured.

## What each tier claims against that adversary

| Tier | Approver | What the agent would need | Claim |
|---|---|---|---|
| 1, friction | Same-device passkey | To complete the platform's passkey prompt: a biometric, or a typed device password or PIN, or one click in an unlocked password-manager extension | **Stops replay and action swapping. Not proof of a human.** Whether an agent can finish the prompt is untested and varies by platform and passkey provider. |
| 2, presence, verified | Hardware security key whose attestation was verified at enrolment | A physical touch on the key | **Cannot be completed without the key.** This is the only tier a site can enforce cryptographically. The key shows no action, so it proves presence and not understanding. |
| 3, presence and display, asserted | Phone page opened by QR code | A credential enrolled as a phone credential, used from a browser that is not the desktop | **Removes silent completion by something that controls only the desktop.** A synced passkey also exists on the desktop, and a phone mirrored to the desktop is on the desktop; the web gives a site no attested way to rule either out. The receipt says "asserted". |

Adapters for systems the adopter already runs are graded by the same rule, by what the gate itself can verify:
an identity provider's step-up is tier 1 unless the operator asserts that its policy means a hardware factor
(then tier 2, asserted); Duo push with the action shown in the app is tier 3, asserted.

## Attacks and what stops them

| Attack | What stops it |
|---|---|
| Click the button and let the request go | The first request is always refused with a challenge. Nothing runs. |
| Skip or repaint the dialog | The dialog is not a control. The server holds the action and the challenge. |
| Replay an old approval | The retry token is consumed atomically; the approval moves to `consumed`. One of any number of concurrent retries wins. |
| Get approval for a small action, then send a large one | The challenge is a hash of the stored action. On the retry the action is recomputed and compared; a difference voids the approval, and the stored copy is what runs. |
| Change the summary the human sees | The summary is built on the server from the stored request and is inside the action digest. |
| Make two parsers disagree (duplicate or case-variant names, a charset parameter, the same name in query and body, an array where a value is expected) so the summary shows one value and the application uses another | The gate binds raw bytes; the summary parser refuses each of these. It cannot know every framework: a parameter the summary does not name is bound but not shown. In middleware mode the application's own code builds the summary, which is why that mode is the strongest. |
| Use a weaker approver for a stronger route | Each approver's maximum is fixed in code; a result is lowered to it and then compared; no downward fallback. |
| Tell the gate the approval was stronger than it was | The grade comes from the adapter's code and the gate's cap, not from the browser. |
| Enrol the agent's own credential inside the session, then approve with it | Enrolment needs a fresh interactive sign-in, and a new credential waits (24 hours by default) before it can approve. |
| Enrol a software authenticator as a "hardware key" | Attestation is verified against configured vendor roots and a model allow-list; a credential that can be synced is refused. |
| Open the phone QR link on the desktop | Only a credential enrolled as a phone credential can approve there. This is the asserted part: a synced phone passkey on the desktop would pass. The receipt records whether the approving browser carried the site's session, and the gate can be set to refuse that. |
| Take the retry token from the phone or the approver | It is issued once, only to the session the action belongs to. The phone learns only "approved". |
| Call the approval endpoints from another site | State-changing calls need an `Origin` of the site; the approval belongs to its subject. |
| Reach the application around the proxy | Not stopped by the gate itself. Use network policy or have the application verify the gate's signature and receipt (`release.Verify`). |
| Reach a gated handler under another spelling of its path (`/API/pay`, `/api//pay`, `/api%2Fpay`, `;params`) | In proxy and authorizer mode such requests are refused, not passed on. Middleware mode has no such gap. |
| Method override (`X-HTTP-Method-Override`, `X-Original-URL`, under any spelling) on an ungated method | The override headers are removed from everything the gate passes on, in every mode. A `_method` body parameter is **not** handled: gate every method the application maps onto the action. |
| A method in lower case (`post`), a format suffix (`/api/pay.json`), encoded whitespace | Refused in proxy and authorizer mode. |
| Swap a header the handler acts on (an account or tenant header) between approval and retry | Only if the route binds it (`bind_headers`). Bound headers are stored, compared and replayed from the stored copy. Headers that are not bound are **not** part of the action. |
| Complete the phone approver from the desktop's own session | The phone approver accepts a response only from the phone endpoint, which proves the hand-off with a key the page never sees. |
| Exhaust the human with prompts | Challenges are rate-limited per subject (per replica), and attempts and approver starts per approval are bounded. Habituation remains a real limit. The experimental OTP approver has no budget across approvals: a session can keep asking for new codes at the challenge rate. |
| Take the gate's store, key, policy engine or audit sink offline to force a bypass | Every failure refuses. |

## Asking only when a request looks automated

A route with `when: suspected` asks the person only when the request scores 50 or more (its `threshold`). The score
comes from what the page observed, from a request that names itself an AI agent, and optionally from a CAPTCHA
service ([how](../how-it-works/when-to-ask.md)).

**What it adds.** People are not asked for everyday actions. Ordinary scripts and agents that drive the page
through browser automation, read its markup or follow its instructions are likely to trip a sign, and are then
asked like anyone else. Anything missing, malformed, unverifiable or unreachable scores 100, so a request that
skips the page, replays an old page token or uses someone else's is asked. Every request let through is written
to the audit stream with its score.

**What it cannot do.**

- It is not detection. Every sign is a hint that a person can trigger and a careful program can avoid.
- Anything that runs its own JavaScript in the page, or calls the server directly with a page token it fetched
  with the session, can send observations that look like a person's.
- An agent that acts only on screenshots never sees the hidden traps.
- An agent that moves the operating system's real pointer and keyboard produces a person's input.
- It has been tested with browser automation (Playwright) only. It has not been tested against any real AI agent
  product. CAPTCHA sources have been tested against stand-ins only.

**What choosing it means.** Choosing `when: suspected` for an action accepts that an automated request may run that
action without anyone approving it. Such a request has no receipt. Keep `when: always`, the default, for anything
that cannot be undone or that changes who can sign in or approve.

## What is not solved

- **Display on the desktop.** The in-page summary is drawn on a screen the agent watches. It informs the human;
  it is not a trusted display.
- **Synced passkeys and mirrored phones.** The phone tier is strong friction, not proof of a second device.
- **Typed fallbacks.** A device password or PIN is a typed secret. Whether an agent can type it into the
  platform prompt is unknown.
- **Understanding.** No tier proves the human understood the action.
- **Batch endpoints** (GraphQL, bulk APIs) need a summary that shows every operation.
- **Streaming and WebSockets, request smuggling, HTTP/2 and HTTP/3 normalisation** were not analysed.
- **Authorizer mode** rests on the proxy sending the authorizer the same bytes it forwards. No proxy documents
  that as a guarantee.
