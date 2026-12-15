# Approvers for Indian deployments

Two approvers are built for Indian portals: a one-time code with purpose text, for people with a feature phone,
and UPI callback binding, for payments. Four more were looked at and not built. This page says what each one
proves, what it does not, and why the others wait.

Status: **experimental**. Both built approvers are tested against in-process fakes only. Neither has been run
against a real SMS gateway, messaging service, payment gateway, NIC service or bank.

## What is built

| Approver | Package | Maximum grade | Use it for |
|---|---|---|---|
| OTP with purpose text | `approver/otp` | tier 1; binding asserted, separation none, display none | A person whose only device is a feature phone |
| UPI callback binding | `approver/upi` | tier 3; binding, separation and display asserted | Payment actions paid by UPI, and nothing else |

The maxima are fixed in code. The gate's caps can lower them; nothing can raise them.

### OTP with purpose text

The gate sends a message to the person's registered number. It names the site, the code, the action and a short
reference:

```
Test portal: code 482913 to Pay Rs 5,000 to Acme Ltd. Never share it. Ref 3fa9c1
```

The person types the code into the page. The page shows the same reference, so the person can match message to
screen.

- **The code is derived, not stored.** Each start draws a fresh 32-byte secret, kept in the approval's private
  approver state. The code is HMAC-SHA256 of the challenge under that secret, reduced to 6 to 8 digits. A code
  works only for the approval it was sent for, and only until the next re-send.
- **Tries are limited.** Three wrong codes deny the approval (configurable, 1 to 10). The gate also counts every
  attempt against its own limit before the approver is asked, so concurrent guesses cannot get round either
  limit. A re-send keeps the tries already used and is refused within 30 seconds of the last message.
- **The message fits one SMS.** It is cut to 160 characters of plain GSM-7 text. The code and the reference are
  never cut; the action's words are shortened with "..." when they do not fit. "₹" becomes "Rs". Text in other
  scripts becomes "?", so a portal whose actions are worded in Hindi or another Indian language needs Unicode
  messages, which this approver does not send yet.
- **The code goes nowhere else.** It is not returned to the browser, not logged, and not written into errors,
  evidence, receipts or audit events.
- **wetsign stores no numbers.** The adopter's own lookup gives the subject's registered number. No number, no
  approval: the gate answers `not_enrolled`.

Why tier 1 and no more. The code is typed into the desktop page, which is the page an agent drives. Messages
often reach the desktop too, through a phone-link app, a messages web client or a synced inbox. Nothing signs the
challenge. The approver adds friction and puts the action's words next to the code; it does not prove that a
person was there. It is never offered on a tier 2 or tier 3 route, and the gate refuses to start it there.

**The sender.** Message providers differ: Mobile Seva, Sandes and commercial aggregators each have their own API.
wetsign speaks one small contract and the adopter writes the bridge:

| | |
|---|---|
| Request | `POST` of `{"to", "text", "ref"}` as JSON to a configured URL |
| Signature | RFC 9421, Ed25519, tag `wetsign-otp`, covering method, authority, path, `Content-Digest` and `Content-Type` |
| Success | Any 2xx |
| Anything else | An error; the approval does not start |

The bridge must verify the signature against the gate's hop key and must not log the text: it contains the code.

### UPI callback binding

For a payment paid by UPI, the person already approves payee and amount on their phone with their UPI PIN. This
approver adds no second prompt. It treats the payment gateway's server-to-server callback as the approval, after
binding it to the stored action.

1. Start reads amount and payee from the stored action's summary. A summary without exactly one amount and one
   payee field, or with an amount that does not parse strictly (`₹5,000`, `1,24,000.50` and `5000.50` parse;
   `5,00`, `5000.123`, `-5` and `5e3` do not), is refused.
2. The order reference is derived from the gate's challenge: `ws` and 20 characters of base32 of
   SHA-256("wetsign-upi-v1" 0x00 challenge). It assumes the gateway accepts a 22-character alphanumeric reference.
3. The page shows a QR code for the order. The person scans it with any UPI app and enters their PIN.
4. The gateway calls back. The driver checks the gateway's signature. A bad signature is answered 401 and nothing
   else happens. A good one is always answered 200, whether or not it matched an approval.
5. The approval is given only if the reference, amount and currency match the stored action, the status is
   captured and the method is UPI. A card or net-banking payment on the same order is not this approval.

The gate's own `complete` endpoint reaches the same code with whatever body a browser sends. A browser cannot
forge a captured payment: the callback wraps each verified payment in an HMAC under a key the process generates
at start, bound to the approval, and the approver accepts nothing without it.

Why tier 3 asserted, and not verified. The binding is the gateway's word, checked by its signature, not a
signature over the challenge. The UPI app shows payee and amount, not what the payment is for. A person paying by
intent on the same phone, or a UPI app on a desktop, is not on separate hardware, and the site cannot tell.

**The gateway driver.** No gateway could be tested, so the approver is written against a two-method driver
interface: create an order, verify a callback. The one driver in the repository, `HMACWebhook`, is a template. It
signs and verifies with a shared HMAC secret and a generic JSON shape. It matches no particular gateway's
production API. An adopter adapts it to their gateway's documentation.

## What is not built, and why

| Mechanism | Why not yet | What it would prove |
|---|---|---|
| Aadhaar eSign through an eSign service provider | Needs an agreement with an empanelled provider and access to its sandbox. | OTP mode: tier 1. Biometric modes: tier 2, with the action shown on the desktop only. |
| DSC token signing through a signer helper (NICDSign, emBridge) | Needs the helper and a token to test against. | Tier 1 against a desktop agent. Strong for legal effect, weak for presence. |
| Parichay, MeriPehchaan, e-Pramaan | No per-transaction approval API was found. | Nothing yet: they sign a person in, they do not approve an action. |
| Sandes, Kavach, Mobile Seva as named senders | Each needs its own account and API. | Nothing new: use the OTP sender contract above and bridge to the service. |

**Aadhaar eSign, as designed.** The "document" would be a canonical rendering of the stored action, including the
challenge nonce. Its SHA-256 goes in `InputHash`. `docInfo` carries the first 50 characters of the action's message.
The returned signature is verified offline against the CCA certificate chain. In OTP mode the code is typed into
the desktop page, so it is tier 1. In fingerprint, iris or face mode it needs a live body part the desktop does
not have, so tier 2; the consent page still shows the action on the desktop, so not tier 3.

**DSC tokens, as designed.** The gate would hand a canonical rendering of the action to the signer helper the
state already mandates, and verify the signature. The token's PIN is typed on the desktop and the tokens have no
touch requirement, so something that can type on the desktop can sign. That makes it tier 1 for presence, however
strong it is for legal effect.

## A recommended split by user

This is a recommendation, built on sources that are partly unverified (see the research report,
`docs/research/03-approval-gate-on-existing-infra.md`, sections "An Indian state portal should split by who is at
the desk" and "A build order, and what remains unverified"). Only the first and fourth rows use approvers that
exist here, and those are experimental.

| User | Recommended approval | Tier | Why |
|---|---|---|---|
| Payments, any user | UPI QR; the gateway's server-to-server callback is the approval; no second prompt | 3 asserted | PIN and amount are on the phone already |
| Payments by card or net banking | The gate's own approval before redirecting, or steer high-value payments to UPI | 1 without the gate | The bank OTP is typed into the desktop page |
| Citizen, self-service, smartphone | Built-in phone page by QR; add eSign where the action is a signature in substance | 3 asserted | No central body's permission needed |
| Citizen, feature phone | SMS OTP carrying the action summary and a code derived from the challenge | 1 | The only factor that works on a feature phone |
| Citizen at a CSC or kiosk | Approval addressed to the citizen, not the operator: eSign with the citizen's fingerprint on the operator's device, or OTP to the citizen's phone | 2 or 1 | The person at the desktop is not the principal |
| Official approving or signing | Keep DSC or eSign for legal effect; add a step the desktop cannot do | 2 or 3 | DSC PIN entry is desktop-operable |

## Known gaps

- The web component has a code-entry view and shows the UPI QR code, covered by its unit tests. Neither view has
  been exercised in the end-to-end browser suite.
- The OTP approver bounds wrong codes per approval only. A session can keep asking for new approvals, and so new
  codes, at the gate's challenge rate; there is no budget across approvals yet.
- The UPI approver is offered on every gated route up to tier 3, payment or not; it refuses to start where the
  action has no amount and payee. The gate's approver interface cannot yet say "not for this action".
- Each callback that reaches an approval, matched or not, counts as one attempt against the gate's attempt
  limit. Several failed UPI attempts on one order can use the limit up.
- The UPI approver does not cancel the gateway order when an approval is cancelled or expires. A person who pays
  after that is charged without an approval; the adopter's reconciliation has to refund it.
