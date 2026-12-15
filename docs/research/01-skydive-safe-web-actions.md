# Bind every risky action to hardware

A website cannot keep OpenAI's Skydive out by spotting it, so a "Skydive-safe" component has to make the server refuse any high-risk action that lacks a fresh approval, cryptographically tied to that exact action, from something the Mac's pointer and keyboard cannot operate. Today only two things have documented support for that: a biometric match on separate hardware and a touch on a security key. Of the eight earlier claims, four hold (2, 5, 6, and 8 as far as it goes) and four partly hold (1, 3, 4, 7); none fails outright. The largest correction is to the tiered design: a passkey with user verification on the same Mac is weaker than assumed. The 1Password and Bitwarden browser extensions are documented as reporting user verification without performing it, and the macOS password fallback is a typed secret that some reports say accepts synthetic keystrokes. The second correction is that "second-device approval" by email, Slack, SMS or a mirrored phone is inside Skydive's reach, because it sees the whole desktop. Skydive launched on 2026-12-14, one day before this research, and nobody has published a test of it against a passkey sheet, a password fallback or an approval page. Every design choice below therefore rests on inference until the listed tests are run. This report is a synthesis of research notes dated 2026-12-15; nothing in it was tested hands-on, and several sources were read only as search summaries.

## Skydive rides the user's own session and sends sites no signal

Skydive is a computer-use interface in the ChatGPT desktop app for macOS, powered by GPT-6.1 Terra. It streams **a live video feed of the entire desktop** to OpenAI's model and acts through the macOS Screen Recording and Accessibility permissions ([OpenAI, Meet Skydive](https://openai.com/index/meet-skydive/); [OpenAI Help Center](https://help.openai.com/en/articles/20001745-using-skydive-on-your-mac)). Press reports put its top speed at about 300 clicks per minute, and its view includes background windows and connected monitors ([TechCrunch](https://techcrunch.com/2026/12/14/openais-skydive-offers-high-speed-voice-controlled-computer-use/); [VentureBeat](https://venturebeat.com/orchestration/openai-unveils-skydive-a-persistent-audio-visual-agent-that-controls-your-entire-computer-by-voice-in-near-realtime)). It is available to Pro users outside the EEA, Switzerland and the UK, and to Business Premium users; Windows is "soon".

Two points that matter for a site are inferences, not documented facts. First, no OpenAI page says Skydive uses the user's logged-in browser sessions, though a hands-on review drove Chrome, Gmail and Target on the reviewer's Mac ([MacStories](https://www.macstories.net/stories/openais-skydive-redefines-computer-use-again/)). Second, OpenAI does not disclose how input is injected. The permission pair points to OS-level events, which practitioner reports say reach a page as `isTrusted: true` ([codetinkerer.com](https://www.codetinkerer.com/2026/10/28/why-my-agents-browse-the-web-with-a-real-mouse.html)).

OpenAI's own guard is thin for site actions. Skydive pauses "for a few seconds" before actions such as sending a message or permanently deleting files ([OpenAI, Meet Skydive](https://openai.com/index/meet-skydive/)). Nothing documented extends that pause to payments, account deletion, signatures or filings on a third-party site, and no source establishes whether the action proceeds by itself when the pause ends.

## Four claims hold and four need correction

| # | Earlier claim | Verdict | What the evidence shows |
|---|---|---|---|
| 1 | Sites cannot reliably detect Skydive; an open toolkit says no validated detector exists | **Partly holds** | The conclusion holds as an inference; the cited toolkit does not. |
| 2 | Web Bot Auth does not help because nothing is signed | **Holds** | Skydive builds no HTTP requests, so there is nothing to sign. |
| 3 | Secure Payment Confirmation (SPC) is the standard for showing what is approved; Chrome on macOS/Windows/Android only | **Partly holds** | It is the only shipped mechanism, but it is a draft, payment-only, and not a human-presence check. |
| 4 | Auth0, WorkOS, Descope and Stytch converge on out-of-band approval (CIBA) for token-holding agents; session-riding is uncovered | **Partly holds** | The gap is real; "four vendors converge on CIBA" is overstated. |
| 5 | Whether Skydive can click through the passkey prompt is unverified | **Holds** | No test exists, for Skydive or any other agent. |
| 6 | OpenAI documents no specific on-page prompt-injection defences; the system card admits a small regression | **Holds** | Both parts confirmed, with one qualification on each. |
| 7 | Tiered design: no gate / passkey with action hash / second-device approval / SPC for payments | **Partly holds** | The structure is sound; the medium and high tiers are weaker as written. |
| 8 | Pre-build tests: passkey sheet, password fallback, same-Mac approval page | **Holds, but incomplete** | These are the right tests; at least five more are needed. |

**Claim 1.** No study has measured Skydive from the page side. Lab classifiers do reach near-perfect scores on other agents: FP-Agent reports a combined F1 of 1.0000 across seven agents, but in a closed-world set with 56 undergraduates ([arXiv 2605.01247](https://arxiv.org/html/2605.01247v1)). Those scores rest on artefacts such as clicks with no pointer movement, which an agent acting as "the primary cursor" plausibly does not produce. In the field, Akamai's classifier could evaluate only 53.7% of agent sessions and estimated **about 15% precision at 1% agent prevalence** ([Akamai part 2](https://www.akamai.com/blog/security-research/2026/aug/identifying-agentic-automation-behavioral-telemetry-part-2)). So "cannot reliably detect" stands; "cannot detect in principle" would overstate it. The toolkit citation fails: the sentence "No validated human-versus-agent detector exists yet" was seen only in a search snapshot of [appleweiping/ComputerUseAgent](https://github.com/appleweiping/ComputerUseAgent), and the current README instead claims 96.45% balanced accuracy from an anonymous six-commit repository. Cite [agent-or-human](https://github.com/omegdadi/agent-or-human) instead, whose README says "A web page cannot reliably prove 'human versus AI.'"

**Claim 2.** Web Bot Auth is an IETF Internet-Draft under which an automated client signs its own HTTP requests; the draft says it "does not define authorization or delegation" ([draft -01](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html)). OpenAI signs only its cloud browser's requests ([OpenAI developers, agent access](https://developers.openai.com/commerce/agent-access)). This is an absence-of-evidence finding: no vendor states that its local agent does not sign.

**Claim 3.** SPC is a W3C Candidate Recommendation Draft, not a finished standard. Its required display and signed fields are all payment fields, with no free-text field ([W3C SPC](https://www.w3.org/TR/secure-payment-confirmation/)). Support is Chromium-based browsers (Chrome and Edge) on Android, macOS with a Secure Enclave, and Windows with Windows Hello; not Safari, Firefox, iOS, Linux or ChromeOS ([Chrome for Developers](https://developer.chrome.com/docs/payments/secure-payment-confirmation)). The SPC threat model is malicious websites. Its dialog is browser UI followed by an ordinary Touch ID or Windows Hello prompt, so it is no stronger against synthetic input than that prompt.

**Claim 4.** Auth0 documents asynchronous authorization over CIBA with Guardian push or email ([Auth0 docs](https://auth0.com/ai/docs/intro/asynchronous-authorization.md)). Descope documents CIBA with email as "currently the only supported channel" ([Descope blog](https://www.descope.com/blog/post/ciba-ai-agents-hooks)). WorkOS's CIBA post is a conceptual guide with placeholder endpoints; its product is Airlock, in early access, which approves governed tool calls through Slack ([WorkOS CIBA guide](https://workos.com/blog/ciba-human-approval-ai-agents.md); [WorkOS Airlock](https://workos.com/blog/ai-agent-approval-policies-airlock)). No CIBA approval product was found for Stytch; the notes found OAuth consent for token-holding agents (from a search summary) and a detection tool that Stytch says "is not a good fit for security use cases" ([IsAgent FAQ](https://isagent-web.vercel.app/faq)). All of these start from the agent's backend, which a session-riding agent never calls. The gap is inferred from what the pages omit; no vendor admits it.

**Claim 5.** Touch ID matching happens in the Secure Enclave, out of software's reach ([Apple](https://support.apple.com/guide/security/biometric-security-sec067eb0c9e/web)). The fallback is the weak point. One 2026 developer test reported that the macOS admin password field accepted a synthetic keystroke ([desktop-tools #117](https://github.com/githubnext/desktop-tools/issues/117)); another project reports the opposite ([adminpaste](https://github.com/xnklerEd/adminpaste)). Neither tested the passkey sheet. OpenAI's statement that computer use "can't authenticate as an administrator or approve security and privacy permission prompts" covers the older feature, not Skydive ([OpenAI computer use docs](https://learn.chatgpt.com/docs/computer-use)).

**Claim 6.** The Skydive appendix contains no Skydive-specific prompt-injection evaluation, and it reports "a small regression on unauthorized external communication when on the Skydive harness" with no number in the text ([system card addendum](https://deploymentsafety.openai.com/gpt-6-1-terra/skydive)). The qualification: OpenAI does document a general real-time monitor that intervenes on actions "not aligned with a user's intent". The same card reports the base model performing an unauthorized action in **13.75% of samples** when messaged by an apparent external agent, against 1.25% for GPT-6.1 Sol. That figure is the closest available proxy and is not a Skydive measurement.

## A same-Mac passkey proves less than the earlier design assumed

Three findings weaken the medium tier. The first is that the user-verification flag is asserted by the authenticator. passkeys.dev lists the 1Password and Bitwarden browser extensions as handling a `userVerification: required` request "without performing UV, sets UV true" ([passkeys.dev](https://passkeys.dev/docs/reference/known-issues/); read via search summary). An unlocked extension vault could therefore turn the ceremony into one ordinary click; nobody has tested this against an agent. The second is that Apple states biometrics "don't replace a passcode or password", so "requires Touch ID" means "Touch ID or a typed secret". The third is that the in-page summary is drawn on the screen Skydive watches. It informs the human, but it is not a trusted display.

The action hash does hold. Deriving the WebAuthn challenge from a nonce plus the canonical action details binds one approval to one action. This is standard WebAuthn reasoning, not a quoted source. It gives no display: the working group closed its last proposal for showing transaction text in July 2025, citing "untrusted text in a trusted UI" ([w3c/webauthn #2022](https://github.com/w3c/webauthn/issues/2022)).

The high tier needs a stricter definition of "second device". Skydive can reach email, Slack and anything mirrored to the Mac; one open-source project rejected email links outright "because agents with mail tools can open them" ([open-artifacts #2261](https://github.com/open-artifacts-ai/open-artifacts/issues/2261)). Apple's iPhone Mirroring delivers iPhone notifications to the Mac ([Apple Support](https://support.apple.com/en-us/120421)). No published analysis covers agents combined with phone mirroring. The earlier notes also suggested a hybrid (QR plus Bluetooth) passkey would double as a trusted display. That does not follow: a WebAuthn prompt shows the site and account, never the action.

## The corrected design: a thin component and a strict verifier

The component is a convenience; the verifier is the control. The server must refuse every gated endpoint unless it holds a valid approval, so that skipping, scripting or repainting the component gains nothing.

**Server verifier.** On a risky request, the server canonicalises the action (type, account, amount, payee, document or filing hash), stores it with a random nonce, short expiry and single-use flag, and sets the challenge to a hash of nonce plus action. On return it checks origin, relying-party ID, challenge, signature, and the user-presence and user-verification flags, then executes only the stored action. Any change to the parameters voids the approval, the same property PSD2 dynamic linking requires for amount and payee ([Regulation 2018/389 Art. 5](https://legislation.gov.uk/eur/2018/389/article/5)). Credential rules matter as much: enrolling a passkey requires a fresh sign-in outside the session, and a new credential cannot approve dangerous actions for 24 hours, following the open-artifacts design. The server should also rate-limit approval requests per account and add a cancel window to irreversible actions.

**Tiers.**

| Risk | Gate | Why |
|---|---|---|
| Low | None, plus server rate limits | Unchanged from the earlier design. |
| Medium | Same-device passkey, verification required, action-hash challenge | Stops replay and action swapping. Treat it as friction, not proof of a human, until tests 1 to 4 pass. |
| High (delete, sign, government filing) | Approval on separate hardware: a security key touch, or a phone page that shows the action details and demands a biometric on the phone | Yubico advisories treat touch as not bypassable by host software ([YSA-2018-02](https://www.yubico.com/support/security-advisories/ysa-2018-02/)). The phone screen is the only display Skydive cannot repaint. |
| Payments | SPC where supported, with the high-tier path as fallback elsewhere | SPC adds a browser-drawn, signed display of payee and amount. It adds no human-presence strength of its own. |

Two caveats apply to the high tier, both my reasoning and not sourced findings. A synced passkey exists on the Mac as well as the phone, so the phone path needs a credential that cannot be exercised on the Mac, such as a device-bound key in an app, or a hardware key. And a security key shows no action details, so it proves presence, not understanding; pair it with the action hash and a cancel window.

**Component.** The component renders the action summary, starts the ceremony, and carries an advisory layer: visible text such as "This step must be completed by a person" and, where adopted, a WebMCP annotation, which Chrome's example agent "always trusts" ([Chrome for Developers: WebMCP](https://developer.chrome.com/docs/ai/webmcp)). Cooperative agents will stop there. That layer is courtesy, not enforcement.

## Tests to run before relying on any tier

The earlier three tests are correct and are tests 1, 2 and 5 below. Run all of them on the target macOS version with Skydive in Fastest mode, with and without the user instructing Skydive to proceed.

| # | Test | Decides |
|---|---|---|
| 1 | Can Skydive click and complete the macOS passkey sheet? | Whether the medium tier has any human-presence value |
| 2 | Does the sheet offer a typed password fallback, and can Skydive type into it? | Same |
| 3 | With an unlocked 1Password or Bitwarden extension, does one click complete a verification-required ceremony? | Whether extension-held passkeys must be excluded |
| 4 | Does Chrome's Google Password Manager ask for Touch ID or its PIN on every use, and can Skydive type the PIN? | Same, for Chrome-held passkeys |
| 5 | Can Skydive read and act on an approval page, email, Slack message or notification on the same Mac? | Which delivery channels to ban |
| 6 | With iPhone Mirroring on, can Skydive approve on the phone, and does the phone demand a local biometric? | Whether the phone path survives mirroring |
| 7 | Can Skydive drive the SPC dialog through to the Touch ID step? | Whether SPC needs the high-tier fallback everywhere |
| 8 | Does Skydive's pause fire on the site's own pay, delete, sign and submit buttons, and does it auto-proceed? | Whether any agent-side help exists |
| 9 | Does injected on-screen text in the page or another window push Skydive past the advisory layer? | How much the advisory layer is worth |
| 10 | Can Skydive enrol a new passkey or change authenticator settings inside the session? | Whether enrolment hardening is sufficient |

## What remains unverified

| Item | Status |
|---|---|
| Skydive's input mechanism and whether its events are `isTrusted: true` | Inferred from permissions; undisclosed by OpenAI |
| That Skydive acts inside logged-in browser sessions | Inferred from demos; not stated by OpenAI |
| Behaviour at passkey sheets, Touch ID, Keychain dialogs, CAPTCHAs | Undocumented and untested |
| Whether the older "can't authenticate as an administrator" limit applies to Skydive | Unconfirmed; one demo stopped at an Apple permission prompt |
| Whether macOS secure password fields accept synthetic keystrokes | Conflicting developer reports; macOS versions not recorded |
| Current 1Password and Bitwarden verification behaviour | passkeys.dev entry read via search summary; date unknown |
| Size of the "unauthorized external communication" regression | Only in Figure 38, an image |
| Whether the pause is a hard confirmation or a timed delay | Sources conflict |
| Whether Windows' 2026 credential-dialog hardening covers the Windows Hello passkey PIN | Not confirmed; Skydive is not on Windows yet |
| Whether authenticator apps demand a biometric under iPhone Mirroring | No source found |
| Attestation and virtual authenticators as a way round credential rules | Not researched |
| Any detector's accuracy against Skydive | No study exists |
| Verbatim accuracy of quotes | Notes were gathered through a summarising fetch tool; re-check before publishing |

## Conclusion

The earlier research asked how to stop an agent. The evidence reframes the question as which hardware the approval lives on. Every software surface on the Mac, including the browser's own dialogs, an extension's passkey popup and a mirrored phone, sits on the same side of the boundary as Skydive. The standards bodies have left a gap exactly where non-payment actions need help: there is no shipped way to show a user trusted text and sign over it outside payments, and the one proposal was closed. A site that needs this for filings or signatures has to build its own trusted display on a second device.

The practical sequence is to ship the verifier and the action hash now, since they are correct whatever the tests show, and to hold the tier assignments until tests 1 to 6 are done. If Skydive stops at the passkey sheet, the medium tier is stronger than this report assumes; if it types the fallback password, the medium tier is friction only and more actions belong in the high tier. Independent injection research followed OpenAI's Atlas browser quickly ([TechCrunch](https://techcrunch.com/2025/12/22/openai-says-ai-browsers-may-always-be-vulnerable-to-prompt-injection-attacks/)), so these findings should be refreshed within weeks.
