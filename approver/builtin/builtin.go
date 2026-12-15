// Package builtin is wetsign's own approver: a WebAuthn ceremony whose challenge is the gate's challenge, so the
// authenticator's signature covers the action digest directly. It is what makes the gate work with nothing else
// configured, and it runs in three modes that are graded differently:
//
//	passkey       a passkey on the same device        tier 1, friction
//	security-key  an attested hardware security key   tier 2, separation verified
//	phone         a phone page opened by QR code      tier 3, separation and display asserted
//
// The tiers are fixed here. Configuration can switch a mode off or lower it through the gate's caps; nothing can
// raise it.
package builtin

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/cB-Sigma/wetsign/gate"
)

var b64 = base64.RawURLEncoding

// Approver IDs.
const (
	IDPasskey     = "passkey"
	IDSecurityKey = "security-key"
	IDPhone       = "phone"
)

// The most each mode can prove. These are the code-fixed maxima of the tier model.
var (
	gradePasskey = gate.Grade{Tier: gate.TierFriction, Binding: gate.Verified, Separation: gate.AssuranceNone, Display: gate.AssuranceNone}
	gradeKey     = gate.Grade{Tier: gate.TierPresence, Binding: gate.Verified, Separation: gate.Verified, Display: gate.AssuranceNone}
	gradePhone   = gate.Grade{Tier: gate.TierPresenceDisplay, Binding: gate.Verified, Separation: gate.Asserted, Display: gate.Asserted}
)

// HardwareKeys switches the security-key mode on. Both fields are required: without trusted roots and a model
// list there is nothing to verify an attestation against, and the mode stays off.
type HardwareKeys struct {
	// Roots are the attestation root certificates of the key makers you accept.
	Roots *x509.CertPool
	// AAGUIDs are the authenticator models you accept, as UUID strings.
	AAGUIDs []string
	// RequireUserVerification asks for the key's PIN or fingerprint besides the touch.
	RequireUserVerification bool
}

// Config configures the built-in approver.
type Config struct {
	// RPID is the WebAuthn relying party ID: the site's domain.
	RPID string
	// RPName is shown by authenticators. Defaults to RPID.
	RPName string
	// Origins are the origins the site's pages are served from ("https://portal.example"). The first is the one
	// the phone page's QR code points to unless PhoneOrigin is set.
	Origins []string
	// PhoneOrigin is the origin phones reach the gate on, when it differs from Origins[0]. It must be listed in
	// Origins as well.
	PhoneOrigin string
	// Credentials is the credential table. Defaults to memory.
	Credentials CredentialStore
	// DisablePasskey and DisablePhone switch modes off. The security-key mode is off unless HardwareKeys is set.
	DisablePasskey bool
	DisablePhone   bool
	HardwareKeys   *HardwareKeys
	// CoolDown is how long a new credential waits before it can approve anything. Default 24 hours.
	CoolDown time.Duration
	// NoCoolDown removes the wait. For demos and tests only: with it, a session that can enrol can approve at once.
	NoCoolDown bool
	// FreshSignIn is how recent the sign-in must be to add or remove a credential. Default 5 minutes.
	FreshSignIn time.Duration
	// RefusePhoneInSignedInBrowser refuses the phone page when the browser that opens it carries a signed-in
	// session of the site: that is the desktop, not a phone. Off by default because people are also signed in on
	// their phones; the receipt records what was seen either way.
	RefusePhoneInSignedInBrowser bool
	// MaxCredentials bounds credentials per subject. Default 10.
	MaxCredentials int
}

// Builtin holds the three modes. Pass Approvers() to the gate.
type Builtin struct {
	cfg    Config
	wa     *webauthn.WebAuthn
	store  CredentialStore
	aaguid map[string]bool
	host   gate.Host
	modes  []*mode
	// proofKey authenticates hand-offs from this process's phone endpoint to Complete.
	proofKey []byte
}

// New validates the configuration. A mode that is not fully configured is off, never half on.
func New(cfg Config) (*Builtin, error) {
	if cfg.RPID == "" || len(cfg.Origins) == 0 {
		return nil, errors.New("wetsign builtin: RPID and Origins are required")
	}
	for _, o := range cfg.Origins {
		u, err := url.Parse(o)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Path != "" {
			return nil, fmt.Errorf("wetsign builtin: %q is not an origin", o)
		}
	}
	if cfg.PhoneOrigin == "" {
		cfg.PhoneOrigin = cfg.Origins[0]
	} else {
		found := false
		for _, o := range cfg.Origins {
			found = found || o == cfg.PhoneOrigin
		}
		if !found {
			return nil, errors.New("wetsign builtin: PhoneOrigin must be one of Origins")
		}
	}
	if cfg.RPName == "" {
		cfg.RPName = cfg.RPID
	}
	if cfg.CoolDown <= 0 {
		cfg.CoolDown = 24 * time.Hour
	}
	if cfg.NoCoolDown {
		cfg.CoolDown = 0
	}
	if cfg.FreshSignIn <= 0 {
		cfg.FreshSignIn = 5 * time.Minute
	}
	if cfg.MaxCredentials <= 0 {
		cfg.MaxCredentials = 10
	}
	wa, err := webauthn.New(&webauthn.Config{RPID: cfg.RPID, RPDisplayName: cfg.RPName, RPOrigins: cfg.Origins})
	if err != nil {
		return nil, fmt.Errorf("wetsign builtin: %w", err)
	}
	b := &Builtin{cfg: cfg, wa: wa, store: cfg.Credentials, aaguid: map[string]bool{}, proofKey: make([]byte, 32)}
	if _, err := rand.Read(b.proofKey); err != nil {
		return nil, err
	}
	if b.store == nil {
		b.store = NewMemoryCredentials()
	}
	if !cfg.DisablePasskey {
		// Any enrolled credential can give a friction-tier approval; a stronger authenticator loses nothing by it.
		b.modes = append(b.modes, &mode{b: b, id: IDPasskey, kind: "webauthn", label: "Passkey on this device", max: gradePasskey,
			uv: protocol.VerificationRequired, accepts: func(c Credential) bool { return c.Mode == ModePasskey || c.Mode == ModeKey }})
	}
	if hk := cfg.HardwareKeys; hk != nil {
		if hk.Roots == nil || len(hk.AAGUIDs) == 0 {
			return nil, errors.New("wetsign builtin: HardwareKeys needs both Roots and AAGUIDs; without them no attestation can be verified")
		}
		for _, a := range hk.AAGUIDs {
			u, err := uuid.Parse(a)
			if err != nil || u == uuid.Nil {
				return nil, fmt.Errorf("wetsign builtin: %q is not an AAGUID", a)
			}
			b.aaguid[u.String()] = true
		}
		uv := protocol.VerificationDiscouraged
		if hk.RequireUserVerification {
			uv = protocol.VerificationRequired
		}
		b.modes = append(b.modes, &mode{b: b, id: IDSecurityKey, kind: "webauthn-key", label: "Security key", max: gradeKey,
			uv: uv, accepts: func(c Credential) bool { return c.Mode == ModeKey && c.Attested }})
	}
	if !cfg.DisablePhone {
		b.modes = append(b.modes, &mode{b: b, id: IDPhone, kind: "phone", label: "Approve on your phone", max: gradePhone,
			uv: protocol.VerificationRequired, phone: true, accepts: func(c Credential) bool { return c.Mode == ModePhone }})
	}
	return b, nil
}

// Approvers returns the enabled modes, weakest first.
func (b *Builtin) Approvers() []gate.Approver {
	out := make([]gate.Approver, len(b.modes))
	for i, m := range b.modes {
		out[i] = m
	}
	return out
}

// user adapts a subject to the WebAuthn library. The user handle is a hash, so the subject never reaches an
// authenticator.
type user struct {
	subject string
	creds   []webauthn.Credential
}

func userHandle(subject string) []byte {
	d := sha256.Sum256([]byte("wetsign-user-v1\x00" + subject))
	return d[:]
}
func (u user) WebAuthnID() []byte                         { return userHandle(u.subject) }
func (u user) WebAuthnName() string                       { return u.subject }
func (u user) WebAuthnDisplayName() string                { return u.subject }
func (u user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// mode is one approver.
type mode struct {
	b       *Builtin
	id      string
	kind    string
	label   string
	max     gate.Grade
	uv      protocol.UserVerificationRequirement
	phone   bool
	accepts func(Credential) bool
}

func (m *mode) Info() gate.ApproverInfo {
	return gate.ApproverInfo{ID: m.id, Kind: m.kind, Label: m.label, Max: m.max}
}

func (m *mode) now() time.Time {
	if m.b.host != nil {
		return m.b.host.Now()
	}
	return time.Now()
}

// eligible returns the subject's credentials this mode accepts, split by whether their cool-down is over.
func (m *mode) eligible(ctx context.Context, subject string) (ready, cooling []Credential, err error) {
	all, err := m.b.store.List(ctx, subject)
	if err != nil {
		return nil, nil, err
	}
	now := m.now()
	for _, c := range all {
		if c.Subject != subject || !m.accepts(c) {
			continue
		}
		if now.Sub(c.CreatedAt) < m.b.cfg.CoolDown {
			cooling = append(cooling, c)
			continue
		}
		ready = append(ready, c)
	}
	return ready, cooling, nil
}

func (m *mode) Usable(ctx context.Context, subject string) (bool, error) {
	ready, _, err := m.eligible(ctx, subject)
	return len(ready) > 0, err
}

// requestOptions builds the assertion request for a session: the gate's challenge, this subject's eligible
// credentials only.
func (m *mode) requestOptions(ctx context.Context, s *gate.Session) (*protocol.CredentialAssertion, error) {
	ready, cooling, err := m.eligible(ctx, s.Action.Subject)
	if err != nil {
		return nil, err
	}
	if len(ready) == 0 {
		if len(cooling) > 0 {
			return nil, gate.Refusal(http.StatusConflict, "cooling_down", "a newly added credential cannot approve yet")
		}
		return nil, gate.Refusal(http.StatusConflict, "not_enrolled", "no credential is enrolled for this way of approving")
	}
	u := user{subject: s.Action.Subject}
	allow := make([]protocol.CredentialDescriptor, 0, len(ready))
	for _, c := range ready {
		u.creds = append(u.creds, c.Data)
		allow = append(allow, c.Data.Descriptor())
	}
	opts, _, err := m.b.wa.BeginLogin(u, webauthn.WithChallenge(s.Challenge), webauthn.WithAllowedCredentials(allow), webauthn.WithUserVerification(m.uv))
	if err != nil {
		return nil, err
	}
	return opts, nil
}

type phoneState struct {
	TokenHash string `json:"t"`
}

func tokenHash(token string) string {
	d := sha256.Sum256([]byte(token))
	return hex.EncodeToString(d[:])
}

func (m *mode) Start(ctx context.Context, s *gate.Session) (any, error) {
	if !m.phone {
		opts, err := m.requestOptions(ctx, s)
		if err != nil {
			return nil, err
		}
		return opts, nil
	}
	if m.b.host == nil {
		return nil, errors.New("wetsign builtin: the phone mode needs the gate's endpoints")
	}
	// Check enrolment before showing a QR code that could not be used.
	if _, err := m.requestOptions(ctx, s); err != nil {
		return nil, err
	}
	tok, err := randomToken()
	if err != nil {
		return nil, err
	}
	st, _ := json.Marshal(phoneState{TokenHash: tokenHash(tok)})
	s.State = st
	// The token travels in the fragment: it is never sent in a request line and never reaches a server log.
	link := m.b.cfg.PhoneOrigin + m.b.host.Prefix() + "x/builtin/phone#a." + s.ApprovalID + "." + tok
	svg, err := qrSVG(link)
	if err != nil {
		return nil, err
	}
	return map[string]any{"url": link, "qr_svg": svg, "expires_at": s.ExpiresAt.Unix()}, nil
}

func (m *mode) Poll(context.Context, *gate.Session) (gate.Outcome, error) {
	return gate.Outcome{}, gate.ErrUnsupported
}
func (m *mode) Cancel(context.Context, *gate.Session) {}

// phoneResponse is what the phone page posts.
type phoneResponse struct {
	Token      string          `json:"token"`
	Deny       bool            `json:"deny,omitempty"`
	Credential json.RawMessage `json:"credential,omitempty"`
	// SignedIn says whether the browser that answered carried a session of the site.
	SignedIn bool `json:"signed_in,omitempty"`
	// Proof is set by the phone endpoint and by nothing else: an HMAC over this response under a key only this
	// process holds. The gate's ordinary complete endpoint takes any JSON from the signed-in page, so without
	// the proof a response is not from the phone endpoint and is refused.
	Proof string `json:"proof,omitempty"`
}

// phoneProof authenticates a hand-off from the phone endpoint to Complete.
func (b *Builtin) phoneProof(approvalID string, pr *phoneResponse) string {
	mac := hmac.New(sha256.New, b.proofKey)
	cred := sha256.Sum256(pr.Credential)
	fmt.Fprintf(mac, "wetsign-phone-v1\x00%s\x00%s\x00%t\x00%t\x00%x", approvalID, tokenHash(pr.Token), pr.Deny, pr.SignedIn, cred)
	return hex.EncodeToString(mac.Sum(nil))
}

func (m *mode) checkPhoneToken(s *gate.Session, token string) bool {
	var st phoneState
	if json.Unmarshal(s.State, &st) != nil || len(st.TokenHash) != 64 || token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(st.TokenHash), []byte(tokenHash(token))) == 1
}

func (m *mode) Complete(ctx context.Context, s *gate.Session, response json.RawMessage) (gate.Outcome, error) {
	if !m.phone {
		return m.verify(ctx, s, response, nil)
	}
	var pr phoneResponse
	if err := json.Unmarshal(response, &pr); err != nil {
		return gate.Outcome{}, errors.New("malformed phone response")
	}
	if !m.checkPhoneToken(s, pr.Token) {
		return gate.Outcome{}, errors.New("wrong phone token")
	}
	if want := m.b.phoneProof(s.ApprovalID, &pr); len(pr.Proof) != len(want) || subtle.ConstantTimeCompare([]byte(pr.Proof), []byte(want)) != 1 {
		return gate.Outcome{}, errors.New("a phone approval is completed on the phone page only")
	}
	if pr.Deny {
		return gate.Outcome{Status: gate.StatusDenied, Reason: "refused on the phone"}, nil
	}
	return m.verify(ctx, s, pr.Credential, &pr)
}

// Evidence is what a built-in approval puts into the receipt. With PublicKey and the three signed parts anyone can
// check the assertion again without trusting the gate's own key.
type Evidence struct {
	Mode         string `json:"mode"`
	CredentialID string `json:"credential_id"`
	AAGUID       string `json:"aaguid"`
	Attested     bool   `json:"attested"`
	UserPresent  bool   `json:"user_present"`
	UserVerified bool   `json:"user_verified"`
	// BackupEligible is true for a credential that can be synced to other devices.
	BackupEligible bool   `json:"backup_eligible"`
	SignCount      uint32 `json:"sign_count"`
	// SameBrowserSession is recorded for phone approvals: true means the page that approved carried the site's
	// signed-in session, so it may have been the desktop.
	SameBrowserSession *bool  `json:"same_browser_session,omitempty"`
	PublicKey          string `json:"public_key_cose"`
	AuthenticatorData  string `json:"authenticator_data"`
	ClientDataJSON     string `json:"client_data_json"`
	Signature          string `json:"signature"`
}

// verify checks one assertion against the gate's challenge and this mode's credentials. Every failure is an
// error; the only approval it returns is one whose signature it verified.
func (m *mode) verify(ctx context.Context, s *gate.Session, credential json.RawMessage, pr *phoneResponse) (gate.Outcome, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		return gate.Outcome{}, errors.New("malformed assertion")
	}
	ready, _, err := m.eligible(ctx, s.Action.Subject)
	if err != nil {
		return gate.Outcome{}, err
	}
	var cred *Credential
	for i := range ready {
		if bytes.Equal(ready[i].Data.ID, parsed.RawID) {
			cred = &ready[i]
		}
	}
	if cred == nil {
		return gate.Outcome{}, errors.New("the credential is not enrolled for this subject and mode, or is still cooling down")
	}
	u := user{subject: s.Action.Subject, creds: []webauthn.Credential{cred.Data}}
	session := webauthn.SessionData{
		Challenge:            b64.EncodeToString(s.Challenge),
		RelyingPartyID:       m.b.cfg.RPID,
		UserID:               u.WebAuthnID(),
		AllowedCredentialIDs: [][]byte{cred.Data.ID},
		Expires:              s.ExpiresAt,
		UserVerification:     m.uv,
	}
	if !m.now().Before(s.ExpiresAt) {
		return gate.Outcome{}, errors.New("expired")
	}
	updated, err := m.b.wa.ValidateLogin(u, session, parsed)
	if err != nil {
		return gate.Outcome{}, fmt.Errorf("assertion rejected: %w", err)
	}
	flags := parsed.Response.AuthenticatorData.Flags
	if !flags.HasUserPresent() {
		return gate.Outcome{}, errors.New("no user presence")
	}
	if m.uv == protocol.VerificationRequired && !flags.HasUserVerified() {
		return gate.Outcome{}, errors.New("no user verification")
	}
	if updated.Authenticator.CloneWarning {
		return gate.Outcome{}, errors.New("the signature counter went backwards; the authenticator may be cloned")
	}
	// A hardware key was enrolled as device-bound. If it now says it can be backed up, it is not that key.
	if cred.Mode == ModeKey && flags.HasBackupEligible() {
		return gate.Outcome{}, errors.New("a hardware key reported itself as syncable")
	}
	signed, err := b64.DecodeString(parsed.Response.CollectedClientData.Challenge)
	if err != nil {
		return gate.Outcome{}, errors.New("unreadable challenge in client data")
	}
	cred.Data = *updated
	if err := m.b.store.Update(ctx, *cred); err != nil {
		return gate.Outcome{}, fmt.Errorf("credential store: %w", err)
	}
	ev := Evidence{
		Mode: cred.Mode, CredentialID: b64.EncodeToString(cred.Data.ID), AAGUID: cred.AAGUID, Attested: cred.Attested,
		UserPresent: flags.HasUserPresent(), UserVerified: flags.HasUserVerified(), BackupEligible: flags.HasBackupEligible(),
		SignCount: parsed.Response.AuthenticatorData.Counter, PublicKey: b64.EncodeToString(cred.Data.PublicKey),
		AuthenticatorData: b64.EncodeToString(parsed.Raw.AssertionResponse.AuthenticatorData),
		ClientDataJSON:    b64.EncodeToString(parsed.Raw.AssertionResponse.ClientDataJSON),
		Signature:         b64.EncodeToString(parsed.Raw.AssertionResponse.Signature),
	}
	grade := m.max
	// Separation is verified only for an attested hardware key used in the security-key mode.
	attestedKey := cred.Mode == ModeKey && cred.Attested
	if m.id == IDSecurityKey && !attestedKey {
		return gate.Outcome{}, errors.New("not an attested hardware key")
	}
	if pr != nil {
		same := pr.SignedIn
		ev.SameBrowserSession = &same
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return gate.Outcome{}, err
	}
	return gate.Outcome{Status: gate.StatusApproved, Challenge: signed, Grade: grade, Evidence: raw}, nil
}

// verifyAttestation is the hardware-key check at enrolment: the attestation statement must chain to a configured
// root, the model must be on the allow-list, and the credential must be bound to the device.
func (b *Builtin) verifyAttestation(parsed *protocol.ParsedCredentialCreationData, cred *webauthn.Credential, now time.Time) (string, error) {
	hk := b.cfg.HardwareKeys
	if hk == nil {
		return "", errors.New("hardware keys are not configured")
	}
	att := parsed.Response.AttestationObject
	if att.Format != "packed" && att.Format != "tpm" && att.Format != "android-key" {
		return "", fmt.Errorf("attestation format %q is not accepted for hardware keys", att.Format)
	}
	if cred.AttestationType != "basic_full" && cred.AttestationType != "attca" {
		return "", fmt.Errorf("attestation type %q proves no hardware", cred.AttestationType)
	}
	x5c, ok := att.AttStatement["x5c"].([]any)
	if !ok || len(x5c) == 0 {
		return "", errors.New("the attestation carries no certificate chain")
	}
	var leaf *x509.Certificate
	inter := x509.NewCertPool()
	for i, raw := range x5c {
		der, ok := raw.([]byte)
		if !ok {
			return "", errors.New("malformed attestation certificate chain")
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return "", errors.New("malformed attestation certificate")
		}
		if i == 0 {
			leaf = c
		} else {
			inter.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: hk.Roots, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return "", fmt.Errorf("the attestation does not chain to a trusted root: %w", err)
	}
	id, err := uuid.FromBytes(cred.Authenticator.AAGUID)
	if err != nil || id == uuid.Nil || !b.aaguid[id.String()] {
		return "", errors.New("this authenticator model is not on the allow-list")
	}
	if cred.Flags.BackupEligible {
		return "", errors.New("the credential can be synced, so it is not bound to a hardware key")
	}
	if !cred.Flags.UserPresent {
		return "", errors.New("no user presence at enrolment")
	}
	return id.String(), nil
}

func aaguidString(c *webauthn.Credential) string {
	id, err := uuid.FromBytes(c.Authenticator.AAGUID)
	if err != nil {
		return ""
	}
	return id.String()
}

func cleanLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x200b && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > 40 {
		s = string(r[:40])
	}
	return s
}
