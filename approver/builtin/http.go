package builtin

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"rsc.io/qr"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
)

//go:embed phone.html phone.js phone.css
var pages embed.FS

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64.EncodeToString(b), nil
}

// qrSVG renders text as a QR code in SVG. It is drawn by the server so the page needs no QR library.
func qrSVG(text string) (string, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	n := code.Size
	var b strings.Builder
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 `)
	size := itoa(n + 8)
	b.WriteString(size + " " + size + `" shape-rendering="crispEdges" role="img" aria-label="QR code to approve on your phone"><rect width="100%" height="100%" fill="#fff"/><path fill="#000" d="`)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if code.Black(x, y) {
				b.WriteString("M" + itoa(x+4) + " " + itoa(y+4) + "h1v1h-1z")
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for ; n > 0; n /= 10 {
		d = append([]byte{byte('0' + n%10)}, d...)
	}
	return string(d)
}

// Mount implements gate.Extension on every mode; only the first enabled mode registers the routes.
func (m *mode) Mount(h gate.Host) (string, http.Handler) {
	if m.b.host != nil {
		return "", nil
	}
	m.b.host = h
	return "builtin", m.b.routes()
}

func (b *Builtin) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /credentials", b.listCredentials)
	mux.HandleFunc("POST /credentials/begin", b.beginEnrol)
	mux.HandleFunc("POST /credentials/finish", b.finishEnrol)
	mux.HandleFunc("DELETE /credentials/{id}", b.removeCredential)
	if b.mode(IDPhone) != nil {
		mux.HandleFunc("POST /phone/enrol/begin", b.phoneEnrolBegin)
		mux.HandleFunc("POST /phone/enrol/options", b.phoneEnrolOptions)
		mux.HandleFunc("POST /phone/enrol/finish", b.phoneEnrolFinish)
		mux.HandleFunc("GET /phone", b.phonePage)
		mux.HandleFunc("GET /phone.js", b.phoneAsset("phone.js", "text/javascript; charset=utf-8"))
		mux.HandleFunc("GET /phone.css", b.phoneAsset("phone.css", "text/css; charset=utf-8"))
		mux.HandleFunc("POST /phone/view", b.phoneView)
		mux.HandleFunc("POST /phone/complete", b.phoneComplete)
	}
	return mux
}

func (b *Builtin) mode(id string) *mode {
	for _, m := range b.modes {
		if m.id == id {
			return m
		}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type": gate.ProblemRefused, "title": "Refused", "status": status, "detail": detail,
		"wetsign": map[string]any{"version": gate.ContractVersion, "code": code},
	})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		fail(w, http.StatusBadRequest, "bad_request", "expected a JSON body")
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "expected a JSON body")
		return false
	}
	return true
}

// signedIn identifies the caller for the desktop endpoints. fresh demands a recent interactive sign-in: adding or
// removing a credential from inside a long-lived session is exactly what an agent riding that session would do.
func (b *Builtin) signedIn(w http.ResponseWriter, r *http.Request, write, fresh bool) (gate.Identity, bool) {
	if write && !b.host.SameOrigin(r) {
		fail(w, http.StatusForbidden, "bad_origin", "this endpoint is called by the site's own pages only")
		return gate.Identity{}, false
	}
	id, err := b.host.Identify(r)
	if err != nil {
		fail(w, http.StatusForbidden, "no_identity", "sign in first")
		return gate.Identity{}, false
	}
	if fresh {
		age := b.host.Now().Sub(id.AuthTime)
		if id.AuthTime.IsZero() || age > b.cfg.FreshSignIn || age < -time.Minute {
			fail(w, http.StatusForbidden, "fresh_sign_in_required", "sign in again, then change your credentials straight away")
			return gate.Identity{}, false
		}
	}
	return id, true
}

type credentialView struct {
	ID         string `json:"id"`
	Mode       string `json:"mode"`
	Label      string `json:"label"`
	Attested   bool   `json:"attested"`
	CreatedAt  int64  `json:"created_at"`
	UsableFrom int64  `json:"usable_from"`
}

func (b *Builtin) listCredentials(w http.ResponseWriter, r *http.Request) {
	id, ok := b.signedIn(w, r, false, false)
	if !ok {
		return
	}
	all, err := b.store.List(r.Context(), id.Subject)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "unavailable", "the credential store is not available")
		return
	}
	out := []credentialView{}
	for _, c := range all {
		out = append(out, credentialView{ID: b64.EncodeToString(c.Data.ID), Mode: c.Mode, Label: c.Label, Attested: c.Attested,
			CreatedAt: c.CreatedAt.Unix(), UsableFrom: c.CreatedAt.Add(b.cfg.CoolDown).Unix()})
	}
	modes := []string{}
	if b.mode(IDPasskey) != nil {
		modes = append(modes, ModePasskey)
	}
	if b.mode(IDSecurityKey) != nil {
		modes = append(modes, ModeKey)
	}
	if b.mode(IDPhone) != nil {
		modes = append(modes, ModePhone)
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": out, "modes": modes, "cool_down_seconds": int(b.cfg.CoolDown.Seconds())})
}

// enrolment is the state between begin and finish.
type enrolment struct {
	Subject string                `json:"subject"`
	Mode    string                `json:"mode"`
	Label   string                `json:"label"`
	Session *webauthn.SessionData `json:"session,omitempty"`
}

func enrolKey(token string) string { return "x:builtin:enrol:" + tokenHash(token) }

// creationOptions begins a registration ceremony for a mode.
func (b *Builtin) creationOptions(ctx context.Context, subject, mode string) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	all, err := b.store.List(ctx, subject)
	if err != nil {
		return nil, nil, err
	}
	if len(all) >= b.cfg.MaxCredentials {
		return nil, nil, gate.Refusal(http.StatusConflict, "too_many_credentials", "remove a credential before adding another")
	}
	u := user{subject: subject}
	var exclude []protocol.CredentialDescriptor
	for _, c := range all {
		exclude = append(exclude, c.Data.Descriptor())
	}
	sel := protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired, ResidentKey: protocol.ResidentKeyRequirementDiscouraged}
	conv := protocol.PreferNoAttestation
	switch mode {
	case ModeKey:
		sel.AuthenticatorAttachment = protocol.CrossPlatform
		sel.UserVerification = protocol.VerificationDiscouraged
		if b.cfg.HardwareKeys.RequireUserVerification {
			sel.UserVerification = protocol.VerificationRequired
		}
		conv = protocol.PreferDirectAttestation
	case ModePhone, ModePasskey:
		sel.AuthenticatorAttachment = protocol.Platform
	}
	return b.wa.BeginRegistration(u, webauthn.WithAuthenticatorSelection(sel), webauthn.WithConveyancePreference(conv), webauthn.WithExclusions(exclude))
}

func (b *Builtin) beginEnrol(w http.ResponseWriter, r *http.Request) {
	id, ok := b.signedIn(w, r, true, true)
	if !ok {
		return
	}
	var in struct {
		Mode  string `json:"mode"`
		Label string `json:"label"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	switch {
	case in.Mode == ModePasskey && b.mode(IDPasskey) != nil:
	case in.Mode == ModeKey && b.mode(IDSecurityKey) != nil:
	default:
		// A phone credential is created on the phone page, never here.
		fail(w, http.StatusBadRequest, "bad_mode", "this kind of credential cannot be added here")
		return
	}
	opts, session, err := b.creationOptions(r.Context(), id.Subject, in.Mode)
	if err != nil {
		b.failErr(w, err)
		return
	}
	tok, err := randomToken()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "unavailable", "no randomness")
		return
	}
	raw, _ := json.Marshal(enrolment{Subject: id.Subject, Mode: in.Mode, Label: cleanLabel(in.Label), Session: session})
	if err := b.host.Store().Create(r.Context(), enrolKey(tok), raw, b.host.Now().Add(5*time.Minute)); err != nil {
		fail(w, http.StatusServiceUnavailable, "unavailable", "the store is not available")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": tok, "options": opts})
}

func (b *Builtin) failErr(w http.ResponseWriter, err error) {
	// A gate.Refusal reads "code: detail".
	if code, rest, ok := strings.Cut(err.Error(), ": "); ok && !strings.Contains(code, " ") {
		fail(w, http.StatusConflict, code, rest)
		return
	}
	fail(w, http.StatusBadRequest, "enrolment_failed", "the credential could not be added")
}

// finish verifies a registration response and stores the credential. The enrolment state is taken, so a response
// can be used once.
func (b *Builtin) finish(ctx context.Context, token string, credential json.RawMessage, expectSubject string, phone bool) (*Credential, error) {
	// A desktop enrolment is finished at the desktop endpoint, with its fresh sign-in and origin checks, and a
	// phone enrolment at the phone endpoint. The check comes before the state is taken, so the wrong endpoint
	// cannot use an enrolment up.
	if peek, err := b.host.Store().Get(ctx, enrolKey(token)); err == nil {
		var pe enrolment
		if json.Unmarshal(peek, &pe) != nil || (pe.Mode == ModePhone) != phone {
			return nil, errors.New("this enrolment is finished elsewhere")
		}
	}
	raw, err := b.host.Store().Take(ctx, enrolKey(token))
	if err != nil {
		return nil, errors.New("this enrolment has expired or was already used")
	}
	var e enrolment
	if err := json.Unmarshal(raw, &e); err != nil || e.Session == nil {
		return nil, errors.New("this enrolment was not started")
	}
	if (e.Mode == ModePhone) != phone {
		return nil, errors.New("this enrolment is finished elsewhere")
	}
	if expectSubject != "" && e.Subject != expectSubject {
		return nil, errors.New("this enrolment belongs to someone else")
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credential)
	if err != nil {
		return nil, errors.New("malformed credential")
	}
	cred, err := b.wa.CreateCredential(user{subject: e.Subject}, *e.Session, parsed)
	if err != nil {
		return nil, errors.New("the credential did not verify")
	}
	now := b.host.Now()
	c := Credential{Subject: e.Subject, Mode: e.Mode, Label: e.Label, CreatedAt: now, Data: *cred, AAGUID: aaguidString(cred)}
	if !cred.Flags.UserPresent {
		return nil, errors.New("no user presence at enrolment")
	}
	if e.Mode == ModeKey {
		if _, err := b.verifyAttestation(parsed, cred, now); err != nil {
			return nil, err
		}
		c.Attested = true
	} else if !cred.Flags.UserVerified {
		return nil, errors.New("no user verification at enrolment")
	}
	if c.Label == "" {
		c.Label = map[string]string{ModePasskey: "Passkey", ModeKey: "Security key", ModePhone: "Phone"}[e.Mode]
	}
	// The attestation object has done its work; the table keeps public keys and flags only.
	c.Data.Attestation = webauthn.CredentialAttestation{}
	if err := b.store.Add(ctx, c); err != nil {
		return nil, err
	}
	_ = b.host.Audit(ctx, audit.Event{Event: audit.Enrolled, Subject: c.Subject, Credential: b64.EncodeToString(c.Data.ID), Approver: c.Mode})
	return &c, nil
}

func (b *Builtin) finishEnrol(w http.ResponseWriter, r *http.Request) {
	id, ok := b.signedIn(w, r, true, true)
	if !ok {
		return
	}
	var in struct {
		Session    string          `json:"session"`
		Credential json.RawMessage `json:"credential"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	c, err := b.finish(r.Context(), in.Session, in.Credential, id.Subject, false)
	if err != nil {
		fail(w, http.StatusBadRequest, "enrolment_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": b64.EncodeToString(c.Data.ID), "mode": c.Mode, "attested": c.Attested,
		"usable_from": c.CreatedAt.Add(b.cfg.CoolDown).Unix()})
}

func (b *Builtin) removeCredential(w http.ResponseWriter, r *http.Request) {
	id, ok := b.signedIn(w, r, true, true)
	if !ok {
		return
	}
	raw, err := b64.DecodeString(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusNotFound, "not_found", "no such credential")
		return
	}
	if err := b.store.Remove(r.Context(), id.Subject, raw); err != nil {
		fail(w, http.StatusNotFound, "not_found", "no such credential")
		return
	}
	_ = b.host.Audit(r.Context(), audit.Event{Event: audit.Removed, Subject: id.Subject, Credential: r.PathValue("id")})
	w.WriteHeader(http.StatusNoContent)
}

// ---- phone ----

// phoneEnrolBegin is called from the desktop, freshly signed in. It returns a QR code; the credential itself is
// created on the phone, which is its own WebAuthn client.
func (b *Builtin) phoneEnrolBegin(w http.ResponseWriter, r *http.Request) {
	id, ok := b.signedIn(w, r, true, true)
	if !ok {
		return
	}
	var in struct {
		Label string `json:"label"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	tok, err := randomToken()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "unavailable", "no randomness")
		return
	}
	raw, _ := json.Marshal(enrolment{Subject: id.Subject, Mode: ModePhone, Label: cleanLabel(in.Label)})
	exp := b.host.Now().Add(5 * time.Minute)
	if err := b.host.Store().Create(r.Context(), enrolKey(tok), raw, exp); err != nil {
		fail(w, http.StatusServiceUnavailable, "unavailable", "the store is not available")
		return
	}
	link := b.cfg.PhoneOrigin + b.host.Prefix() + "x/builtin/phone#e." + tok
	svg, err := qrSVG(link)
	if err != nil {
		fail(w, http.StatusInternalServerError, "unavailable", "no QR code")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"url": link, "qr_svg": svg, "expires_at": exp.Unix()})
}

// refuseDesktop applies RefusePhoneInSignedInBrowser and reports whether the browser carries a session.
func (b *Builtin) refuseDesktop(w http.ResponseWriter, r *http.Request) (signedIn, refused bool) {
	_, err := b.host.Identify(r)
	signedIn = err == nil
	if signedIn && b.cfg.RefusePhoneInSignedInBrowser {
		fail(w, http.StatusForbidden, "not_a_phone", "open this page on your phone, not in the browser you are signed in with")
		return true, true
	}
	return signedIn, false
}

func (b *Builtin) phoneEnrolOptions(w http.ResponseWriter, r *http.Request) {
	if _, refused := b.refuseDesktop(w, r); refused {
		return
	}
	var in struct {
		Token string `json:"token"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	key := enrolKey(in.Token)
	raw, err := b.host.Store().Get(ctx, key)
	var e enrolment
	if err != nil || json.Unmarshal(raw, &e) != nil || e.Mode != ModePhone {
		fail(w, http.StatusGone, "expired", "this code has expired or was already used")
		return
	}
	opts, session, err := b.creationOptions(ctx, e.Subject, ModePhone)
	if err != nil {
		b.failErr(w, err)
		return
	}
	e.Session = session
	next, _ := json.Marshal(e)
	if err := b.host.Store().Swap(ctx, key, raw, next); err != nil {
		fail(w, http.StatusConflict, "expired", "this code is being used elsewhere")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"options": opts, "site": b.cfg.RPName})
}

func (b *Builtin) phoneEnrolFinish(w http.ResponseWriter, r *http.Request) {
	if _, refused := b.refuseDesktop(w, r); refused {
		return
	}
	var in struct {
		Token      string          `json:"token"`
		Credential json.RawMessage `json:"credential"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	c, err := b.finish(r.Context(), in.Token, in.Credential, "", true)
	if err != nil {
		fail(w, http.StatusBadRequest, "enrolment_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mode": c.Mode, "usable_from": c.CreatedAt.Add(b.cfg.CoolDown).Unix()})
}

const phoneCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

func (b *Builtin) phonePage(w http.ResponseWriter, _ *http.Request) {
	page, _ := pages.ReadFile("phone.html")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", phoneCSP)
	w.Header().Set("X-Frame-Options", "DENY")
	_, _ = w.Write(page)
}

func (b *Builtin) phoneAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		body, _ := pages.ReadFile(name)
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(body)
	}
}

type phoneRequest struct {
	Approval   string          `json:"approval"`
	Token      string          `json:"token"`
	Deny       bool            `json:"deny"`
	Credential json.RawMessage `json:"credential"`
}

// phoneSession authenticates the phone by the token from the QR code. A wrong token and an unknown approval get
// the same answer.
func (b *Builtin) phoneSession(w http.ResponseWriter, r *http.Request, in *phoneRequest) (*gate.Session, bool) {
	if !readJSON(w, r, in) {
		return nil, false
	}
	m := b.mode(IDPhone)
	s, err := b.host.Session(r.Context(), in.Approval, IDPhone)
	if err != nil || !m.checkPhoneToken(s, in.Token) {
		fail(w, http.StatusGone, "expired", "this approval has expired, was already answered, or the code is wrong")
		return nil, false
	}
	return s, true
}

// phoneView gives the phone what it shows the human: the stored action's summary, fetched from the server and
// never from the desktop page.
func (b *Builtin) phoneView(w http.ResponseWriter, r *http.Request) {
	if _, refused := b.refuseDesktop(w, r); refused {
		return
	}
	var in phoneRequest
	s, ok := b.phoneSession(w, r, &in)
	if !ok {
		return
	}
	opts, err := b.mode(IDPhone).requestOptions(r.Context(), s)
	if err != nil {
		b.failErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"summary": s.Action.Summary, "expires_at": s.ExpiresAt.Unix(), "options": opts})
}

func (b *Builtin) phoneComplete(w http.ResponseWriter, r *http.Request) {
	signedIn, refused := b.refuseDesktop(w, r)
	if refused {
		return
	}
	var in phoneRequest
	if _, ok := b.phoneSession(w, r, &in); !ok {
		return
	}
	pr := phoneResponse{Token: in.Token, Deny: in.Deny, Credential: in.Credential, SignedIn: signedIn}
	pr.Proof = b.phoneProof(in.Approval, &pr)
	resp, _ := json.Marshal(pr)
	st, err := b.host.Complete(r.Context(), in.Approval, IDPhone, resp)
	if st == gate.StatusDenied && in.Deny {
		writeJSON(w, http.StatusOK, map[string]any{"state": "denied"})
		return
	}
	if err != nil || st != gate.StatusApproved {
		fail(w, http.StatusForbidden, "attempt_rejected", "that approval was not accepted")
		return
	}
	// The phone learns only that it worked. The retry token goes to the session that asked.
	writeJSON(w, http.StatusOK, map[string]any{"state": "approved"})
}
