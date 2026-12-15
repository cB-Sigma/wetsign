package builtin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/internal/softauthn"
	"github.com/cB-Sigma/wetsign/receipt"
)

const origin = "https://portal.test"

type world struct {
	t      *testing.T
	mu     sync.Mutex
	now    time.Time
	signIn map[string]time.Time
	g      *gate.Gate
	b      *Builtin
	srv    http.Handler
	events bytes.Buffer
	ran    int
}

func (w *world) clock() time.Time { w.mu.Lock(); defer w.mu.Unlock(); return w.now }
func (w *world) advance(d time.Duration) {
	w.mu.Lock()
	w.now = w.now.Add(d)
	w.mu.Unlock()
}

// login records a fresh interactive sign-in for a user.
func (w *world) login(user string) { w.mu.Lock(); w.signIn[user] = w.now; w.mu.Unlock() }

func newWorld(t *testing.T, mut func(*Config)) *world {
	t.Helper()
	w := &world{t: t, now: time.Unix(1_800_000_000, 0), signIn: map[string]time.Time{}}
	cfg := Config{RPID: "portal.test", Origins: []string{origin}}
	if mut != nil {
		mut(&cfg)
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w.b = b
	g, err := gate.New(gate.Config{
		Site: "Test portal", Approvers: b.Approvers(), Audit: audit.JSONLines(&w.events), Now: w.clock, Origins: []string{origin},
		Identity: func(r *http.Request) (gate.Identity, error) {
			u := r.Header.Get("X-User")
			if u == "" {
				return gate.Identity{}, errors.New("anonymous")
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			return gate.Identity{Subject: u, AuthTime: w.signIn[u]}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	w.g = g
	mux := http.NewServeMux()
	mux.Handle(g.Prefix(), g.Handler())
	sum := func(_ *http.Request, body []byte) (gate.Summary, error) {
		return gate.Summary{Message: "Submit filing " + string(body), Risk: "submit"}, nil
	}
	h := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		w.mu.Lock()
		w.ran++
		w.mu.Unlock()
		_, _ = io.WriteString(rw, "ok")
	})
	mux.Handle("POST /t1", g.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierFriction}, Summarize: sum})(h))
	mux.Handle("POST /t2", g.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierPresence, VerifiedSeparation: true}, Summarize: sum})(h))
	mux.Handle("POST /t3", g.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierPresenceDisplay}, Summarize: sum})(h))
	w.srv = mux
	return w
}

func (w *world) call(method, path, user string, body any, hdr ...string) (int, map[string]any) {
	w.t.Helper()
	var rd io.Reader
	if s, ok := body.(string); ok {
		rd = strings.NewReader(s)
	} else if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	r := httptest.NewRequest(method, origin+path, rd)
	if user != "" {
		r.Header.Set("X-User", user)
	}
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	w.srv.ServeHTTP(rec, r)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func codeOf(out map[string]any) string {
	ws, _ := out["wetsign"].(map[string]any)
	c, _ := ws["code"].(string)
	return c
}

// enrol adds a passkey or key credential from dev. It returns the HTTP status and body of the finish call.
func (w *world) enrol(user, mode string, dev *softauthn.Device) (int, map[string]any) {
	w.t.Helper()
	st, begin := w.call("POST", "/.wetsign/x/builtin/credentials/begin", user, map[string]string{"mode": mode, "label": "test"})
	if st != 200 {
		return st, begin
	}
	opts, _ := json.Marshal(begin["options"])
	cred, err := dev.Create(opts)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.call("POST", "/.wetsign/x/builtin/credentials/finish", user, map[string]any{"session": begin["session"], "credential": json.RawMessage(cred)})
}

type challenge struct{ id, value string }

func (w *world) challenge(path, user, body string) challenge {
	w.t.Helper()
	st, out := w.call("POST", path, user, body)
	if st != 401 {
		w.t.Fatalf("expected a challenge on %s, got %d %v", path, st, out)
	}
	a := out["wetsign"].(map[string]any)["approval"].(map[string]any)
	return challenge{a["id"].(string), a["challenge"].(string)}
}

// approve runs start and complete with dev and returns the status, body and (on success) the retry token.
func (w *world) approve(c challenge, user, approver string, dev *softauthn.Device, tamper func(opts []byte) []byte) (int, map[string]any) {
	w.t.Helper()
	st, start := w.call("POST", "/.wetsign/approvals/"+c.id+"/start", user, map[string]string{"approver": approver})
	if st != 200 {
		return st, start
	}
	opts, _ := json.Marshal(start["client"])
	var assertion []byte
	if tamper != nil {
		assertion = tamper(opts)
	} else {
		var err error
		if assertion, err = dev.Get(opts); err != nil {
			w.t.Fatal(err)
		}
	}
	return w.call("POST", "/.wetsign/approvals/"+c.id+"/complete", user, map[string]any{"approver": approver, "response": json.RawMessage(assertion)})
}

func passkeyDevice() *softauthn.Device {
	return softauthn.NewDevice(origin, softauthn.FlagUP|softauthn.FlagUV|softauthn.FlagBE|softauthn.FlagBS, nil)
}

func TestPasskeyApprovalEndToEnd(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.NoCoolDown = true })
	w.login("alice")
	dev := passkeyDevice()
	if st, out := w.enrol("alice", ModePasskey, dev); st != 200 {
		t.Fatalf("enrol: %d %v", st, out)
	}
	c := w.challenge("/t1", "alice", `{"form":"GSTR-3B"}`)
	st, out := w.approve(c, "alice", IDPasskey, dev, nil)
	if st != 200 || out["retry_token"] == nil {
		t.Fatalf("approve: %d %v", st, out)
	}
	if st, _ := w.call("POST", "/t1", "alice", `{"form":"GSTR-3B"}`, gate.HeaderApproval, out["retry_token"].(string)); st != 200 || w.ran != 1 {
		t.Fatalf("retry: %d ran=%d", st, w.ran)
	}
	// The receipt's evidence lets a third party re-verify the approval with the credential's public key alone.
	var rcpt string
	for _, line := range strings.Split(strings.TrimSpace(w.events.String()), "\n") {
		var e audit.Event
		_ = json.Unmarshal([]byte(line), &e)
		if e.Event == audit.Released {
			rcpt = e.Receipt
		}
	}
	keys, _ := w.g.Keys(context.Background())
	r, err := receipt.Verify(rcpt, keys)
	if err != nil {
		t.Fatal(err)
	}
	var ev Evidence
	if err := json.Unmarshal(r.Approval.Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	reverify(t, ev, r.Challenge.Value)
	var grade gate.Grade
	_ = json.Unmarshal(r.Approval.Grade, &grade)
	if grade.Tier != gate.TierFriction || grade.Separation != gate.AssuranceNone || grade.Binding != gate.Verified || !ev.BackupEligible {
		t.Fatalf("a same-device passkey must be graded friction: %+v %+v", grade, ev)
	}
}

// reverify checks a receipt's WebAuthn evidence from scratch: COSE key, client data challenge, signature.
func reverify(t *testing.T, ev Evidence, challenge string) {
	t.Helper()
	pk, _ := b64.DecodeString(ev.PublicKey)
	var cose map[int]any
	if err := webauthncbor.Unmarshal(pk, &cose); err != nil {
		t.Fatal(err)
	}
	point := append(append([]byte{4}, cose[-2].([]byte)...), cose[-3].([]byte)...)
	pub, err := ecdsa.ParseUncompressedPublicKey(softauthn.NewKey().Curve, point)
	if err != nil {
		t.Fatal(err)
	}
	cdj, _ := b64.DecodeString(ev.ClientDataJSON)
	var cd struct{ Challenge, Type, Origin string }
	_ = json.Unmarshal(cdj, &cd)
	if cd.Challenge != challenge || cd.Type != "webauthn.get" || cd.Origin != origin {
		t.Fatalf("client data does not carry the receipt's challenge: %+v", cd)
	}
	ad, _ := b64.DecodeString(ev.AuthenticatorData)
	sig, _ := b64.DecodeString(ev.Signature)
	cdh := sha256.Sum256(cdj)
	h := sha256.Sum256(append(ad, cdh[:]...))
	if !ecdsa.VerifyASN1(pub, h[:], sig) {
		t.Fatal("the evidence in the receipt does not verify")
	}
}

func TestEnrolmentNeedsAFreshSignInFromTheSite(t *testing.T) {
	w := newWorld(t, nil)
	dev := passkeyDevice()
	// Never signed in interactively as far as the identity source knows.
	if st, out := w.enrol("alice", ModePasskey, dev); st != 403 || codeOf(out) != "fresh_sign_in_required" {
		t.Fatalf("no auth time: %d %v", st, out)
	}
	w.login("alice")
	w.advance(6 * time.Minute)
	if st, out := w.enrol("alice", ModePasskey, dev); codeOf(out) != "fresh_sign_in_required" {
		t.Fatalf("stale sign-in: %d %v", st, out)
	}
	w.login("alice")
	if st, out := w.call("POST", "/.wetsign/x/builtin/credentials/begin", "alice", map[string]string{"mode": ModePasskey}, "Origin", "https://evil.test"); codeOf(out) != "bad_origin" {
		t.Fatalf("cross-origin: %d %v", st, out)
	}
	if st, out := w.call("POST", "/.wetsign/x/builtin/credentials/begin", "alice", map[string]string{"mode": ModePhone}); codeOf(out) != "bad_mode" {
		t.Fatalf("a phone credential was offered on the desktop: %d %v", st, out)
	}
	if st, out := w.call("POST", "/.wetsign/x/builtin/credentials/begin", "alice", map[string]string{"mode": ModeKey}); codeOf(out) != "bad_mode" {
		t.Fatalf("key mode without configuration: %d %v", st, out)
	}
	// Bob cannot finish Alice's enrolment.
	_, begin := w.call("POST", "/.wetsign/x/builtin/credentials/begin", "alice", map[string]string{"mode": ModePasskey})
	opts, _ := json.Marshal(begin["options"])
	cred, _ := dev.Create(opts)
	w.login("bob")
	if st, _ := w.call("POST", "/.wetsign/x/builtin/credentials/finish", "bob", map[string]any{"session": begin["session"], "credential": json.RawMessage(cred)}); st == 200 {
		t.Fatal("another subject finished the enrolment")
	}
	// And the attempt consumed it.
	if st, _ := w.call("POST", "/.wetsign/x/builtin/credentials/finish", "alice", map[string]any{"session": begin["session"], "credential": json.RawMessage(cred)}); st == 200 {
		t.Fatal("an enrolment session was used twice")
	}
	// Removing needs a fresh sign-in as well.
	if st, _ := w.enrol("alice", ModePasskey, dev); st != 200 {
		t.Fatal("enrol")
	}
	_, list := w.call("GET", "/.wetsign/x/builtin/credentials", "alice", nil)
	id := list["credentials"].([]any)[0].(map[string]any)["id"].(string)
	w.advance(6 * time.Minute)
	if st, out := w.call("DELETE", "/.wetsign/x/builtin/credentials/"+id, "alice", nil); codeOf(out) != "fresh_sign_in_required" {
		t.Fatalf("stale removal: %d", st)
	}
	w.login("alice")
	if st, _ := w.call("DELETE", "/.wetsign/x/builtin/credentials/"+id, "bob", nil); st != 404 && st != 403 {
		t.Fatalf("bob removed alice's credential: %d", st)
	}
	if st, _ := w.call("DELETE", "/.wetsign/x/builtin/credentials/"+id, "alice", nil); st != 204 {
		t.Fatalf("removal: %d", st)
	}
}

func TestANewCredentialCoolsDownBeforeItCanApprove(t *testing.T) {
	w := newWorld(t, nil) // default: 24 hours
	w.login("alice")
	dev := passkeyDevice()
	if st, out := w.enrol("alice", ModePasskey, dev); st != 200 {
		t.Fatalf("enrol: %v", out)
	}
	c := w.challenge("/t1", "alice", `1`)
	if st, out := w.approve(c, "alice", IDPasskey, dev, nil); st != 409 || codeOf(out) != "cooling_down" {
		t.Fatalf("approved inside the cool-down: %d %v", st, out)
	}
	w.advance(23*time.Hour + 59*time.Minute)
	c = w.challenge("/t1", "alice", `1`)
	if _, out := w.approve(c, "alice", IDPasskey, dev, nil); codeOf(out) != "cooling_down" {
		t.Fatalf("approved one minute early: %v", out)
	}
	w.advance(2 * time.Minute)
	c = w.challenge("/t1", "alice", `1`)
	if st, out := w.approve(c, "alice", IDPasskey, dev, nil); st != 200 {
		t.Fatalf("after the cool-down: %d %v", st, out)
	}
}

func TestForgedAssertionsAreRejected(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.NoCoolDown = true })
	w.login("alice")
	w.login("bob")
	dev, bobDev := passkeyDevice(), passkeyDevice()
	w.enrol("alice", ModePasskey, dev)
	w.enrol("bob", ModePasskey, bobDev)
	id := dev.CredentialIDs()[0]

	other := w.challenge("/t1", "alice", `{"other":true}`)
	forgeries := map[string]func(c challenge) func([]byte) []byte{
		"signature over another approval's challenge": func(_ challenge) func([]byte) []byte {
			return func([]byte) []byte { return dev.Assert(id, nil, "portal.test", other.value) }
		},
		"wrong origin": func(c challenge) func([]byte) []byte {
			return func([]byte) []byte {
				evil := *dev
				evil.Origin = "https://evil.test"
				return evil.Assert(id, nil, "portal.test", c.value)
			}
		},
		"wrong relying party": func(c challenge) func([]byte) []byte {
			return func([]byte) []byte { return dev.Assert(id, nil, "evil.test", c.value) }
		},
		"wrong key": func(c challenge) func([]byte) []byte {
			return func([]byte) []byte { return dev.Assert(id, softauthn.NewKey(), "portal.test", c.value) }
		},
		"no user verification": func(c challenge) func([]byte) []byte {
			return func([]byte) []byte {
				weak := *dev
				weak.Flags = softauthn.FlagUP | softauthn.FlagBE | softauthn.FlagBS
				return weak.Assert(id, nil, "portal.test", c.value)
			}
		},
		"no user presence": func(c challenge) func([]byte) []byte {
			return func([]byte) []byte {
				weak := *dev
				weak.Flags = softauthn.FlagUV | softauthn.FlagBE | softauthn.FlagBS
				return weak.Assert(id, nil, "portal.test", c.value)
			}
		},
		"another subject's credential": func(c challenge) func([]byte) []byte {
			return func([]byte) []byte { return bobDev.Assert(bobDev.CredentialIDs()[0], nil, "portal.test", c.value) }
		},
		"garbage": func(_ challenge) func([]byte) []byte { return func([]byte) []byte { return []byte(`{"id":"x"}`) } },
	}
	for name, forge := range forgeries {
		c := w.challenge("/t1", "alice", `{"n":1}`)
		st, out := w.approve(c, "alice", IDPasskey, dev, forge(c))
		if st == 200 || out["retry_token"] != nil {
			t.Errorf("%s: accepted (%d %v)", name, st, out)
		}
	}
	if w.ran != 0 {
		t.Fatal("something ran")
	}
}

func TestACounterThatGoesBackwardsIsRefused(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.NoCoolDown = true })
	w.login("alice")
	dev := passkeyDevice()
	dev.Counter = 10
	w.enrol("alice", ModePasskey, dev)
	c := w.challenge("/t1", "alice", `1`)
	if st, _ := w.approve(c, "alice", IDPasskey, dev, nil); st != 200 {
		t.Fatal("first use")
	}
	dev.Counter = 3 // a clone that is behind
	c = w.challenge("/t1", "alice", `1`)
	if st, out := w.approve(c, "alice", IDPasskey, dev, nil); st == 200 {
		t.Fatalf("a cloned authenticator was accepted: %v", out)
	}
}

func TestOnlyAnAttestedHardwareKeyReachesTheVerifiedTier(t *testing.T) {
	vendor, stranger := softauthn.NewVendor("Good Keys"), softauthn.NewVendor("Unknown Keys")
	good := softauthn.NewDevice(origin, softauthn.FlagUP, vendor)
	hk := func(c *Config) {
		c.NoCoolDown = true
		c.HardwareKeys = &HardwareKeys{Roots: vendor.Pool(), AAGUIDs: []string{uuidOf(good.AAGUID)}}
	}
	w := newWorld(t, hk)
	w.login("alice")

	rejected := map[string]*softauthn.Device{
		"no attestation":               softauthn.NewDevice(origin, softauthn.FlagUP, nil),
		"attested by an unknown maker": softauthn.NewDevice(origin, softauthn.FlagUP, stranger),
		"model not on the allow-list":  softauthn.NewDevice(origin, softauthn.FlagUP, vendor),
	}
	syncable := softauthn.NewDevice(origin, softauthn.FlagUP|softauthn.FlagBE, vendor)
	syncable.AAGUID = good.AAGUID
	for name, dev := range rejected {
		if st, out := w.enrol("alice", ModeKey, dev); st == 200 {
			t.Errorf("%s: enrolled as a hardware key (%v)", name, out)
		}
	}
	// A passkey cannot be used on the verified route, whatever is sent.
	pk := passkeyDevice()
	if st, _ := w.enrol("alice", ModePasskey, pk); st != 200 {
		t.Fatal("passkey enrol")
	}
	c := w.challenge("/t2", "alice", `1`)
	if st, out := w.approve(c, "alice", IDSecurityKey, pk, nil); st == 200 || codeOf(out) != "not_enrolled" {
		t.Fatalf("security-key mode started without a key: %d %v", st, out)
	}

	if st, out := w.enrol("alice", ModeKey, good); st != 200 || out["attested"] != true {
		t.Fatalf("good key: %d %v", st, out)
	}
	c = w.challenge("/t2", "alice", `1`)
	// With a key enrolled, an assertion from the passkey is still not accepted in this mode.
	if st, out := w.approve(c, "alice", IDSecurityKey, good, func([]byte) []byte {
		return pk.Assert(pk.CredentialIDs()[0], nil, "portal.test", c.value)
	}); st == 200 {
		t.Fatalf("a passkey satisfied the hardware-key tier: %v", out)
	}
	st, out := w.approve(c, "alice", IDSecurityKey, good, nil)
	if st != 200 {
		t.Fatalf("hardware key approval: %d %v", st, out)
	}
	if st, _ := w.call("POST", "/t2", "alice", `1`, gate.HeaderApproval, out["retry_token"].(string)); st != 200 || w.ran != 1 {
		t.Fatalf("retry: %d", st)
	}
	if !strings.Contains(w.events.String(), `"tier":2`) {
		t.Fatal("no tier 2 release in the audit stream")
	}
	// The passkey mode is not even offered for /t2, and cannot be started for it.
	c = w.challenge("/t2", "alice", `1`)
	if st, out := w.approve(c, "alice", IDPasskey, pk, nil); codeOf(out) != "tier_too_low" {
		t.Fatalf("passkey mode on a tier 2 route: %d %v", st, out)
	}
	_ = syncable
}

func TestASyncableCredentialIsNotAHardwareKey(t *testing.T) {
	vendor := softauthn.NewVendor("Good Keys")
	dev := softauthn.NewDevice(origin, softauthn.FlagUP|softauthn.FlagBE, vendor)
	w := newWorld(t, func(c *Config) {
		c.HardwareKeys = &HardwareKeys{Roots: vendor.Pool(), AAGUIDs: []string{uuidOf(dev.AAGUID)}}
	})
	w.login("alice")
	if st, out := w.enrol("alice", ModeKey, dev); st == 200 {
		t.Fatalf("a backup-eligible credential was enrolled as a hardware key: %v", out)
	}
}

func uuidOf(a [16]byte) string {
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i, c := range a {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			b.WriteByte('-')
		}
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

func TestHardwareKeysNeedRootsAndModels(t *testing.T) {
	for _, hk := range []*HardwareKeys{{}, {AAGUIDs: []string{"2fc0579f-8113-47ea-b116-bb5a8db9202a"}}, {Roots: softauthn.NewVendor("x").Pool()},
		{Roots: softauthn.NewVendor("x").Pool(), AAGUIDs: []string{"00000000-0000-0000-0000-000000000000"}}} {
		if _, err := New(Config{RPID: "portal.test", Origins: []string{origin}, HardwareKeys: hk}); err == nil {
			t.Errorf("half-configured hardware keys were accepted: %+v", hk)
		}
	}
}

// phoneCall is a request from the phone: no session header unless asked.
func (w *world) phoneCall(path string, body any, user string) (int, map[string]any) {
	return w.call("POST", "/.wetsign/x/builtin/"+path, user, body)
}

func fragment(t *testing.T, link string) []string {
	t.Helper()
	_, frag, ok := strings.Cut(link, "#")
	if !ok || !strings.HasPrefix(link, origin+"/.wetsign/x/builtin/phone#") {
		t.Fatalf("phone link: %s", link)
	}
	return strings.Split(frag, ".")
}

func (w *world) enrolPhone(user string, dev *softauthn.Device) {
	w.t.Helper()
	st, begin := w.call("POST", "/.wetsign/x/builtin/phone/enrol/begin", user, map[string]string{"label": "my phone"})
	if st != 200 || !strings.HasPrefix(begin["qr_svg"].(string), "<svg") {
		w.t.Fatalf("phone enrol begin: %d %v", st, begin)
	}
	f := fragment(w.t, begin["url"].(string))
	if st, _ := w.phoneCall("phone/enrol/options", map[string]string{"token": "wrong"}, ""); st == 200 {
		w.t.Fatal("phone enrolment with a wrong token")
	}
	st, o := w.phoneCall("phone/enrol/options", map[string]string{"token": f[1]}, "")
	if st != 200 {
		w.t.Fatalf("phone enrol options: %d %v", st, o)
	}
	opts, _ := json.Marshal(o["options"])
	cred, _ := dev.Create(opts)
	if st, out := w.phoneCall("phone/enrol/finish", map[string]any{"token": f[1], "credential": json.RawMessage(cred)}, ""); st != 200 {
		w.t.Fatalf("phone enrol finish: %d %v", st, out)
	}
	if st, _ := w.phoneCall("phone/enrol/finish", map[string]any{"token": f[1], "credential": json.RawMessage(cred)}, ""); st == 200 {
		w.t.Fatal("a phone enrolment code was used twice")
	}
}

func TestPhoneApproval(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.NoCoolDown = true })
	w.login("alice")
	phone, desktop := passkeyDevice(), passkeyDevice()
	w.enrol("alice", ModePasskey, desktop)

	// Not enrolled: no QR code is shown.
	c := w.challenge("/t3", "alice", `{"form":"GSTR-3B"}`)
	if st, out := w.call("POST", "/.wetsign/approvals/"+c.id+"/start", "alice", map[string]string{"approver": IDPhone}); codeOf(out) != "not_enrolled" {
		t.Fatalf("phone start without a phone: %d %v", st, out)
	}
	w.enrolPhone("alice", phone)

	c = w.challenge("/t3", "alice", `{"form":"GSTR-3B"}`)
	st, start := w.call("POST", "/.wetsign/approvals/"+c.id+"/start", "alice", map[string]string{"approver": IDPhone})
	if st != 200 {
		t.Fatalf("phone start: %d %v", st, start)
	}
	client := start["client"].(map[string]any)
	f := fragment(t, client["url"].(string))
	if f[0] != "a" || f[1] != c.id {
		t.Fatalf("fragment: %v", f)
	}
	token := f[2]

	// A wrong token sees nothing and approves nothing.
	if st, _ := w.phoneCall("phone/view", map[string]string{"approval": c.id, "token": "nope"}, ""); st == 200 {
		t.Fatal("the action was shown for a wrong token")
	}
	st, view := w.phoneCall("phone/view", map[string]string{"approval": c.id, "token": token}, "")
	if st != 200 || view["summary"].(map[string]any)["message"] != `Submit filing {"form":"GSTR-3B"}` {
		t.Fatalf("phone view: %d %v", st, view)
	}
	opts, _ := json.Marshal(view["options"])

	// The desktop's own passkey does not count as the phone.
	bad := desktop.Assert(desktop.CredentialIDs()[0], nil, "portal.test", c.value)
	if st, _ := w.phoneCall("phone/complete", map[string]any{"approval": c.id, "token": token, "credential": json.RawMessage(bad)}, ""); st == 200 {
		t.Fatal("a desktop passkey approved on the phone page")
	}
	// Nor can the desktop session complete the phone approver through the ordinary endpoint without the token.
	good, _ := phone.Get(opts)
	if st, out := w.call("POST", "/.wetsign/approvals/"+c.id+"/complete", "alice", map[string]any{"approver": IDPhone, "response": map[string]any{"credential": json.RawMessage(good)}}); st == 200 {
		t.Fatalf("phone approver completed without the phone token: %v", out)
	}
	good, _ = phone.Get(opts)
	st, done := w.phoneCall("phone/complete", map[string]any{"approval": c.id, "token": token, "credential": json.RawMessage(good)}, "")
	if st != 200 || done["state"] != "approved" || done["retry_token"] != nil {
		t.Fatalf("phone complete: %d %v", st, done)
	}
	// The desktop session, and only it, collects the retry token.
	_, status := w.call("GET", "/.wetsign/approvals/"+c.id, "alice", nil)
	tok, _ := status["retry_token"].(string)
	if status["state"] != "approved" || tok == "" {
		t.Fatalf("status: %v", status)
	}
	if st, _ := w.call("POST", "/t3", "alice", `{"form":"GSTR-3B"}`, gate.HeaderApproval, tok); st != 200 || w.ran != 1 {
		t.Fatalf("retry: %d", st)
	}
	ev := w.events.String()
	if !strings.Contains(ev, `"tier":3`) {
		t.Fatal("no tier 3 release")
	}
	// The receipt says separation and display are asserted, not verified.
	var rcpt string
	for _, line := range strings.Split(strings.TrimSpace(ev), "\n") {
		var e audit.Event
		_ = json.Unmarshal([]byte(line), &e)
		if e.Event == audit.Released {
			rcpt = e.Receipt
		}
	}
	keys, _ := w.g.Keys(context.Background())
	r, err := receipt.Verify(rcpt, keys)
	if err != nil {
		t.Fatal(err)
	}
	var grade gate.Grade
	_ = json.Unmarshal(r.Approval.Grade, &grade)
	var evd Evidence
	_ = json.Unmarshal(r.Approval.Evidence, &evd)
	if grade.Separation != gate.Asserted || grade.Display != gate.Asserted || evd.SameBrowserSession == nil || *evd.SameBrowserSession {
		t.Fatalf("phone grade: %+v evidence: %+v", grade, evd)
	}
}

func TestPhoneRefusalAndSignedInBrowser(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.NoCoolDown = true; c.RefusePhoneInSignedInBrowser = true })
	w.login("alice")
	phone := passkeyDevice()
	w.enrolPhone("alice", phone)
	c := w.challenge("/t3", "alice", `1`)
	_, start := w.call("POST", "/.wetsign/approvals/"+c.id+"/start", "alice", map[string]string{"approver": IDPhone})
	token := fragment(t, start["client"].(map[string]any)["url"].(string))[2]
	// The browser that carries the site's session is the desktop.
	if st, out := w.phoneCall("phone/view", map[string]string{"approval": c.id, "token": token}, "alice"); st != 403 || codeOf(out) != "not_a_phone" {
		t.Fatalf("phone page in the signed-in browser: %d %v", st, out)
	}
	if st, out := w.phoneCall("phone/complete", map[string]any{"approval": c.id, "token": token, "deny": true}, ""); st != 200 || out["state"] != "denied" {
		t.Fatalf("deny: %d %v", st, out)
	}
	_, status := w.call("GET", "/.wetsign/approvals/"+c.id, "alice", nil)
	if status["state"] != "denied" || status["retry_token"] != nil {
		t.Fatalf("after a refusal on the phone: %v", status)
	}
}

func TestFileCredentialsSurviveAReopen(t *testing.T) {
	path := t.TempDir() + "/creds.json"
	s, err := OpenFileCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	c := Credential{Subject: "alice", Mode: ModePasskey}
	c.Data.ID = []byte{1, 2, 3}
	if err := s.Add(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(context.Background(), c); err == nil {
		t.Fatal("a duplicate credential ID was stored")
	}
	s2, err := OpenFileCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := s2.List(context.Background(), "alice")
	if len(got) != 1 || !bytes.Equal(got[0].Data.ID, []byte{1, 2, 3}) {
		t.Fatalf("%+v", got)
	}
}

// The signed-in page can post anything to the gate's complete endpoint. It must not be able to stand in for the
// phone page, even holding the phone token and a valid assertion from a phone credential.
func TestThePhoneApproverIsCompletedOnThePhonePageOnly(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.NoCoolDown = true; c.RefusePhoneInSignedInBrowser = true })
	w.login("alice")
	phone := passkeyDevice()
	w.enrolPhone("alice", phone)
	c := w.challenge("/t3", "alice", `1`)
	_, start := w.call("POST", "/.wetsign/approvals/"+c.id+"/start", "alice", map[string]string{"approver": IDPhone})
	token := fragment(t, start["client"].(map[string]any)["url"].(string))[2]
	assertion := phone.Assert(phone.CredentialIDs()[0], nil, "portal.test", c.value)
	for _, proof := range []string{"", strings.Repeat("0", 64)} {
		st, out := w.call("POST", "/.wetsign/approvals/"+c.id+"/complete", "alice", map[string]any{"approver": IDPhone,
			"response": map[string]any{"token": token, "credential": json.RawMessage(assertion), "signed_in": false, "proof": proof}})
		if st == 200 || out["retry_token"] != nil {
			t.Fatalf("the desktop completed the phone approver (proof %q): %v", proof, out)
		}
	}
	if w.ran != 0 {
		t.Fatal("ran")
	}
}

func TestEnrolmentsAreFinishedAtTheirOwnEndpoint(t *testing.T) {
	w := newWorld(t, nil)
	w.login("alice")
	dev := passkeyDevice()
	_, begin := w.call("POST", "/.wetsign/x/builtin/credentials/begin", "alice", map[string]string{"mode": ModePasskey})
	opts, _ := json.Marshal(begin["options"])
	cred, _ := dev.Create(opts)
	// A desktop enrolment sent to the unauthenticated phone endpoint, from another origin, after the sign-in went stale.
	w.advance(4 * time.Minute)
	if st, out := w.call("POST", "/.wetsign/x/builtin/phone/enrol/finish", "", map[string]any{"token": begin["session"], "credential": json.RawMessage(cred)}, "Origin", "https://evil.example"); st == 200 {
		t.Fatalf("a desktop enrolment was finished at the phone endpoint: %v", out)
	}
	// It was not used up by that attempt.
	w.login("alice")
	if st, out := w.call("POST", "/.wetsign/x/builtin/credentials/finish", "alice", map[string]any{"session": begin["session"], "credential": json.RawMessage(cred)}); st != 200 {
		t.Fatalf("the proper endpoint: %d %v", st, out)
	}
	// And a phone enrolment cannot be finished from the desktop endpoint.
	_, pb := w.call("POST", "/.wetsign/x/builtin/phone/enrol/begin", "alice", map[string]string{"label": "p"})
	tok := fragment(t, pb["url"].(string))[1]
	_, o := w.phoneCall("phone/enrol/options", map[string]string{"token": tok}, "")
	popts, _ := json.Marshal(o["options"])
	pcred, _ := passkeyDevice().Create(popts)
	if st, _ := w.call("POST", "/.wetsign/x/builtin/credentials/finish", "alice", map[string]any{"session": tok, "credential": json.RawMessage(pcred)}); st == 200 {
		t.Fatal("a phone credential was created from the desktop endpoint")
	}
}
