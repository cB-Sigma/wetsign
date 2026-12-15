package byo

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/httpsig"
)

// fakeService is an approver service that verifies the gate's signature on every request and answers as a test
// tells it to.
type fakeService struct {
	t       *testing.T
	srv     *httptest.Server
	gateKey *httpsig.Key
	signer  ed25519.PrivateKey
	mu      sync.Mutex
	caps    string
	created map[string]CreateRequest
	deleted []string
	badSigs int
	// Answer settings.
	status   string
	echo     func(c string) string // changes the echoed challenge
	sign     string                // "valid", "none", "bad"
	approver string
	evidence string
	httpCode int
	raw      string
	retID    string
}

func newService(t *testing.T, gateKey *httpsig.Key) *fakeService {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakeService{t: t, gateKey: gateKey, signer: priv, created: map[string]CreateRequest{}, status: "approved", sign: "valid",
		caps: `{"name":"Citizen app","shows_action":true,"separate_device":true,"max_tier":3}`}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeService) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	req := []string{"@method", "@authority", "@path", "@query"}
	if len(body) > 0 {
		req = append(req, "content-digest", "content-type")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := httpsig.Verify(r, body, httpsig.VerifyOptions{Key: f.gateKey.Lookup(), Required: req, Tag: Tag}); err != nil {
		f.badSigs++
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if f.httpCode != 0 && r.URL.Path != "/capabilities" {
		w.WriteHeader(f.httpCode)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == "GET" && r.URL.Path == "/capabilities":
		_, _ = io.WriteString(w, f.caps)
	case r.Method == "POST" && r.URL.Path == "/approvals":
		var in CreateRequest
		if err := json.Unmarshal(body, &in); err != nil || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(400)
			return
		}
		id := "svc-" + in.ID
		if f.retID != "" {
			id = f.retID
		}
		f.created[id] = in
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "display": map[string]any{"message": "Open the citizen app", "code": "42"}})
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/approvals/"):
		in, ok := f.created[strings.TrimPrefix(r.URL.Path, "/approvals/")]
		if !ok {
			w.WriteHeader(404)
			return
		}
		if f.raw != "" {
			_, _ = io.WriteString(w, f.raw)
			return
		}
		c := in.Challenge
		if f.echo != nil {
			c = f.echo(c)
		}
		out := map[string]any{"status": f.status, "challenge": c}
		if f.approver != "" {
			out["approver_subject"] = f.approver
		}
		if f.evidence != "" {
			out["evidence"] = json.RawMessage(f.evidence)
		}
		raw, _ := b64.DecodeString(c)
		switch f.sign {
		case "valid":
			out["signature"] = b64.EncodeToString(ed25519.Sign(f.signer, append([]byte(SignatureContext), raw...)))
		case "bad":
			out["signature"] = b64.EncodeToString(ed25519.Sign(f.signer, raw)) // no context prefix
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/approvals/"):
		f.deleted = append(f.deleted, strings.TrimPrefix(r.URL.Path, "/approvals/"))
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(404)
	}
}

func (f *fakeService) set(fn func(f *fakeService)) { f.mu.Lock(); fn(f); f.mu.Unlock() }

func gateKey(t *testing.T) *httpsig.Key {
	k, err := httpsig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func session() *gate.Session {
	ch := make([]byte, 32)
	_, _ = rand.Read(ch)
	return &gate.Session{ApprovalID: "ap1", Challenge: ch, ActionDigest: make([]byte, 32), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(3 * time.Minute),
		Required: gate.Requirement{Tier: gate.TierPresence},
		Action:   gate.Action{Subject: "alice", Host: "portal.test", Summary: gate.Summary{Verb: "Approve grant", Risk: "submit", Site: "Portal", Fields: []gate.Field{{Label: "Amount", Value: "5,000"}}}}}
}

func setup(t *testing.T, mut func(c *Config, f *fakeService)) (*Approver, *fakeService) {
	t.Helper()
	k := gateKey(t)
	f := newService(t, k)
	cfg := Config{BaseURL: f.srv.URL, Tier: gate.TierPresenceDisplay, Key: k}
	if mut != nil {
		mut(&cfg, f)
	}
	a, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a, f
}

func approve(t *testing.T, a *Approver) (gate.Outcome, error, *gate.Session) {
	t.Helper()
	s := session()
	if _, err := a.Start(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	out, err := a.Poll(context.Background(), s)
	return out, err, s
}

func TestHappyPathAsserted(t *testing.T) {
	a, f := setup(t, nil)
	s := session()
	client, err := a.Start(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if c := client.(map[string]any); c["message"] != "Open the citizen app" || c["code"] != "42" {
		t.Fatalf("client: %v", c)
	}
	in := f.created["svc-ap1"]
	if in.Challenge != b64.EncodeToString(s.Challenge) || in.Subject != "alice" || in.RequiredTier != 2 || in.Summary.Fields[0].Value != "5,000" || in.Requester.Host != "portal.test" {
		t.Fatalf("create request: %+v", in)
	}
	out, err := a.Poll(context.Background(), s)
	want := gate.Grade{Tier: 3, Binding: gate.Asserted, Separation: gate.Asserted, Display: gate.Asserted}
	if err != nil || out.Status != gate.StatusApproved || string(out.Challenge) != string(s.Challenge) || out.Grade != want {
		t.Fatalf("poll: %+v %v", out, err)
	}
	if !strings.Contains(string(out.Evidence), `"declared":{"name":"Citizen app"`) {
		t.Fatalf("evidence: %s", out.Evidence)
	}
	a.Cancel(context.Background(), s)
	if len(f.deleted) != 1 || f.deleted[0] != "svc-ap1" {
		t.Fatalf("cancel: %v", f.deleted)
	}
}

func TestHappyPathVerified(t *testing.T) {
	a, _ := setup(t, func(c *Config, f *fakeService) { c.VerifyKey = f.signer.Public().(ed25519.PublicKey) })
	if a.Info().Max.Binding != gate.Verified {
		t.Fatal("binding not verified")
	}
	out, err, _ := approve(t, a)
	if err != nil || out.Grade.Binding != gate.Verified || !strings.Contains(string(out.Evidence), `"signature"`) {
		t.Fatalf("poll: %+v %v", out, err)
	}
}

func TestFailures(t *testing.T) {
	cases := []struct {
		name string
		mut  func(c *Config, f *fakeService)
	}{
		{"different challenge", func(_ *Config, f *fakeService) {
			f.echo = func(string) string { return b64.EncodeToString(make([]byte, 32)) }
		}},
		{"missing challenge", func(_ *Config, f *fakeService) { f.echo = func(string) string { return "" } }},
		{"unknown status", func(_ *Config, f *fakeService) { f.status = "approved-ish" }},
		{"http error", nil},
		{"malformed body", func(_ *Config, f *fakeService) { f.raw = `{"status":` }},
		{"missing signature", func(c *Config, f *fakeService) {
			c.VerifyKey = f.signer.Public().(ed25519.PublicKey)
			f.sign = "none"
		}},
		{"bad signature", func(c *Config, f *fakeService) {
			c.VerifyKey = f.signer.Public().(ed25519.PublicKey)
			f.sign = "bad"
		}},
		{"signature by another key", func(c *Config, _ *fakeService) {
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			c.VerifyKey = pub
		}},
		{"same approver", func(c *Config, f *fakeService) { c.RequireDifferentApprover, f.approver = true, "alice" }},
		{"no approver subject", func(c *Config, _ *fakeService) { c.RequireDifferentApprover = true }},
		{"evidence not an object", func(_ *Config, f *fakeService) { f.evidence = `"text"` }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, f := setup(t, tc.mut)
			s := session()
			if _, err := a.Start(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			if tc.name == "http error" {
				f.set(func(f *fakeService) { f.httpCode = 500 })
			}
			out, err := a.Poll(context.Background(), s)
			if err == nil || out.Status == gate.StatusApproved {
				t.Fatalf("accepted: %+v", out)
			}
		})
	}
	// A different approver passes.
	a, _ := setup(t, func(c *Config, f *fakeService) { c.RequireDifferentApprover, f.approver = true, "bob" })
	if out, err, _ := approve(t, a); err != nil || out.Status != gate.StatusApproved || !strings.Contains(string(out.Evidence), `"approver_subject":"bob"`) {
		t.Fatalf("different approver: %+v %v", out, err)
	}
}

func TestDeniedAndExpired(t *testing.T) {
	for _, st := range []string{"denied", "expired"} {
		a, _ := setup(t, func(_ *Config, f *fakeService) { f.status = st })
		if out, err, _ := approve(t, a); err != nil || out.Status != gate.StatusDenied {
			t.Fatalf("%s: %+v %v", st, out, err)
		}
	}
	a, _ := setup(t, func(_ *Config, f *fakeService) { f.status = "pending" })
	if out, err, _ := approve(t, a); err != nil || out.Status != gate.StatusPending {
		t.Fatalf("pending: %+v %v", out, err)
	}
}

func TestStartFailures(t *testing.T) {
	// Unreachable at construction: constructed, but every Start fails.
	k := gateKey(t)
	a, err := New(context.Background(), Config{BaseURL: "http://127.0.0.1:1", Tier: 1, Key: k, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Start(context.Background(), session()); err == nil {
		t.Fatal("started without capabilities")
	}
	if ok, _ := a.Usable(context.Background(), "alice"); ok {
		t.Fatal("usable without capabilities")
	}
	// A service that does not know the gate's key refuses every request.
	other := gateKey(t)
	f := newService(t, other)
	a, _ = New(context.Background(), Config{BaseURL: f.srv.URL, Tier: 1, Key: k})
	if _, err := a.Start(context.Background(), session()); err == nil || f.badSigs == 0 {
		t.Fatalf("unsigned start accepted: %v %d", err, f.badSigs)
	}
	// Unusable approval ID and non-201 answers.
	a2, f2 := setup(t, nil)
	f2.set(func(f *fakeService) { f.retID = "../x" })
	if _, err := a2.Start(context.Background(), session()); err == nil {
		t.Fatal("unsafe ID accepted")
	}
	f2.set(func(f *fakeService) { f.retID, f.httpCode = "", 500 })
	if _, err := a2.Start(context.Background(), session()); err == nil {
		t.Fatal("HTTP 500 accepted")
	}
}

func TestConfig(t *testing.T) {
	k := gateKey(t)
	for i, c := range []Config{
		{BaseURL: "http://approver.example", Tier: 1, Key: k},
		{BaseURL: "https://approver.example", Tier: 0, Key: k},
		{BaseURL: "https://approver.example", Tier: 4, Key: k},
		{BaseURL: "https://approver.example", Tier: 1},
		{BaseURL: "https://approver.example", Tier: 1, Key: k, VerifyKey: []byte{1, 2}},
	} {
		c.Timeout = 100 * time.Millisecond
		if _, err := New(context.Background(), c); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}

func TestDeclaredCapabilitiesNeverRaise(t *testing.T) {
	// The service claims tier 3; the operator configured tier 1.
	a, _ := setup(t, func(c *Config, _ *fakeService) { c.Tier = gate.TierFriction })
	if m := a.Info().Max; m.Tier != 1 || m.Separation != gate.AssuranceNone || m.Display != gate.AssuranceNone {
		t.Fatalf("max: %+v", m)
	}
	if out, err, _ := approve(t, a); err != nil || out.Grade.Tier != 1 {
		t.Fatalf("grade: %+v %v", out, err)
	}
	// The service declares less than configured: the approval is graded down.
	a, _ = setup(t, func(_ *Config, f *fakeService) {
		f.caps = `{"name":"Desk app","shows_action":false,"separate_device":false}`
	})
	if out, err, _ := approve(t, a); err != nil || out.Grade.Tier != 1 || out.Grade.Separation != gate.AssuranceNone {
		t.Fatalf("grade: %+v %v", out, err)
	}
	a, _ = setup(t, func(_ *Config, f *fakeService) {
		f.caps = `{"name":"x","shows_action":true,"separate_device":true,"max_tier":2}`
	})
	if out, _, _ := approve(t, a); out.Grade.Tier != 2 {
		t.Fatalf("grade: %+v", out.Grade)
	}
}

func TestThroughGate(t *testing.T) {
	a, f := setup(t, func(_ *Config, f *fakeService) { f.status = "pending" })
	g, err := gate.New(gate.Config{Site: "Portal", Approvers: []gate.Approver{a}, Audit: audit.Discard, Origins: []string{"https://portal.test"},
		Identity: func(r *http.Request) (gate.Identity, error) {
			if u := r.Header.Get("X-User"); u != "" {
				return gate.Identity{Subject: u}, nil
			}
			return gate.Identity{}, errors.New("anonymous")
		}})
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	mux := http.NewServeMux()
	mux.Handle(g.Prefix(), g.Handler())
	mux.Handle("POST /grant", g.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierPresenceDisplay},
		Summarize: func(*http.Request, []byte) (gate.Summary, error) {
			return gate.Summary{Verb: "Approve grant", Risk: "submit"}, nil
		}})(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran++ })))
	do := func(user, method, path, body string, hdr ...string) (int, map[string]any) {
		r := httptest.NewRequest(method, "https://portal.test"+path, strings.NewReader(body))
		r.Header.Set("X-User", user)
		r.Header.Set("Origin", "https://portal.test")
		r.Header.Set("Content-Type", "application/json")
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	_, ch := do("alice", "POST", "/grant", "{}")
	id := ch["wetsign"].(map[string]any)["approval"].(map[string]any)["id"].(string)
	if st, out := do("alice", "POST", "/.wetsign/approvals/"+id+"/start", `{"approver":"byo"}`); st != 200 {
		t.Fatalf("start: %d %v", st, out)
	}
	for range 3 {
		if _, out := do("alice", "GET", "/.wetsign/approvals/"+id, ""); out["retry_token"] != nil || out["state"] != "pending" {
			t.Fatalf("token before approval: %v", out)
		}
	}
	f.set(func(f *fakeService) { f.status = "approved" })
	if st, _ := do("mallory", "GET", "/.wetsign/approvals/"+id, ""); st == 200 {
		t.Fatal("another user sees the approval")
	}
	_, out := do("alice", "GET", "/.wetsign/approvals/"+id, "")
	tok, _ := out["retry_token"].(string)
	if tok == "" || out["state"] != "approved" {
		t.Fatalf("status: %v", out)
	}
	if st, _ := do("alice", "POST", "/grant", "{}", gate.HeaderApproval, tok); st != 200 || ran != 1 {
		t.Fatalf("release: %d ran=%d", st, ran)
	}
}
