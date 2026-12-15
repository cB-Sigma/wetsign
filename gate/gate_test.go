package gate

import (
	"bytes"
	"context"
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
	"github.com/cB-Sigma/wetsign/receipt"
)

// fakeApprover approves whatever challenge the test tells it to echo.
type fakeApprover struct {
	id      string
	max     Grade
	claim   Grade // what it claims on approval; zero means max
	echo    func(s *Session) []byte
	status  Status
	err     error
	polled  bool
	started int
}

func (f *fakeApprover) Info() ApproverInfo {
	return ApproverInfo{ID: f.id, Kind: "fake", Label: f.id, Max: f.max}
}
func (f *fakeApprover) Usable(context.Context, string) (bool, error) { return true, nil }
func (f *fakeApprover) Start(_ context.Context, s *Session) (any, error) {
	f.started++
	s.State = json.RawMessage(`{"n":1}`)
	return map[string]string{"go": "ahead"}, nil
}
func (f *fakeApprover) outcome(s *Session) (Outcome, error) {
	if f.err != nil {
		return Outcome{}, f.err
	}
	st := f.status
	if st == "" {
		st = StatusApproved
	}
	ch := s.Challenge
	if f.echo != nil {
		ch = f.echo(s)
	}
	g := f.claim
	if g.Tier == 0 {
		g = f.max
	}
	return Outcome{Status: st, Challenge: ch, Grade: g, Evidence: json.RawMessage(`{"fake":true}`)}, nil
}
func (f *fakeApprover) Complete(_ context.Context, s *Session, _ json.RawMessage) (Outcome, error) {
	if f.polled {
		return Outcome{}, ErrUnsupported
	}
	return f.outcome(s)
}
func (f *fakeApprover) Poll(_ context.Context, s *Session) (Outcome, error) {
	if !f.polled {
		return Outcome{}, ErrUnsupported
	}
	return f.outcome(s)
}
func (f *fakeApprover) Cancel(context.Context, *Session) {}

var (
	friction = Grade{Tier: TierFriction, Binding: Verified, Separation: AssuranceNone, Display: AssuranceNone}
	hardKey  = Grade{Tier: TierPresence, Binding: Verified, Separation: Verified, Display: AssuranceNone}
	phone    = Grade{Tier: TierPresenceDisplay, Binding: Verified, Separation: Asserted, Display: Asserted}
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type harness struct {
	t      *testing.T
	g      *Gate
	srv    http.Handler
	clk    *clock
	events *bytes.Buffer
	ran    []string // bodies the handler executed
	mu     sync.Mutex
}

func subjectHeader(r *http.Request) (Identity, error) {
	s := r.Header.Get("X-User")
	if s == "" {
		return Identity{}, errors.New("anonymous")
	}
	return Identity{Subject: s, AuthTime: time.Now()}, nil
}

func summarize(r *http.Request, body []byte) (Summary, error) {
	return Summary{Message: "Pay " + string(body), Risk: "payment", Fields: []Field{{Label: "Path", Value: r.URL.Path}}}, nil
}

func newHarness(t *testing.T, mut func(*Config), approvers ...Approver) *harness {
	t.Helper()
	h := &harness{t: t, clk: &clock{t: time.Unix(1_800_000_000, 0)}, events: &bytes.Buffer{}}
	cfg := Config{Site: "Test portal", Identity: subjectHeader, Approvers: approvers, Audit: audit.JSONLines(h.events), Now: h.clk.now}
	if mut != nil {
		mut(&cfg)
	}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.g = g
	mux := http.NewServeMux()
	mux.Handle(g.Prefix(), g.Handler())
	route := func(req Requirement) http.Handler {
		return g.Guard(Route{Require: req, Summarize: summarize})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			h.mu.Lock()
			h.ran = append(h.ran, r.Method+" "+r.URL.RequestURI()+" "+string(b))
			h.mu.Unlock()
			if Released(r.Context()) == nil {
				t.Error("handler ran without a release in its context")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "done")
		}))
	}
	mux.Handle("POST /pay", route(Requirement{Tier: TierFriction}))
	mux.Handle("POST /sign", route(Requirement{Tier: TierPresence, VerifiedSeparation: true}))
	mux.Handle("POST /file", route(Requirement{Tier: TierPresenceDisplay}))
	h.srv = mux
	return h
}

func (h *harness) do(method, path, user, body string, hdr ...string) *httptest.ResponseRecorder {
	h.t.Helper()
	r := httptest.NewRequest(method, "http://portal.test"+path, strings.NewReader(body))
	if user != "" {
		r.Header.Set("X-User", user)
	}
	if method != http.MethodGet {
		r.Header.Set("Origin", "http://portal.test")
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, r)
	return w
}

type challengeBody struct {
	Type    string `json:"type"`
	Wetsign struct {
		Code     string       `json:"code"`
		Approval approvalView `json:"approval"`
	} `json:"wetsign"`
}

func (h *harness) challenge(path, user, body string) approvalView {
	h.t.Helper()
	w := h.do("POST", path, user, body)
	if w.Code != http.StatusUnauthorized {
		h.t.Fatalf("challenge: status %d, body %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="insufficient_user_authentication"`) ||
		!strings.Contains(w.Header().Get("WWW-Authenticate"), "wetsign_approval=") {
		h.t.Fatalf("challenge header: %q", w.Header().Get("WWW-Authenticate"))
	}
	var cb challengeBody
	if err := json.Unmarshal(w.Body.Bytes(), &cb); err != nil || cb.Type != ProblemApprovalRequired {
		h.t.Fatalf("challenge body: %s", w.Body)
	}
	return cb.Wetsign.Approval
}

func code(w *httptest.ResponseRecorder) string {
	var cb challengeBody
	_ = json.Unmarshal(w.Body.Bytes(), &cb)
	return cb.Wetsign.Code
}

// approve runs start and complete and returns the retry token.
func (h *harness) approve(id, user, approver string) string {
	h.t.Helper()
	if w := h.do("POST", "/.wetsign/approvals/"+id+"/start", user, `{"approver":"`+approver+`"}`); w.Code != 200 {
		h.t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	w := h.do("POST", "/.wetsign/approvals/"+id+"/complete", user, `{"approver":"`+approver+`","response":{}}`)
	if w.Code != 200 {
		h.t.Fatalf("complete: %d %s", w.Code, w.Body)
	}
	var out struct {
		State string `json:"state"`
		Token string `json:"retry_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.State != "approved" || out.Token == "" {
		h.t.Fatalf("complete: %s", w.Body)
	}
	return out.Token
}

func TestApprovedActionRunsOnceFromTheStoredCopy(t *testing.T) {
	h := newHarness(t, nil, &fakeApprover{id: "pk", max: friction})
	a := h.challenge("/pay?x=1", "alice", `{"amount":5000}`)
	if a.Summary.Message != `Pay {"amount":5000}` || a.Summary.Site != "Test portal" || len(a.Approvers) != 1 {
		t.Fatalf("view: %+v", a)
	}
	if len(h.ran) != 0 {
		t.Fatal("handler ran before approval")
	}
	tok := h.approve(a.ID, "alice", "pk")
	w := h.do("POST", "/pay?x=1", "alice", `{"amount":5000}`, HeaderApproval, tok)
	if w.Code != 200 || w.Body.String() != "done" {
		t.Fatalf("retry: %d %s", w.Code, w.Body)
	}
	if len(h.ran) != 1 || h.ran[0] != `POST /pay?x=1 {"amount":5000}` {
		t.Fatalf("ran: %q", h.ran)
	}
	// Single use.
	w = h.do("POST", "/pay?x=1", "alice", `{"amount":5000}`, HeaderApproval, tok)
	if w.Code != http.StatusForbidden || code(w) != "invalid_approval" || len(h.ran) != 1 {
		t.Fatalf("replay: %d %s ran=%d", w.Code, w.Body, len(h.ran))
	}
	// The release event carries a receipt that verifies and describes the action.
	var rcpt string
	for _, line := range strings.Split(strings.TrimSpace(h.events.String()), "\n") {
		var e audit.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Event == audit.Released {
			rcpt = e.Receipt
		}
	}
	keys, _ := h.g.Keys(context.Background())
	r, err := receipt.Verify(rcpt, keys)
	if err != nil {
		t.Fatal(err)
	}
	if r.Subject != "alice" || r.Action.Path != "/pay" || r.Action.Query != "x=1" || r.Approval.Approver != "pk" ||
		r.Challenge.Value != a.Challenge || r.Action.Digest != a.ActionDigest || r.Mode != ModeMiddleware {
		t.Fatalf("receipt: %+v", r)
	}
	var g Grade
	_ = json.Unmarshal(r.Approval.Grade, &g)
	if g != friction {
		t.Fatalf("grade in receipt: %+v", g)
	}
}

func TestAnyChangeVoidsTheApproval(t *testing.T) {
	cases := []struct {
		name             string
		path, user, body string
		hdr              []string
	}{
		{"body", "/pay", "alice", `{"amount":9000}`, nil},
		{"query", "/pay?to=mallory", "alice", `{"amount":5000}`, nil},
		{"subject", "/pay", "bob", `{"amount":5000}`, nil},
		{"content type", "/pay", "alice", `{"amount":5000}`, []string{"Content-Type", "text/plain"}},
		{"content encoding", "/pay", "alice", `{"amount":5000}`, []string{"Content-Encoding", "gzip"}},
		{"host", "/pay", "alice", `{"amount":5000}`, []string{"X-Test-Host", "evil.test"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, nil, &fakeApprover{id: "pk", max: friction})
			a := h.challenge("/pay", "alice", `{"amount":5000}`)
			tok := h.approve(a.ID, "alice", "pk")
			r := httptest.NewRequest("POST", "http://portal.test"+c.path, strings.NewReader(c.body))
			r.Header.Set("X-User", c.user)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set(HeaderApproval, tok)
			for i := 0; i+1 < len(c.hdr); i += 2 {
				if c.hdr[i] == "X-Test-Host" {
					r.Host = c.hdr[i+1]
				} else {
					r.Header.Set(c.hdr[i], c.hdr[i+1])
				}
			}
			w := httptest.NewRecorder()
			h.srv.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || len(h.ran) != 0 {
				t.Fatalf("changed retry: %d %s ran=%q", w.Code, w.Body, h.ran)
			}
			// The approval is burned: the honest retry no longer works either.
			w = h.do("POST", "/pay", "alice", `{"amount":5000}`, HeaderApproval, tok)
			if w.Code != http.StatusForbidden || len(h.ran) != 0 {
				t.Fatalf("after a changed retry the approval must be void: %d ran=%q", w.Code, h.ran)
			}
		})
	}
}

func TestATokenIsBoundToItsOwnAction(t *testing.T) {
	h := newHarness(t, nil, &fakeApprover{id: "pk", max: phone})
	a := h.challenge("/pay", "alice", `1`)
	tok := h.approve(a.ID, "alice", "pk")
	// A token for /pay presented at /file.
	w := h.do("POST", "/file", "alice", `1`, HeaderApproval, tok)
	if w.Code != http.StatusForbidden || len(h.ran) != 0 {
		t.Fatalf("cross-route: %d", w.Code)
	}
}

func TestAWeakerApproverNeverSatisfiesAHigherTier(t *testing.T) {
	weak := &fakeApprover{id: "pk", max: friction, claim: phone} // claims more than it may
	ph := &fakeApprover{id: "phone", max: phone}
	key := &fakeApprover{id: "key", max: hardKey}
	h := newHarness(t, nil, weak, ph, key)

	// Tier 3 route: only the phone is offered.
	a := h.challenge("/file", "alice", `1`)
	if len(a.Approvers) != 1 || a.Approvers[0].ID != "phone" {
		t.Fatalf("offered: %+v", a.Approvers)
	}
	if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"pk"}`); w.Code != http.StatusForbidden || code(w) != "tier_too_low" {
		t.Fatalf("start weak: %d %s", w.Code, w.Body)
	}
	if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/complete", "alice", `{"approver":"pk","response":{}}`); w.Code == 200 {
		t.Fatal("complete by an approver that was never started must fail")
	}

	// Verified-separation route: the phone (tier 3, asserted) is not enough; only the attested key is.
	a = h.challenge("/sign", "alice", `1`)
	if len(a.Approvers) != 1 || a.Approvers[0].ID != "key" {
		t.Fatalf("offered for verified separation: %+v", a.Approvers)
	}
	if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"phone"}`); code(w) != "tier_too_low" {
		t.Fatalf("phone on a verified route: %s", w.Body)
	}
}

func TestAClaimAboveTheMaximumIsCapped(t *testing.T) {
	// The approver's maximum reaches tier 2, it is started legitimately for a tier-1 route and claims tier 3: the
	// receipt must say what it may say, not what it claimed.
	ap := &fakeApprover{id: "key", max: hardKey, claim: Grade{Tier: TierPresenceDisplay, Binding: Verified, Separation: Verified, Display: Verified}}
	h := newHarness(t, nil, ap)
	a := h.challenge("/pay", "alice", `1`)
	tok := h.approve(a.ID, "alice", "key")
	if w := h.do("POST", "/pay", "alice", `1`, HeaderApproval, tok); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if !strings.Contains(h.events.String(), `"event":"wetsign.released"`) || !strings.Contains(h.events.String(), `"tier":2`) {
		t.Fatalf("events: %s", h.events)
	}
	// And a downgraded outcome does not pass a route that needs more.
	ap.claim = friction
	a = h.challenge("/sign", "alice", `1`)
	h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"key"}`)
	if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/complete", "alice", `{"approver":"key","response":{}}`); w.Code != http.StatusForbidden {
		t.Fatalf("a friction-grade result passed a presence route: %s", w.Body)
	}
}

func TestConfigurationCanLowerATierNeverRaiseIt(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Caps = map[string]Tier{"phone": TierFriction} }, &fakeApprover{id: "phone", max: phone})
	if w := h.do("POST", "/file", "alice", `1`); w.Code != http.StatusForbidden || code(w) != "no_approver" {
		t.Fatalf("capped approver still offered for tier 3: %d %s", w.Code, w.Body)
	}
	h = newHarness(t, func(c *Config) { c.Caps = map[string]Tier{"pk": TierPresenceDisplay} }, &fakeApprover{id: "pk", max: friction})
	if w := h.do("POST", "/file", "alice", `1`); code(w) != "no_approver" {
		t.Fatalf("a cap raised a tier: %s", w.Body)
	}
}

func TestNoApproverMeansRefusalNotFallback(t *testing.T) {
	h := newHarness(t, nil)
	if w := h.do("POST", "/pay", "alice", `1`); w.Code != http.StatusForbidden || code(w) != "no_approver" || len(h.ran) != 0 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestAnonymousAndOversizedRequestsAreRefused(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.MaxBody = 8 }, &fakeApprover{id: "pk", max: friction})
	if w := h.do("POST", "/pay", "", `1`); w.Code != http.StatusForbidden || code(w) != "no_identity" {
		t.Fatalf("anonymous: %d %s", w.Code, w.Body)
	}
	if w := h.do("POST", "/pay", "alice", `123456789`); w.Code != http.StatusRequestEntityTooLarge || len(h.ran) != 0 {
		t.Fatalf("oversized: %d", w.Code)
	}
}

func TestAnApproverMustEchoTheStoredChallenge(t *testing.T) {
	ap := &fakeApprover{id: "pk", max: friction, echo: func(_ *Session) []byte { return bytes.Repeat([]byte{7}, 32) }}
	h := newHarness(t, nil, ap)
	a := h.challenge("/pay", "alice", `1`)
	h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"pk"}`)
	for _, echo := range []func(s *Session) []byte{ap.echo, func(*Session) []byte { return nil }, func(s *Session) []byte { return s.ActionDigest }} {
		ap.echo = echo
		if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/complete", "alice", `{"approver":"pk","response":{}}`); w.Code != http.StatusForbidden {
			t.Fatalf("wrong challenge accepted: %s", w.Body)
		}
	}
}

func TestTooManyFailedAttemptsDenyTheApproval(t *testing.T) {
	ap := &fakeApprover{id: "pk", max: friction, err: errors.New("bad signature")}
	h := newHarness(t, func(c *Config) { c.MaxAttempts = 3 }, ap)
	a := h.challenge("/pay", "alice", `1`)
	h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"pk"}`)
	for range 3 {
		h.do("POST", "/.wetsign/approvals/"+a.ID+"/complete", "alice", `{"approver":"pk","response":{}}`)
	}
	ap.err = nil
	if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/complete", "alice", `{"approver":"pk","response":{}}`); w.Code == 200 {
		t.Fatal("an approval denied after too many attempts was approved")
	}
}

func TestExpiry(t *testing.T) {
	h := newHarness(t, nil, &fakeApprover{id: "pk", max: friction})
	a := h.challenge("/pay", "alice", `1`)
	h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"pk"}`)
	h.clk.add(3*time.Minute + time.Second)
	if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/complete", "alice", `{"approver":"pk","response":{}}`); w.Code == 200 {
		t.Fatal("approved after the challenge expired")
	}
	// Approved in time, redeemed too late.
	a = h.challenge("/pay", "alice", `1`)
	tok := h.approve(a.ID, "alice", "pk")
	h.clk.add(61 * time.Second)
	if w := h.do("POST", "/pay", "alice", `1`, HeaderApproval, tok); w.Code != http.StatusForbidden || len(h.ran) != 0 {
		t.Fatalf("late redeem: %d", w.Code)
	}
}

func TestOnlyOneOfManyConcurrentRetriesRuns(t *testing.T) {
	h := newHarness(t, nil, &fakeApprover{id: "pk", max: friction})
	a := h.challenge("/pay", "alice", `1`)
	tok := h.approve(a.ID, "alice", "pk")
	var wg sync.WaitGroup
	ok := make(chan int, 50)
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok <- h.do("POST", "/pay", "alice", `1`, HeaderApproval, tok).Code
		}()
	}
	wg.Wait()
	close(ok)
	n := 0
	for c := range ok {
		if c == 200 {
			n++
		}
	}
	if n != 1 || len(h.ran) != 1 {
		t.Fatalf("%d retries succeeded, handler ran %d times", n, len(h.ran))
	}
}

func TestApprovalEndpointsBelongToTheSubjectAndTheSite(t *testing.T) {
	h := newHarness(t, nil, &fakeApprover{id: "pk", max: friction})
	a := h.challenge("/pay", "alice", `1`)
	if w := h.do("GET", "/.wetsign/approvals/"+a.ID, "bob", ""); w.Code != http.StatusGone {
		t.Fatalf("another subject can see the approval: %d", w.Code)
	}
	if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "bob", `{"approver":"pk"}`); w.Code == 200 {
		t.Fatal("another subject started the approval")
	}
	if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"pk"}`, "Origin", "http://evil.test"); code(w) != "bad_origin" {
		t.Fatalf("cross-origin start: %s", w.Body)
	}
	if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"pk"}`, "Origin", ""); code(w) != "bad_origin" {
		t.Fatalf("start without Origin: %s", w.Body)
	}
	if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"pk"}`, "Sec-Fetch-Site", "cross-site"); code(w) != "bad_origin" {
		t.Fatalf("cross-site start: %s", w.Body)
	}
}

func TestOutOfBandApprovalGivesTheTokenToTheOwnerOnce(t *testing.T) {
	ap := &fakeApprover{id: "duo", max: phone, polled: true, status: StatusPending}
	h := newHarness(t, nil, ap)
	a := h.challenge("/file", "alice", `1`)
	h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"duo"}`)
	status := func(user string) approvalView {
		var v approvalView
		_ = json.Unmarshal(h.do("GET", "/.wetsign/approvals/"+a.ID, user, "").Body.Bytes(), &v)
		return v
	}
	if v := status("alice"); v.State != "pending" || v.RetryToken != "" {
		t.Fatalf("%+v", v)
	}
	ap.status = StatusApproved
	if v := status("bob"); v.RetryToken != "" || v.State != "" {
		t.Fatalf("another subject got through: %+v", v)
	}
	v := status("alice")
	if v.State != "approved" || v.RetryToken == "" {
		t.Fatalf("%+v", v)
	}
	if again := status("alice"); again.RetryToken != "" {
		t.Fatal("the retry token was issued twice")
	}
	if w := h.do("POST", "/file", "alice", `1`, HeaderApproval, v.RetryToken); w.Code != 200 {
		t.Fatal(w.Body)
	}
}

func TestDenialAndCancelAreTerminal(t *testing.T) {
	ap := &fakeApprover{id: "duo", max: phone, polled: true, status: StatusDenied}
	h := newHarness(t, nil, ap)
	a := h.challenge("/file", "alice", `1`)
	h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"duo"}`)
	h.do("GET", "/.wetsign/approvals/"+a.ID, "alice", "")
	ap.status = StatusApproved
	var v approvalView
	_ = json.Unmarshal(h.do("GET", "/.wetsign/approvals/"+a.ID, "alice", "").Body.Bytes(), &v)
	if v.State != "denied" || v.RetryToken != "" {
		t.Fatalf("a denied approval came back: %+v", v)
	}

	a = h.challenge("/file", "alice", `1`)
	h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"duo"}`)
	_ = json.Unmarshal(h.do("GET", "/.wetsign/approvals/"+a.ID, "alice", "").Body.Bytes(), &v)
	if w := h.do("DELETE", "/.wetsign/approvals/"+a.ID, "alice", ""); w.Code != http.StatusNoContent {
		t.Fatal(w.Code)
	}
	if w := h.do("POST", "/file", "alice", `1`, HeaderApproval, v.RetryToken); w.Code != http.StatusForbidden || len(h.ran) != 0 {
		t.Fatalf("a cancelled approval was redeemed: %d", w.Code)
	}
}

type policyFn func(PolicyInput) (PolicyDecision, error)

func (f policyFn) Evaluate(_ context.Context, in PolicyInput) (PolicyDecision, error) { return f(in) }

func TestPolicyCanOnlyRaiseOrDeny(t *testing.T) {
	var p policyFn
	h := newHarness(t, func(c *Config) { c.Policy = policyFn(func(in PolicyInput) (PolicyDecision, error) { return p(in) }) },
		&fakeApprover{id: "pk", max: friction}, &fakeApprover{id: "phone", max: phone})

	p = func(PolicyInput) (PolicyDecision, error) { return PolicyDecision{}, errors.New("down") }
	if w := h.do("POST", "/pay", "alice", `1`); code(w) != "policy_unavailable" {
		t.Fatalf("policy outage: %s", w.Body)
	}
	p = func(PolicyInput) (PolicyDecision, error) { return PolicyDecision{Deny: true}, nil }
	if w := h.do("POST", "/pay", "alice", `1`); code(w) != "policy_denied" {
		t.Fatalf("policy deny: %s", w.Body)
	}
	// Raise: /pay needs tier 1 by route, policy says 3.
	p = func(PolicyInput) (PolicyDecision, error) {
		return PolicyDecision{Require: Requirement{Tier: TierPresenceDisplay}, Ref: "d-1"}, nil
	}
	a := h.challenge("/pay", "alice", `1`)
	if a.Required.Tier != TierPresenceDisplay || len(a.Approvers) != 1 || a.Approvers[0].ID != "phone" {
		t.Fatalf("policy did not raise: %+v", a)
	}
	// "Lower": /file needs tier 3 by route, policy says 1. The route stands.
	p = func(PolicyInput) (PolicyDecision, error) {
		return PolicyDecision{Require: Requirement{Tier: TierFriction}}, nil
	}
	a = h.challenge("/file", "alice", `1`)
	if a.Required.Tier != TierPresenceDisplay {
		t.Fatalf("policy lowered a tier: %+v", a.Required)
	}
	// Second ask at release: an outage or a deny refuses, after the approval is consumed.
	tok := h.approve(a.ID, "alice", "phone")
	p = func(in PolicyInput) (PolicyDecision, error) {
		if in.Approval == nil || in.Approval.Approver != "phone" {
			t.Error("the release ask carries no approval evidence")
		}
		return PolicyDecision{}, errors.New("down")
	}
	if w := h.do("POST", "/file", "alice", `1`, HeaderApproval, tok); w.Code != http.StatusForbidden || len(h.ran) != 0 {
		t.Fatalf("released without policy: %d", w.Code)
	}
}

type brokenKey struct{ receipt.Key }

func (brokenKey) Sign(context.Context, []byte) ([]byte, error) { return make([]byte, 64), nil }

type failingSink struct{ on string }

func (f failingSink) Emit(_ context.Context, e audit.Event) error {
	if e.Event == f.on {
		return errors.New("sink down")
	}
	return nil
}

func TestNoReceiptOrNoAuditMeansNoExecution(t *testing.T) {
	k, _ := receipt.NewLocalKey()
	h := newHarness(t, func(c *Config) { c.ReceiptKey = brokenKey{k} }, &fakeApprover{id: "pk", max: friction})
	a := h.challenge("/pay", "alice", `1`)
	tok := h.approve(a.ID, "alice", "pk")
	if w := h.do("POST", "/pay", "alice", `1`, HeaderApproval, tok); w.Code != http.StatusForbidden || len(h.ran) != 0 {
		t.Fatalf("ran with a receipt that does not verify: %d", w.Code)
	}
	h = newHarness(t, func(c *Config) { c.Audit = failingSink{audit.Released} }, &fakeApprover{id: "pk", max: friction})
	a = h.challenge("/pay", "alice", `1`)
	tok = h.approve(a.ID, "alice", "pk")
	if w := h.do("POST", "/pay", "alice", `1`, HeaderApproval, tok); w.Code != http.StatusForbidden || len(h.ran) != 0 {
		t.Fatalf("ran unrecorded: %d", w.Code)
	}
	h = newHarness(t, func(c *Config) { c.Audit = failingSink{audit.Challenged} }, &fakeApprover{id: "pk", max: friction})
	if w := h.do("POST", "/pay", "alice", `1`); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("challenged unrecorded: %d", w.Code)
	}
}

type downStore struct{ Store }

func (downStore) Take(context.Context, string) ([]byte, error) { return nil, errors.New("redis down") }

func TestAStoreOutageRefuses(t *testing.T) {
	mem := NewMemoryStore()
	h := newHarness(t, func(c *Config) { c.Store = downStore{mem} }, &fakeApprover{id: "pk", max: friction})
	a := h.challenge("/pay", "alice", `1`)
	tok := h.approve(a.ID, "alice", "pk")
	if w := h.do("POST", "/pay", "alice", `1`, HeaderApproval, tok); w.Code != http.StatusForbidden || len(h.ran) != 0 {
		t.Fatalf("%d", w.Code)
	}
}

func TestRateLimit(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.MaxPerMinute = 3 }, &fakeApprover{id: "pk", max: friction})
	for range 3 {
		h.challenge("/pay", "alice", `1`)
	}
	if w := h.do("POST", "/pay", "alice", `1`); w.Code != http.StatusTooManyRequests {
		t.Fatal(w.Code)
	}
	h.challenge("/pay", "bob", `1`)
}

func TestActionDigestSeparatesFields(t *testing.T) {
	base := Action{Method: "POST", Host: "a", Path: "/b", Query: "c", Subject: "s", BodySHA256: make([]byte, 32), Summary: Summary{Message: "v", Risk: "other"}}
	seen := map[string]string{string(base.Digest()): "base"}
	variants := map[string]Action{}
	v := base
	v.Host, v.Path = "a/", "b"
	variants["host/path boundary"] = v
	v = base
	v.Path, v.Query = "/bc", ""
	variants["path/query boundary"] = v
	v = base
	v.Summary.Fields = []Field{{Label: "a", Value: "b"}}
	variants["field"] = v
	v = base
	v.Summary.Fields = []Field{{Label: "ab", Value: ""}}
	variants["field boundary"] = v
	v = base
	v.BodyLength = 1
	variants["length"] = v
	v = base
	v.Subject = "t"
	variants["subject"] = v
	for name, a := range variants {
		d := string(a.Digest())
		if other, dup := seen[d]; dup {
			t.Errorf("%s collides with %s", name, other)
		}
		seen[d] = name
	}
	if got := cleanText("Pay\u202e 000,5\u200b  to\n\tBob", 100); got != "Pay 000,5 to Bob" {
		t.Errorf("cleanText: %q", got)
	}
}

// guessApprover approves only the right code and counts how often it was asked.
type guessApprover struct {
	fakeApprover
	mu    sync.Mutex
	asked int
}

func (g *guessApprover) Complete(_ context.Context, s *Session, resp json.RawMessage) (Outcome, error) {
	g.mu.Lock()
	g.asked++
	g.mu.Unlock()
	time.Sleep(2 * time.Millisecond) // let the other guesses in
	if string(resp) != `"right"` {
		return Outcome{}, errors.New("wrong code")
	}
	return Outcome{Status: StatusApproved, Challenge: s.Challenge, Grade: friction}, nil
}

func TestConcurrentGuessesNeverExceedTheAttemptLimit(t *testing.T) {
	ap := &guessApprover{fakeApprover: fakeApprover{id: "otp", max: friction}}
	h := newHarness(t, func(c *Config) { c.MaxAttempts = 3 }, ap)
	a := h.challenge("/pay", "alice", `1`)
	h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"otp"}`)
	var wg sync.WaitGroup
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.do("POST", "/.wetsign/approvals/"+a.ID+"/complete", "alice", `{"approver":"otp","response":"wrong"}`)
		}()
	}
	wg.Wait()
	if ap.asked > 3 {
		t.Fatalf("the approver was asked %d times with a limit of 3", ap.asked)
	}
	if w := h.do("POST", "/.wetsign/approvals/"+a.ID+"/complete", "alice", `{"approver":"otp","response":"right"}`); w.Code == 200 {
		t.Fatal("the right answer was accepted after the limit")
	}
}

func TestStartsPerApprovalAreBounded(t *testing.T) {
	ap := &fakeApprover{id: "duo", max: phone, polled: true, status: StatusPending}
	h := newHarness(t, nil, ap)
	a := h.challenge("/file", "alice", `1`)
	last := 0
	for range maxStarts + 4 {
		last = h.do("POST", "/.wetsign/approvals/"+a.ID+"/start", "alice", `{"approver":"duo"}`).Code
	}
	if ap.started != maxStarts || last != http.StatusTooManyRequests {
		t.Fatalf("the approver was started %d times (limit %d), last status %d", ap.started, maxStarts, last)
	}
}

func TestGuardStripsOverridesAndReplaysBoundHeaders(t *testing.T) {
	g, err := New(Config{Identity: subjectHeader, Approvers: []Approver{&fakeApprover{id: "pk", max: friction}}, Audit: audit.Discard})
	if err != nil {
		t.Fatal(err)
	}
	var seen http.Header
	mux := http.NewServeMux()
	mux.Handle(g.Prefix(), g.Handler())
	mux.Handle("POST /transfer", g.Guard(Route{Require: Requirement{Tier: TierFriction}, Summarize: summarize, BindHeaders: []string{"X-Account"}})(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = r.Header.Clone() })))
	h := &harness{t: t, g: g, srv: mux}
	a := h.challenge("/transfer", "alice", `5`)
	tok := h.approve(a.ID, "alice", "pk")
	if w := h.do("POST", "/transfer", "alice", `5`, HeaderApproval, tok, "X-Account", "attacker-999"); w.Code != http.StatusForbidden || seen != nil {
		t.Fatalf("a header that was not there at approval was accepted: %d", w.Code)
	}
	w := h.do("POST", "/transfer", "alice", `5`, "X-Account", "savings-001")
	var cb challengeBody
	_ = json.Unmarshal(w.Body.Bytes(), &cb)
	tok = h.approve(cb.Wetsign.Approval.ID, "alice", "pk")
	if w := h.do("POST", "/transfer", "alice", `5`, HeaderApproval, tok, "X-Account", "savings-001", "X-Http-Method-Override", "DELETE"); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if seen.Get("X-Account") != "savings-001" || seen.Get("X-Http-Method-Override") != "" {
		t.Fatalf("handler saw %v", seen)
	}
	// An authorizer-mode gate has no stored body and must not run a handler.
	ag, _ := New(Config{Identity: subjectHeader, Mode: ModeAuthorizer, Approvers: []Approver{&fakeApprover{id: "pk", max: friction}}, Audit: audit.Discard})
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "http://portal.test/x", strings.NewReader("1"))
	r.Header.Set("X-User", "alice")
	ag.Guard(Route{Require: Requirement{Tier: TierFriction}, Summarize: summarize})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("handler ran under an authorizer-mode gate")
	})).ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatal(rec.Code)
	}
}

// evidence builds the header a page would send, after fetching a page token as user.
func (h *harness) evidence(user string, signals map[string]bool, counts map[string]int) string {
	h.t.Helper()
	w := h.do("POST", "/.wetsign/evidence/token", user, "")
	var out struct{ Token string }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || out.Token == "" {
		h.t.Fatalf("page token: %d %s", w.Code, w.Body)
	}
	raw, _ := json.Marshal(Evidence{V: 1, Token: out.Token, Signals: signals, Counts: counts})
	return b64.EncodeToString(raw)
}

func suspectedHarness(t *testing.T) *harness {
	h := newHarness(t, nil, &fakeApprover{id: "pk", max: friction})
	h.srv.(*http.ServeMux).Handle("POST /soft", h.g.Guard(Route{Require: Requirement{Tier: TierFriction}, Summarize: summarize, When: WhenSuspected})(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			h.ran = append(h.ran, string(b))
			// Either nobody was asked and there is no receipt, or someone approved and there is one. Never both.
			rel := Released(r.Context())
			if rel == nil || rel.Passed == (rel.Receipt != "") || (r.Header.Get(HeaderReceipt) != "") != (rel.Receipt != "") || r.Header.Get(HeaderEvidence) != "" {
				t.Errorf("handler saw passed=%v receipt=%v evidence header %q", rel != nil && rel.Passed, rel != nil && rel.Receipt != "", r.Header.Get(HeaderEvidence))
			}
		})))
	return h
}

var human = map[string]int{"pointer_moves": 40, "key_downs": 12}

func TestAskOnlyWhenARequestLooksAutomated(t *testing.T) {
	h := suspectedHarness(t)
	// An ordinary-looking request, on a page that has been open a while, runs without asking.
	ev := h.evidence("alice", nil, human)
	h.clk.add(5 * time.Second)
	if w := h.do("POST", "/soft", "alice", `1`, HeaderEvidence, ev); w.Code != 200 || len(h.ran) != 1 {
		t.Fatalf("ordinary request: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(h.events.String(), `"event":"wetsign.passed"`) || !strings.Contains(h.events.String(), `"score":0`) {
		t.Fatalf("no passed event with its score: %s", h.events)
	}
	// Everything else is asked. None of these may reach the handler.
	asked := map[string]func() []string{
		"no evidence at all": func() []string { return nil },
		"garbage":            func() []string { return []string{HeaderEvidence, "not-base64!"} },
		"a made-up token": func() []string {
			return []string{HeaderEvidence, b64.EncodeToString([]byte(`{"v":1,"token":"forged","counts":{"pointer_moves":9}}`))}
		},
		"the same evidence twice": func() []string { return []string{HeaderEvidence, ev} },
		"another subject's page token": func() []string {
			e := h.evidence("bob", nil, human)
			h.clk.add(5 * time.Second)
			return []string{HeaderEvidence, e}
		},
		"a decisive signal": func() []string {
			e := h.evidence("alice", map[string]bool{"webdriver": true}, human)
			h.clk.add(5 * time.Second)
			return []string{HeaderEvidence, e}
		},
		"the decoy control was pressed": func() []string {
			e := h.evidence("alice", map[string]bool{"decoy_pressed": true}, human)
			h.clk.add(5 * time.Second)
			return []string{HeaderEvidence, e}
		},
		"the trap instruction was followed": func() []string {
			e := h.evidence("alice", map[string]bool{"trap_instruction": true}, human)
			h.clk.add(5 * time.Second)
			return []string{HeaderEvidence, e}
		},
		"two partial signals": func() []string {
			e := h.evidence("alice", map[string]bool{"click_without_pointer": true, "text_without_keys": true}, human)
			h.clk.add(5 * time.Second)
			return []string{HeaderEvidence, e}
		},
		"sent the instant the page loaded, with no interaction": func() []string {
			return []string{HeaderEvidence, h.evidence("alice", nil, nil)}
		},
		"unknown signals pile up": func() []string {
			e := h.evidence("alice", map[string]bool{"x1": true, "x2": true, "x3": true}, human)
			h.clk.add(5 * time.Second)
			return []string{HeaderEvidence, e}
		},
	}
	for name, hdr := range asked {
		if w := h.do("POST", "/soft", "alice", `1`, hdr()...); w.Code != http.StatusUnauthorized || len(h.ran) != 1 {
			t.Errorf("%s: status %d, handler ran %d times", name, w.Code, len(h.ran))
		}
	}
	// Bob presenting Alice's token is asked, and Alice's token is not used up by it.
	alices := h.evidence("alice", nil, human)
	h.clk.add(5 * time.Second)
	if w := h.do("POST", "/soft", "bob", `1`, HeaderEvidence, alices); w.Code != http.StatusUnauthorized {
		t.Fatalf("bob passed with alice's token: %d", w.Code)
	}
	if w := h.do("POST", "/soft", "alice", `1`, HeaderEvidence, alices); w.Code != 200 {
		t.Fatalf("alice's token was spent by bob: %d", w.Code)
	}
	// One partial signal alone is not enough to bother a person: a password manager fills a field without keys.
	e := h.evidence("alice", map[string]bool{"text_without_keys": true}, human)
	h.clk.add(5 * time.Second)
	if w := h.do("POST", "/soft", "alice", `1`, HeaderEvidence, e); w.Code != 200 {
		t.Fatalf("one partial signal was enough to ask: %d", w.Code)
	}
	// A suspected request still completes the ordinary way: approve, retry, run once.
	before := len(h.ran)
	a := h.challenge("/soft", "alice", `2`)
	tok := h.approve(a.ID, "alice", "pk")
	if w := h.do("POST", "/soft", "alice", `2`, HeaderApproval, tok); w.Code != 200 || len(h.ran) != before+1 {
		t.Fatalf("an approved retry did not run: %d %s", w.Code, w.Body)
	}
}

func TestEvidenceNeverWeakensAnAlwaysRoute(t *testing.T) {
	h := newHarness(t, nil, &fakeApprover{id: "pk", max: friction})
	ev := h.evidence("alice", nil, human)
	h.clk.add(5 * time.Second)
	if w := h.do("POST", "/pay", "alice", `1`, HeaderEvidence, ev); w.Code != http.StatusUnauthorized || len(h.ran) != 0 {
		t.Fatalf("perfect evidence let an always-ask route through: %d", w.Code)
	}
	// A misspelt setting refuses; it does not fall back to anything.
	g := h.g
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "http://portal.test/x", strings.NewReader("1"))
	r.Header.Set("X-User", "alice")
	g.Guard(Route{Require: Requirement{Tier: TierFriction}, Summarize: summarize, When: "sometimes"})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("handler ran under a misspelt setting")
	})).ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("misspelt when: %d", rec.Code)
	}
}

func TestAPassThatCannotBeRecordedIsAsked(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Audit = failingSink{audit.Passed} }, &fakeApprover{id: "pk", max: friction})
	ran := false
	h.srv.(*http.ServeMux).Handle("POST /soft", h.g.Guard(Route{Require: Requirement{Tier: TierFriction}, Summarize: summarize, When: WhenSuspected})(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true })))
	ev := h.evidence("alice", nil, human)
	h.clk.add(5 * time.Second)
	if w := h.do("POST", "/soft", "alice", `1`, HeaderEvidence, ev); w.Code != http.StatusUnauthorized || ran {
		t.Fatalf("ran unrecorded: %d", w.Code)
	}
}

type fakeRisk struct {
	score int
	err   error
	asked int
	token string
}

func (f *fakeRisk) Name() string { return "recaptcha" }
func (f *fakeRisk) Score(_ context.Context, r *http.Request, _ string) (int, []string, error) {
	f.asked++
	f.token = r.Header.Get(HeaderCaptcha)
	return f.score, []string{"score"}, f.err
}

func TestAnOutsideScoreSourceCanOnlyMakeTheGateAskMore(t *testing.T) {
	src := &fakeRisk{}
	h := newHarness(t, func(c *Config) { c.RiskSources = []RiskSource{src} }, &fakeApprover{id: "pk", max: friction})
	ran := 0
	h.srv.(*http.ServeMux).Handle("POST /soft", h.g.Guard(Route{Require: Requirement{Tier: TierFriction}, Summarize: summarize, When: WhenSuspected})(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			ran++
			if r.Header.Get(HeaderCaptcha) != "" {
				t.Error("the CAPTCHA token reached the handler")
			}
		})))
	send := func() int {
		ev := h.evidence("alice", nil, human)
		h.clk.add(5 * time.Second)
		return h.do("POST", "/soft", "alice", `1`, HeaderEvidence, ev, HeaderCaptcha, "provider-token").Code
	}
	if code := send(); code != 200 || ran != 1 || src.asked != 1 || src.token != "provider-token" {
		t.Fatalf("both sources content: %d ran=%d asked=%d token=%q", code, ran, src.asked, src.token)
	}
	src.score = 90
	if code := send(); code != http.StatusUnauthorized || ran != 1 {
		t.Fatalf("the outside source flagged it and the request still ran: %d", code)
	}
	src.score, src.err = 0, errors.New("service down")
	if code := send(); code != http.StatusUnauthorized || ran != 1 {
		t.Fatalf("an unreachable score source let the request through: %d", code)
	}
	// A good outside score does not excuse bad page evidence.
	src.err = nil
	if w := h.do("POST", "/soft", "alice", `1`); w.Code != http.StatusUnauthorized || ran != 1 {
		t.Fatalf("no page evidence, good outside score: %d", w.Code)
	}
	// With the built-in evidence switched off and no source at all, everything is asked.
	h2 := newHarness(t, func(c *Config) { c.NoBuiltinEvidence = true }, &fakeApprover{id: "pk", max: friction})
	h2.srv.(*http.ServeMux).Handle("POST /soft", h2.g.Guard(Route{Require: Requirement{Tier: TierFriction}, Summarize: summarize, When: WhenSuspected})(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("ran with no score source") })))
	if w := h2.do("POST", "/soft", "alice", `1`); w.Code != http.StatusUnauthorized {
		t.Fatalf("no score source at all: %d", w.Code)
	}
}

func TestARequestThatNamesItselfAnAgentIsAsked(t *testing.T) {
	for name, hdr := range map[string][2]string{
		"user agent":      {"User-Agent", "Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)"},
		"signature agent": {"Signature-Agent", `"https://chatgpt.com"`},
	} {
		h := newHarness(t, nil, &fakeApprover{id: "pk", max: friction})
		ran := 0
		h.srv.(*http.ServeMux).Handle("POST /soft", h.g.Guard(Route{Require: Requirement{Tier: TierFriction}, Summarize: summarize, When: WhenSuspected})(
			http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran++ })))
		ev := h.evidence("alice", nil, human)
		h.clk.add(5 * time.Second)
		if w := h.do("POST", "/soft", "alice", `1`, HeaderEvidence, ev, hdr[0], hdr[1]); w.Code != http.StatusUnauthorized || ran != 0 {
			t.Fatalf("%s: clean evidence but a self-declared agent ran: %d", name, w.Code)
		}
	}
}

func TestTheScoreThatMadeTheGateAskIsKeptForTheApplicationAndTheAudit(t *testing.T) {
	h := newHarness(t, nil, &fakeApprover{id: "pk", max: friction})
	var got *Release
	h.srv.(*http.ServeMux).Handle("POST /soft", h.g.Guard(Route{Require: Requirement{Tier: TierFriction}, Summarize: summarize, When: WhenSuspected})(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = Released(r.Context()) })))
	ev := h.evidence("alice", map[string]bool{"decoy_pressed": true}, human)
	h.clk.add(5 * time.Second)
	w := h.do("POST", "/soft", "alice", `1`, HeaderEvidence, ev)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("a pressed decoy was not asked: %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "decoy") || strings.Contains(w.Body.String(), "score") {
		t.Fatalf("the page was told why it was asked: %s", w.Body)
	}
	var seen bool
	for _, line := range strings.Split(strings.TrimSpace(h.events.String()), "\n") {
		var e audit.Event
		if json.Unmarshal([]byte(line), &e) == nil && e.Event == audit.Challenged {
			seen = e.Score != nil && *e.Score == 100 && strings.Contains(e.Reason, "decoy_pressed")
		}
	}
	if !seen {
		t.Fatalf("the challenged record does not carry the score and the reason: %s", h.events)
	}
	var cb challengeBody
	if err := json.Unmarshal(w.Body.Bytes(), &cb); err != nil {
		t.Fatal(err)
	}
	token := h.approve(cb.Wetsign.Approval.ID, "alice", "pk")
	if w := h.do("POST", "/soft", "alice", `1`, HeaderApproval, token); w.Code != 200 {
		t.Fatalf("approved retry: %d %s", w.Code, w.Body)
	}
	if got == nil || got.Passed || got.Score != 100 || len(got.Reasons) != 1 || got.Reasons[0] != "decoy_pressed" {
		t.Fatalf("the application was not told why the person was asked: %+v", got)
	}
}
