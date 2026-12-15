package authzen_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/policy/authzen"
)

// pdp is an in-process fake of an AuthZEN decision point. answer returns the status and body for one request.
type pdp struct {
	mu     sync.Mutex
	reqs   []map[string]any
	hdrs   []http.Header
	paths  []string
	answer func(req map[string]any) (int, string)
	header http.Header
}

func (p *pdp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(b, &req)
	p.mu.Lock()
	p.reqs = append(p.reqs, req)
	p.hdrs = append(p.hdrs, r.Header.Clone())
	p.paths = append(p.paths, r.Method+" "+r.URL.RequestURI())
	answer := p.answer
	for k, v := range p.header {
		w.Header()[k] = v
	}
	p.mu.Unlock()
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	status, body := answer(req)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (p *pdp) set(answer func(map[string]any) (int, string), header http.Header) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if answer != nil {
		p.answer = answer
	}
	p.header = header
}

func (p *pdp) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.reqs)
}

func (p *pdp) last() (map[string]any, http.Header, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(p.reqs) - 1
	return p.reqs[n], p.hdrs[n], p.paths[n]
}

func fixed(body string) func(map[string]any) (int, string) {
	return func(map[string]any) (int, string) { return http.StatusOK, body }
}

func newPDP(t *testing.T, answer func(map[string]any) (int, string)) (*pdp, *authzen.Policy) {
	t.Helper()
	f := &pdp{answer: answer}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	p, err := authzen.New(authzen.Config{URL: srv.URL + "/", Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return f, p
}

var digest = []byte{0xfb, 0xff, 0x01, 0x02}

func input(approval *gate.PolicyApproval) gate.PolicyInput {
	return gate.PolicyInput{
		Action: gate.Action{
			Method: "POST", Host: "portal.test", Path: "/pay", Query: "x=1", ContentType: "application/json",
			Subject: "alice", Summary: gate.Summary{Message: "Pay 5000 to Acme", Risk: "payment", Site: "Portal",
				Fields: []gate.Field{{Label: "amount", Value: "5000"}, {Label: "payee", Value: "Acme"}}},
		},
		ActionDigest: digest,
		Baseline:     gate.Requirement{Tier: gate.TierFriction},
		Approval:     approval,
	}
}

var evidence = &gate.PolicyApproval{
	Approver: "phone", Kind: "phone",
	Grade:      gate.Grade{Tier: gate.TierPresenceDisplay, Binding: gate.Verified, Separation: gate.Asserted, Display: gate.Asserted},
	ApprovedAt: time.Date(2026, 12, 15, 10, 0, 0, 0, time.FixedZone("x", 3600)),
}

func TestAllowLeavesTheBaseline(t *testing.T) {
	_, p := newPDP(t, fixed(`{"decision": true}`))
	for _, ap := range []*gate.PolicyApproval{nil, evidence} {
		d, err := p.Evaluate(context.Background(), input(ap))
		if err != nil || d.Deny || d.Require != (gate.Requirement{}) || d.Ref == "" {
			t.Fatalf("allow: %+v %v", d, err)
		}
	}
}

func TestFalseWithAHintRaisesInTheChallengePhase(t *testing.T) {
	_, p := newPDP(t, fixed(`{"decision": false, "context": {"wetsign": {"required_tier": 3, "verified_separation": true, "reason": "large"}}}`))
	d, err := p.Evaluate(context.Background(), input(nil))
	if err != nil || d.Deny || d.Require != (gate.Requirement{Tier: gate.TierPresenceDisplay, VerifiedSeparation: true}) || d.Reason != "large" {
		t.Fatalf("raise: %+v %v", d, err)
	}
	// Verified separation alone is a raise too: the route's tier stays, separation is added.
	_, p = newPDP(t, fixed(`{"decision": false, "context": {"wetsign": {"verified_separation": true}}}`))
	d, err = p.Evaluate(context.Background(), input(nil))
	if err != nil || d.Deny || d.Require != (gate.Requirement{VerifiedSeparation: true}) {
		t.Fatalf("separation: %+v %v", d, err)
	}
}

func TestFalseWithoutAHintDenies(t *testing.T) {
	for _, body := range []string{
		`{"decision": false}`,
		`{"decision": false, "context": {"reason_admin": {"en": "no"}}}`,
		`{"decision": false, "context": {"wetsign": {"reason": "blocked"}}}`,
		`{"decision": false, "context": {"wetsign": {"verified_separation": false}}}`,
	} {
		_, p := newPDP(t, fixed(body))
		d, err := p.Evaluate(context.Background(), input(nil))
		if err != nil || !d.Deny {
			t.Fatalf("%s: %+v %v", body, d, err)
		}
	}
}

func TestFalseAtReleaseIsADenyWhateverTheHint(t *testing.T) {
	_, p := newPDP(t, fixed(`{"decision": false, "context": {"wetsign": {"required_tier": 1}}}`))
	d, err := p.Evaluate(context.Background(), input(evidence))
	if err != nil || !d.Deny {
		t.Fatalf("release false: %+v %v", d, err)
	}
}

func TestEveryFailureIsAnError(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
		ctype  string
	}{
		"500":                    {500, `{"decision": true}`, ""},
		"403":                    {403, `{"decision": true}`, ""},
		"garbage":                {200, `<html>ok</html>`, ""},
		"not json content type":  {200, `{"decision": true}`, "text/plain"},
		"empty":                  {200, ``, ""},
		"missing decision":       {200, `{}`, ""},
		"null decision":          {200, `{"decision": null}`, ""},
		"string decision":        {200, `{"decision": "true"}`, ""},
		"number decision":        {200, `{"decision": 1}`, ""},
		"unknown top-level key":  {200, `{"decision": true, "obligations": []}`, ""},
		"trailing data":          {200, `{"decision": true} {"decision": false}`, ""},
		"context not object":     {200, `{"decision": true, "context": []}`, ""},
		"wetsign not object":     {200, `{"decision": false, "context": {"wetsign": 3}}`, ""},
		"wetsign null":           {200, `{"decision": false, "context": {"wetsign": null}}`, ""},
		"tier 0":                 {200, `{"decision": false, "context": {"wetsign": {"required_tier": 0}}}`, ""},
		"tier 4":                 {200, `{"decision": false, "context": {"wetsign": {"required_tier": 4}}}`, ""},
		"tier string":            {200, `{"decision": false, "context": {"wetsign": {"required_tier": "2"}}}`, ""},
		"tier fraction":          {200, `{"decision": false, "context": {"wetsign": {"required_tier": 2.5}}}`, ""},
		"separation string":      {200, `{"decision": false, "context": {"wetsign": {"verified_separation": "yes"}}}`, ""},
		"unknown wetsign key":    {200, `{"decision": false, "context": {"wetsign": {"required_tier": 2, "acr_values": "x"}}}`, ""},
		"unknown key with true":  {200, `{"decision": true, "context": {"wetsign": {"lower_to": 1}}}`, ""},
		"true carrying a raise":  {200, `{"decision": true, "context": {"wetsign": {"required_tier": 3}}}`, ""},
		"tier 4 even at release": {200, `{"decision": false, "context": {"wetsign": {"required_tier": 4}}}`, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f, p := newPDP(t, func(map[string]any) (int, string) { return c.status, c.body })
			if c.ctype != "" {
				f.set(nil, http.Header{"Content-Type": {c.ctype}})
			}
			ap := (*gate.PolicyApproval)(nil)
			if strings.Contains(name, "release") {
				ap = evidence
			}
			d, err := p.Evaluate(context.Background(), input(ap))
			if err == nil {
				t.Fatalf("no error: %+v", d)
			}
		})
	}
}

func TestATimeoutIsAnError(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	_, p := newPDP(t, func(map[string]any) (int, string) {
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
		return 200, `{"decision": true}`
	})
	start := time.Now()
	if _, err := p.Evaluate(context.Background(), input(nil)); err == nil {
		t.Fatal("a slow decision point allowed")
	}
	if time.Since(start) > time.Second {
		t.Fatal("the timeout did not apply")
	}
}

func TestADownDecisionPointIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	p, err := authzen.New(authzen.Config{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Evaluate(context.Background(), input(nil)); err == nil {
		t.Fatal("no error")
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	other := &pdp{answer: fixed(`{"decision": true}`)}
	elsewhere := httptest.NewServer(other)
	defer elsewhere.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	// Even a caller's client that would follow redirects does not.
	p, err := authzen.New(authzen.Config{URL: srv.URL, HTTPClient: &http.Client{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Evaluate(context.Background(), input(nil)); err == nil {
		t.Fatal("a redirect was accepted")
	}
	if other.count() != 0 {
		t.Fatal("the redirect was followed to another host")
	}
}

func TestRequestShape(t *testing.T) {
	f, _ := newPDP(t, fixed(`{"decision": true}`))
	srv := httptest.NewServer(f)
	defer srv.Close()
	p, err := authzen.New(authzen.Config{URL: srv.URL, Token: "s3cret", ResourceType: "portal_action"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Evaluate(context.Background(), input(nil)); err != nil {
		t.Fatal(err)
	}
	req, hdr, path := f.last()
	if path != "POST /access/v1/evaluation" || hdr.Get("Authorization") != "Bearer s3cret" ||
		hdr.Get("Content-Type") != "application/json" || len(hdr.Get("X-Request-ID")) != 32 {
		t.Fatalf("request line or headers: %s %v", path, hdr)
	}
	want := map[string]any{
		"subject": map[string]any{"type": "user", "id": "alice"},
		"action":  map[string]any{"name": "post", "properties": map[string]any{"risk": "payment"}},
		"resource": map[string]any{"type": "portal_action", "id": "portal.test/pay", "properties": map[string]any{
			"host": "portal.test", "path": "/pay", "query": "x=1", "content_type": "application/json",
			"action_digest": "-_8BAg", "message": "Pay 5000 to Acme",
			"fields": map[string]any{"amount": "5000", "payee": "Acme"},
		}},
		"context": map[string]any{"wetsign": map[string]any{
			"version": "1", "phase": "challenge", "baseline_tier": 1.0, "baseline_verified_separation": false,
		}},
	}
	if !reflect.DeepEqual(req, want) {
		got, _ := json.MarshalIndent(req, "", " ")
		t.Fatalf("challenge request:\n%s", got)
	}

	if _, err := p.Evaluate(context.Background(), input(evidence)); err != nil {
		t.Fatal(err)
	}
	req, _, _ = f.last()
	ws := req["context"].(map[string]any)["wetsign"].(map[string]any)
	wantApproval := map[string]any{"approver": "phone", "kind": "phone", "tier": 3.0, "binding": "verified",
		"separation": "asserted", "display": "asserted", "approved_at": "2026-12-15T09:00:00Z"}
	if ws["phase"] != "release" || !reflect.DeepEqual(ws["approval"], wantApproval) {
		t.Fatalf("release context: %v", ws)
	}
}

func TestDecisionRef(t *testing.T) {
	f, p := newPDP(t, fixed(`{"decision": true, "context": {"id": "ctx-7"}}`))
	d, _ := p.Evaluate(context.Background(), input(nil))
	if d.Ref != "ctx-7" {
		t.Fatalf("context.id: %q", d.Ref)
	}
	f.set(nil, http.Header{"X-Request-Id": {"pdp-42"}})
	d, _ = p.Evaluate(context.Background(), input(nil))
	if d.Ref != "pdp-42" {
		t.Fatalf("X-Request-ID: %q", d.Ref)
	}
	f.set(fixed(`{"decision": true}`), nil)
	d, _ = p.Evaluate(context.Background(), input(nil))
	if _, hdr, _ := f.last(); d.Ref != hdr.Get("X-Request-ID") {
		t.Fatalf("own request ID: %q", d.Ref)
	}
}

func TestTokenFileIsReadOnEveryCall(t *testing.T) {
	f, _ := newPDP(t, fixed(`{"decision": true}`))
	srv := httptest.NewServer(f)
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := authzen.New(authzen.Config{URL: srv.URL, TokenFile: file})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Evaluate(context.Background(), input(nil)); err != nil {
		t.Fatal(err)
	}
	if _, h, _ := f.last(); h.Get("Authorization") != "Bearer one" {
		t.Fatal(h.Get("Authorization"))
	}
	if err := os.WriteFile(file, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Evaluate(context.Background(), input(nil)); err != nil {
		t.Fatal(err)
	}
	if _, h, _ := f.last(); h.Get("Authorization") != "Bearer two" {
		t.Fatal(h.Get("Authorization"))
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Evaluate(context.Background(), input(nil)); err == nil {
		t.Fatal("an empty token file was accepted")
	}
	os.Remove(file)
	if _, err := p.Evaluate(context.Background(), input(nil)); err == nil {
		t.Fatal("a missing token file was accepted")
	}
}

func TestDuplicateFieldLabelsAreAnError(t *testing.T) {
	_, p := newPDP(t, fixed(`{"decision": true}`))
	in := input(nil)
	in.Action.Summary.Fields = append(in.Action.Summary.Fields, gate.Field{Label: "amount", Value: "1"})
	if _, err := p.Evaluate(context.Background(), in); err == nil {
		t.Fatal("ambiguous fields were sent")
	}
}

func TestConfig(t *testing.T) {
	bad := []authzen.Config{
		{},
		{URL: "http://pdp.example"},
		{URL: "ftp://pdp.example"},
		{URL: "https://user:pass@pdp.example"},
		{URL: "https://pdp.example?x=1"},
		{URL: "https://pdp.example", Token: "a", TokenFile: "/b"},
		{URL: "https://pdp.example", Timeout: -1},
	}
	for _, c := range bad {
		if _, err := authzen.New(c); err == nil {
			t.Errorf("accepted %+v", c)
		} else if strings.Contains(err.Error(), "pass") {
			t.Errorf("error shows a credential: %v", err)
		}
	}
	for _, u := range []string{"https://pdp.example", "http://localhost:8080", "http://127.0.0.1:1", "http://[::1]:1/base/"} {
		if _, err := authzen.New(authzen.Config{URL: u}); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestErrorsCarryNoSecretOrBody(t *testing.T) {
	_, p := newPDP(t, func(map[string]any) (int, string) { return 500, `{"leak":"private-detail"}` })
	_, err := p.Evaluate(context.Background(), input(nil))
	if err == nil || strings.Contains(err.Error(), "private-detail") {
		t.Fatalf("error: %v", err)
	}
	f := &pdp{answer: func(map[string]any) (int, string) { return 401, "" }}
	srv := httptest.NewServer(f)
	defer srv.Close()
	p, _ = authzen.New(authzen.Config{URL: srv.URL, Token: "tok-very-secret"})
	_, err = p.Evaluate(context.Background(), input(nil))
	if err == nil || strings.Contains(err.Error(), "tok-very-secret") {
		t.Fatalf("error: %v", err)
	}
}
