package opa_test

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
	"github.com/cB-Sigma/wetsign/policy/opa"
)

// dataAPI is an in-process fake of OPA's Data API.
type dataAPI struct {
	mu     sync.Mutex
	inputs []map[string]any
	lines  []string
	hdrs   []http.Header
	status int
	body   string
}

func (d *dataAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var in map[string]any
	_ = json.Unmarshal(b, &in)
	d.mu.Lock()
	d.inputs = append(d.inputs, in)
	d.lines = append(d.lines, r.Method+" "+r.URL.RequestURI())
	d.hdrs = append(d.hdrs, r.Header.Clone())
	status, body := d.status, d.body
	d.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if status == 0 {
		status = 200
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (d *dataAPI) set(status int, body string) {
	d.mu.Lock()
	d.status, d.body = status, body
	d.mu.Unlock()
}

func (d *dataAPI) last() (map[string]any, string, http.Header) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := len(d.inputs) - 1
	return d.inputs[n], d.lines[n], d.hdrs[n]
}

func newOPA(t *testing.T, cfg opa.Config) (*dataAPI, *opa.Policy) {
	t.Helper()
	d := &dataAPI{}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	cfg.URL = srv.URL
	if cfg.Timeout == 0 {
		cfg.Timeout = 300 * time.Millisecond
	}
	p, err := opa.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d, p
}

func input(approval *gate.PolicyApproval) gate.PolicyInput {
	return gate.PolicyInput{
		Action: gate.Action{
			Method: "POST", Host: "portal.test", Path: "/pay", Query: "x=1", ContentType: "application/json",
			Subject: "alice", Summary: gate.Summary{Message: "Pay 5000 to Acme", Risk: "payment", Site: "Portal",
				Fields: []gate.Field{{Label: "amount", Value: "5000"}}},
		},
		ActionDigest: []byte{0xfb, 0xff, 0x01, 0x02},
		Baseline:     gate.Requirement{Tier: gate.TierPresence, VerifiedSeparation: true},
		Approval:     approval,
	}
}

var evidence = &gate.PolicyApproval{
	Approver: "key", Kind: "webauthn-key",
	Grade:      gate.Grade{Tier: gate.TierPresence, Binding: gate.Verified, Separation: gate.Verified, Display: gate.AssuranceNone},
	ApprovedAt: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC),
}

func TestDecisions(t *testing.T) {
	cases := []struct {
		body string
		want gate.PolicyDecision
	}{
		{`{"result": {"allow": true}}`, gate.PolicyDecision{}},
		{`{"result": {"allow": true}, "decision_id": "d-1"}`, gate.PolicyDecision{Ref: "d-1"}},
		{`{"result": {"allow": false, "reason": "blocked"}}`, gate.PolicyDecision{Deny: true, Reason: "blocked"}},
		{`{"result": {"allow": false, "required_tier": 3}}`, gate.PolicyDecision{Deny: true}},
		{`{"result": {"allow": true, "required_tier": 3, "reason": "large"}, "decision_id": "d-2"}`,
			gate.PolicyDecision{Require: gate.Requirement{Tier: gate.TierPresenceDisplay}, Reason: "large", Ref: "d-2"}},
		{`{"result": {"allow": true, "required_tier": 2, "verified_separation": true}}`,
			gate.PolicyDecision{Require: gate.Requirement{Tier: gate.TierPresence, VerifiedSeparation: true}}},
		{`{"result": {"allow": true, "verified_separation": true}}`,
			gate.PolicyDecision{Require: gate.Requirement{VerifiedSeparation: true}}},
		// OPA's own envelope keys besides result are not the policy's business.
		{`{"result": {"allow": true}, "metrics": {"timer_server_handler_ns": 1}, "warning": {"code": "x"}}`, gate.PolicyDecision{}},
	}
	d, p := newOPA(t, opa.Config{})
	for _, c := range cases {
		d.set(200, c.body)
		got, err := p.Evaluate(context.Background(), input(nil))
		if err != nil || got != c.want {
			t.Errorf("%s: %+v %v", c.body, got, err)
		}
	}
}

func TestEveryFailureIsAnError(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
	}{
		"undefined document":        {200, `{}`},
		"null result":               {200, `{"result": null}`},
		"result not object":         {200, `{"result": true}`},
		"result is a set":           {200, `{"result": ["allow"]}`},
		"missing allow":             {200, `{"result": {"required_tier": 2}}`},
		"allow string":              {200, `{"result": {"allow": "true"}}`},
		"allow null":                {200, `{"result": {"allow": null}}`},
		"tier 0":                    {200, `{"result": {"allow": true, "required_tier": 0}}`},
		"tier 4":                    {200, `{"result": {"allow": true, "required_tier": 4}}`},
		"tier string":               {200, `{"result": {"allow": true, "required_tier": "2"}}`},
		"tier fraction":             {200, `{"result": {"allow": true, "required_tier": 1.5}}`},
		"tier out of range on deny": {200, `{"result": {"allow": false, "required_tier": 9}}`},
		"separation string":         {200, `{"result": {"allow": true, "verified_separation": "yes"}}`},
		"unknown key":               {200, `{"result": {"allow": true, "lower_to": 1}}`},
		"garbage":                   {200, `not json`},
		"empty":                     {200, ``},
		"500":                       {500, `{"code": "internal_error"}`},
		"400 eval error":            {400, `{"code": "invalid_parameter"}`},
		"decision_id not text":      {200, `{"result": {"allow": true}, "decision_id": 7}`},
	}
	d, p := newOPA(t, opa.Config{})
	for name, c := range cases {
		d.set(c.status, c.body)
		if got, err := p.Evaluate(context.Background(), input(nil)); err == nil {
			t.Errorf("%s: no error: %+v", name, got)
		}
	}
}

func TestATimeoutIsAnError(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		select {
		case <-block:
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()
	defer close(block)
	p, _ := opa.New(opa.Config{URL: srv.URL, Timeout: 100 * time.Millisecond})
	start := time.Now()
	if _, err := p.Evaluate(context.Background(), input(nil)); err == nil || time.Since(start) > time.Second {
		t.Fatalf("timeout: %v after %s", err, time.Since(start))
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	other := &dataAPI{body: `{"result": {"allow": true}}`}
	elsewhere := httptest.NewServer(other)
	defer elsewhere.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.RequestURI(), http.StatusPermanentRedirect)
	}))
	defer srv.Close()
	p, _ := opa.New(opa.Config{URL: srv.URL, HTTPClient: &http.Client{}})
	if _, err := p.Evaluate(context.Background(), input(nil)); err == nil {
		t.Fatal("a redirect was accepted")
	}
	other.mu.Lock()
	defer other.mu.Unlock()
	if len(other.inputs) != 0 {
		t.Fatal("the redirect was followed")
	}
}

func TestRequestShape(t *testing.T) {
	d, p := newOPA(t, opa.Config{Path: "/acme/wetsign/decision/", Token: "s3cret"})
	d.set(200, `{"result": {"allow": true}}`)
	if _, err := p.Evaluate(context.Background(), input(nil)); err != nil {
		t.Fatal(err)
	}
	in, line, hdr := d.last()
	if line != "POST /v1/data/acme/wetsign/decision?provenance=false" || hdr.Get("Authorization") != "Bearer s3cret" ||
		hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("request: %s %v", line, hdr)
	}
	want := map[string]any{"input": map[string]any{
		"phase": "challenge", "subject": "alice",
		"action": map[string]any{"method": "POST", "host": "portal.test", "path": "/pay", "query": "x=1",
			"content_type": "application/json", "risk": "payment", "message": "Pay 5000 to Acme",
			"fields": map[string]any{"amount": "5000"}, "digest": "-_8BAg"},
		"baseline": map[string]any{"tier": 2.0, "verified_separation": true},
	}}
	if !reflect.DeepEqual(in, want) {
		got, _ := json.MarshalIndent(in, "", " ")
		t.Fatalf("input:\n%s", got)
	}
	if _, err := p.Evaluate(context.Background(), input(evidence)); err != nil {
		t.Fatal(err)
	}
	in, _, _ = d.last()
	i := in["input"].(map[string]any)
	wantApproval := map[string]any{"approver": "key", "kind": "webauthn-key", "tier": 2.0, "binding": "verified",
		"separation": "verified", "display": "none", "approved_at": "2026-12-15T09:00:00Z"}
	if i["phase"] != "release" || !reflect.DeepEqual(i["approval"], wantApproval) {
		t.Fatalf("release input: %v", i)
	}
}

func TestDefaultPathAndTokenFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(file, []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, p := newOPA(t, opa.Config{TokenFile: file})
	d.set(200, `{"result": {"allow": true}}`)
	if _, err := p.Evaluate(context.Background(), input(nil)); err != nil {
		t.Fatal(err)
	}
	if _, line, hdr := d.last(); line != "POST /v1/data/wetsign/decision?provenance=false" || hdr.Get("Authorization") != "Bearer abc" {
		t.Fatalf("%s %v", line, hdr)
	}
	if err := os.WriteFile(file, []byte("def"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Evaluate(context.Background(), input(nil)); err != nil {
		t.Fatal(err)
	}
	if _, _, hdr := d.last(); hdr.Get("Authorization") != "Bearer def" {
		t.Fatal(hdr.Get("Authorization"))
	}
}

func TestConfig(t *testing.T) {
	bad := []opa.Config{
		{},
		{URL: "http://opa.internal:8181"},
		{URL: "https://opa.example", Path: "../v1/policies"},
		{URL: "https://opa.example", Path: "wetsign/decision?x=1"},
		{URL: "https://opa.example", Path: "a//b"},
		{URL: "https://opa.example", Token: "a", TokenFile: "b"},
		{URL: "https://u:p@opa.example"},
	}
	for _, c := range bad {
		if _, err := opa.New(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	if _, err := opa.New(opa.Config{URL: "http://localhost:8181"}); err != nil {
		t.Fatal(err)
	}
}

func TestErrorsCarryNoSecretOrBody(t *testing.T) {
	d, _ := newOPA(t, opa.Config{})
	srv := httptest.NewServer(d)
	defer srv.Close()
	p, _ := opa.New(opa.Config{URL: srv.URL, Token: "tok-very-secret"})
	d.set(500, `{"message": "private-detail"}`)
	_, err := p.Evaluate(context.Background(), input(nil))
	if err == nil || strings.Contains(err.Error(), "private-detail") || strings.Contains(err.Error(), "tok-very-secret") {
		t.Fatalf("error: %v", err)
	}
}
