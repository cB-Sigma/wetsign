package engine

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/internal/gatetest"
)

const secret = "0123456789abcdef0123456789abcdef"

func setup(t *testing.T) *Engine {
	t.Helper()
	g, err := gate.New(gate.Config{Site: "Portal", Identity: Identity, Audit: audit.Discard,
		Approvers: []gate.Approver{&gatetest.Approver{ID: "pk", Grade: gatetest.Friction}}})
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(g, secret)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func check(t *testing.T, e *Engine, subject, body string, hdr map[string][]string, withSecret bool) (int, CheckResponse) {
	t.Helper()
	var in CheckRequest
	in.Request.Method, in.Request.Host, in.Request.Path, in.Request.Query = "POST", "portal.test", "/filings", "x=1"
	in.Request.Headers = map[string][]string{"Content-Type": {"application/json"}}
	for k, v := range hdr {
		in.Request.Headers[k] = v
	}
	in.Request.Body = base64.StdEncoding.EncodeToString([]byte(body))
	in.Identity.Subject = subject
	in.Route.Tier, in.Route.Message, in.Route.Risk = 1, "Submit GSTR-3B", "submit"
	raw, _ := json.Marshal(in)
	r := httptest.NewRequest("POST", "http://127.0.0.1/v1/check", bytes.NewReader(raw))
	if withSecret {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	var out CheckResponse
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestTheEngineAnswersForALibrary(t *testing.T) {
	e := setup(t)
	if code, _ := check(t, e, "alice", `{"form":"GSTR-3B"}`, nil, false); code != http.StatusUnauthorized {
		t.Fatalf("a call without the secret: %d", code)
	}
	// A browser cannot name the subject: identity headers in the forwarded request are dropped.
	if _, out := check(t, e, "", `{}`, map[string][]string{HeaderSubject: {"mallory"}}, true); out.Decision != "deny" || out.Response.Status != http.StatusForbidden {
		t.Fatalf("a subject smuggled in the request's headers was believed: %+v", out)
	}
	_, out := check(t, e, "alice", `{"form":"GSTR-3B"}`, nil, true)
	if out.Decision != "deny" || out.Response.Status != http.StatusUnauthorized {
		t.Fatalf("first attempt: %+v", out)
	}
	body, _ := base64.StdEncoding.DecodeString(out.Response.Body)
	var p gatetest.Problem
	_ = json.Unmarshal(body, &p)
	if p.Wetsign.Approval.ID == "" || p.Wetsign.Approval.Summary.Message != "Submit GSTR-3B" {
		t.Fatalf("challenge: %s", body)
	}
	// The browser's approval calls reach the gate through the engine, with the library's identity headers.
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set(HeaderSubject, r.Header.Get("X-User"))
		e.ServeHTTP(w, r)
	})
	tok := gatetest.Approve(t, api, "http://portal.test", p.Wetsign.Approval.ID, "alice", "pk")
	// A changed body is refused; the approval is then void.
	if _, out := check(t, e, "alice", `{"form":"GSTR-1"}`, map[string][]string{gate.HeaderApproval: {tok}}, true); out.Decision != "deny" {
		t.Fatal("a changed body was released")
	}
	_, out = check(t, e, "alice", `{"form":"GSTR-3B"}`, nil, true)
	body, _ = base64.StdEncoding.DecodeString(out.Response.Body)
	_ = json.Unmarshal(body, &p)
	tok = gatetest.Approve(t, api, "http://portal.test", p.Wetsign.Approval.ID, "alice", "pk")
	_, out = check(t, e, "alice", `{"form":"GSTR-3B"}`, map[string][]string{gate.HeaderApproval: {tok}}, true)
	if out.Decision != "release" || out.Release.Receipt == "" || out.Release.Path != "/filings" || out.Release.Query != "x=1" {
		t.Fatalf("release: %+v", out)
	}
	if got, _ := base64.StdEncoding.DecodeString(out.Release.Body); string(got) != `{"form":"GSTR-3B"}` {
		t.Fatalf("the released body is not the stored one: %q", got)
	}
	if _, out := check(t, e, "alice", `{"form":"GSTR-3B"}`, map[string][]string{gate.HeaderApproval: {tok}}, true); out.Decision != "deny" {
		t.Fatal("a used token was released again")
	}
}

func TestTheEngineNeedsALongSecretAndAMiddlewareGate(t *testing.T) {
	g, _ := gate.New(gate.Config{Identity: Identity, Audit: audit.Discard})
	if _, err := New(g, "short"); err == nil {
		t.Error("a short secret was accepted")
	}
	pg, _ := gate.New(gate.Config{Identity: Identity, Audit: audit.Discard, Mode: gate.ModeProxy})
	if _, err := New(pg, strings.Repeat("x", 32)); err == nil {
		t.Error("a proxy-mode gate was accepted")
	}
}
