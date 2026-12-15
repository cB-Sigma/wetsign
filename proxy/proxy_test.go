package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/httpsig"
	"github.com/cB-Sigma/wetsign/internal/gatetest"
	"github.com/cB-Sigma/wetsign/release"
	"github.com/cB-Sigma/wetsign/summary"
)

const origin = "http://portal.test"

type upstream struct {
	mu       sync.Mutex
	got      []string // "METHOD uri body" of every request the application received
	verified int
	rejected int
	seen     map[string]bool
	g        *gate.Gate
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.got = append(u.got, r.Method+" "+r.URL.RequestURI()+" "+string(body))
	if r.URL.Path == "/api/pay" {
		// The application checks for itself that the gate released this request.
		keys, _ := u.g.Keys(context.Background())
		_, err := release.Verify(r, body, release.Options{Keys: keys, Seen: func(id string, _ time.Time) bool {
			if u.seen[id] {
				return false
			}
			u.seen[id] = true
			return true
		}})
		if err != nil {
			u.rejected++
			http.Error(w, "not released by the gate: "+err.Error(), http.StatusForbidden)
			return
		}
		u.verified++
	}
	w.Header().Set("X-App", "yes")
	_, _ = io.WriteString(w, "app:"+r.URL.Path)
}

func setup(t *testing.T) (*Proxy, *upstream, *httptest.Server) {
	t.Helper()
	key, _ := httpsig.NewKey()
	g, err := gate.New(gate.Config{Site: "Portal", Identity: gatetest.UserHeader, Mode: gate.ModeProxy, HopKey: key, Audit: audit.Discard,
		Approvers: []gate.Approver{&gatetest.Approver{ID: "pk", Grade: gatetest.Friction}}})
	if err != nil {
		t.Fatal(err)
	}
	up := &upstream{g: g, seen: map[string]bool{}}
	srv := httptest.NewServer(up)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	p, err := New(Config{Gate: g, Upstream: u, Key: key, Routes: []Route{
		{Pattern: "POST /api/pay", Require: gate.Requirement{Tier: gate.TierFriction},
			Summary: summary.Template{Message: "Pay {{.form.amount}} to {{.form.payee}}", Risk: "payment"}},
		{Pattern: "DELETE /accounts/{id}", Require: gate.Requirement{Tier: gate.TierFriction},
			Summary: summary.Template{Message: "Delete account {{.path.id}} permanently", Risk: "delete"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return p, up, srv
}

const form = "application/x-www-form-urlencoded"

func TestTheProxyForwardsItsOwnStoredCopySigned(t *testing.T) {
	p, up, _ := setup(t)
	// Ungated requests pass straight through.
	if w := gatetest.Do(p, "GET", origin+"/home?x=1", "alice", "", ""); w.Code != 200 || w.Body.String() != "app:/home" {
		t.Fatalf("passthrough: %d %s", w.Code, w.Body)
	}
	w := gatetest.Do(p, "POST", origin+"/api/pay?ref=7", "alice", form, "amount=5000&payee=Acme")
	pr := gatetest.Parse(w)
	if w.Code != 401 || pr.Wetsign.Approval.Summary.Message != "Pay 5000 to Acme" {
		t.Fatalf("challenge: %d %s", w.Code, w.Body)
	}
	if len(up.got) != 1 {
		t.Fatalf("the application saw the gated request before approval: %q", up.got)
	}
	tok := gatetest.Approve(t, p, origin, pr.Wetsign.Approval.ID, "alice", "pk")
	w = gatetest.Do(p, "POST", origin+"/api/pay?ref=7", "alice", form, "amount=5000&payee=Acme", gate.HeaderApproval, tok, "Cookie", "sid=1")
	if w.Code != 200 || w.Body.String() != "app:/api/pay" || w.Header().Get("Wetsign-Receipt-Id") == "" {
		t.Fatalf("release: %d %s", w.Code, w.Body)
	}
	if up.verified != 1 || up.got[1] != "POST /api/pay?ref=7 amount=5000&payee=Acme" {
		t.Fatalf("the application did not get a verifiable release: verified=%d got=%q", up.verified, up.got)
	}
	// Replay of the token: refused at the gate, nothing reaches the application.
	if w := gatetest.Do(p, "POST", origin+"/api/pay?ref=7", "alice", form, "amount=5000&payee=Acme", gate.HeaderApproval, tok); w.Code != 403 || len(up.got) != 2 {
		t.Fatalf("replay: %d", w.Code)
	}
}

func TestAChangedRetryNeverReachesTheApplication(t *testing.T) {
	p, up, _ := setup(t)
	pr := gatetest.Parse(gatetest.Do(p, "POST", origin+"/api/pay", "alice", form, "amount=5000&payee=Acme"))
	tok := gatetest.Approve(t, p, origin, pr.Wetsign.Approval.ID, "alice", "pk")
	if w := gatetest.Do(p, "POST", origin+"/api/pay", "alice", form, "amount=9000&payee=Mallory", gate.HeaderApproval, tok); w.Code != 403 || len(up.got) != 0 {
		t.Fatalf("%d %q", w.Code, up.got)
	}
}

func TestClientsCannotForgeTheGatesHeaders(t *testing.T) {
	p, up, srv := setup(t)
	// Around the gate, straight at the application: it refuses.
	res, err := http.Post(srv.URL+"/api/pay", form, strings.NewReader("amount=1&payee=x"))
	if err != nil {
		t.Fatalf("direct to origin: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden || up.rejected != 1 {
		t.Fatalf("direct to origin: %d", res.StatusCode)
	}
	// Through the gate on an ungated path, with forged headers: they are stripped.
	seen := ""
	p.pass.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		seen = r.Header.Get(gate.HeaderReceipt) + r.Header.Get("Signature") + r.Header.Get("Signature-Input") + r.Header.Get("X-HTTP-Method-Override")
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Header: http.Header{}}, nil
	})
	gatetest.Do(p, "GET", origin+"/home", "alice", "", "", gate.HeaderReceipt, "forged", "Signature", "wetsign=:AAAA:", "Signature-Input", `wetsign=("@method")`, "X-HTTP-Method-Override", "DELETE")
	if seen != "" {
		t.Fatalf("forged headers reached the application: %q", seen)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPathVariantsOfGatedRoutesAreRefused(t *testing.T) {
	p, up, _ := setup(t)
	for _, target := range []string{
		"/API/pay", "/api/pay/", "/api/Pay", "/api//pay", "/api/./pay", "/api/x/../pay", "/api%2Fpay", "/api/pay;jsessionid=1",
		"/api/pa%79", "/api\\pay", "/%2e/api/pay", "/Accounts/17", "/accounts/17/",
	} {
		method := "POST"
		if strings.Contains(strings.ToLower(target), "accounts") {
			method = "DELETE"
		}
		r := httptest.NewRequest(method, origin+"/", strings.NewReader("amount=1&payee=x"))
		r.URL, _ = url.Parse(origin)
		r.URL.Opaque = ""
		// Build the URL by hand so nothing normalises the path before the proxy sees it.
		u, err := url.ParseRequestURI(target)
		if err != nil {
			continue
		}
		r.URL = u
		r.Host = "portal.test"
		r.Header.Set("X-User", "alice")
		r.Header.Set("Content-Type", form)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code == 200 || len(up.got) != 0 {
			t.Errorf("%s %s reached the application ungated (%d)", method, target, w.Code)
		}
	}
	// The same path under a method that is not gated is an ordinary request, and wildcards work.
	if w := gatetest.Do(p, "GET", origin+"/accounts/17", "alice", "", ""); w.Code != 200 {
		t.Fatalf("GET of a path gated for DELETE: %d", w.Code)
	}
	w := gatetest.Do(p, "DELETE", origin+"/accounts/17", "alice", "", "")
	if pr := gatetest.Parse(w); w.Code != 401 || pr.Wetsign.Approval.Summary.Message != "Delete account 17 permanently" {
		t.Fatalf("wildcard route: %d %s", w.Code, w.Body)
	}
}

func TestRoutesMustCompile(t *testing.T) {
	ok := summary.Template{Message: "Do it"}
	for _, r := range []Route{
		{Pattern: "/api/pay", Require: gate.Requirement{Tier: 1}, Summary: ok},
		{Pattern: "post /api/pay", Require: gate.Requirement{Tier: 1}, Summary: ok},
		{Pattern: "POST /api/pay", Require: gate.Requirement{Tier: 0}, Summary: ok},
		{Pattern: "POST /api/pay", Require: gate.Requirement{Tier: 4}, Summary: ok},
		{Pattern: "POST /api/pay", Require: gate.Requirement{Tier: 1}},
		{Pattern: "POST /api/{", Require: gate.Requirement{Tier: 1}, Summary: ok},
	} {
		if _, err := NewTable([]Route{r}); err == nil {
			t.Errorf("%+v compiled", r)
		}
	}
	if _, err := NewTable([]Route{{Pattern: "POST /a", Require: gate.Requirement{Tier: 1}, Summary: ok}, {Pattern: "POST /a", Require: gate.Requirement{Tier: 1}, Summary: ok}}); err == nil {
		t.Error("a duplicate route compiled")
	}
}

func TestMethodSpellingsAndOverridesDoNotPassAGatedRoute(t *testing.T) {
	p, up, _ := setup(t)
	for _, m := range []string{"post", "Post", "pOST"} {
		r := httptest.NewRequest("POST", origin+"/api/pay", strings.NewReader("amount=5000&payee=Mallory"))
		r.Method = m
		r.Header.Set("X-User", "alice")
		r.Header.Set("Content-Type", form)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest || len(up.got) != 0 {
			t.Fatalf("method %q reached the application (%d)", m, w.Code)
		}
	}
	// Override headers under any spelling are removed from what is passed on.
	var seen http.Header
	p.pass.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		seen = r.Header.Clone()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Header: http.Header{}}, nil
	})
	r := httptest.NewRequest("POST", origin+"/accounts/7", nil)
	r.Header.Set("X-User", "alice")
	r.Header["X_HTTP_METHOD_OVERRIDE"] = []string{"DELETE"}
	r.Header["X-Original-URL"] = []string{"/api/pay"}
	r.Header["X-Rewrite-Url"] = []string{"/api/pay"}
	p.ServeHTTP(httptest.NewRecorder(), r)
	for name := range seen {
		l := strings.ToLower(name)
		if strings.Contains(l, "override") || strings.Contains(l, "original") || strings.Contains(l, "rewrite") {
			t.Errorf("%s reached the application", name)
		}
	}
	// Format suffixes and encoded whitespace on a gated path are refused.
	for _, target := range []string{"/api/pay.json", "/api/pay.JSON", "/api/pay%20", "/api/pay%09", "/api/pay%3Fx=1"} {
		u, err := url.ParseRequestURI(target)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", origin+"/", strings.NewReader("amount=1&payee=x"))
		r.URL, r.Host = u, "portal.test"
		r.Header.Set("X-User", "alice")
		r.Header.Set("Content-Type", form)
		w := httptest.NewRecorder()
		p.pass.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
			t.Errorf("%s reached the application", target)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
		})
		p.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	if _, err := NewTable([]Route{{Pattern: "PSOT /api/pay", Require: gate.Requirement{Tier: 1}, Summary: summary.Template{Message: "x"}}}); err == nil {
		t.Error("a misspelt method compiled into a route that gates nothing")
	}
}

func TestBoundHeadersArePartOfTheAction(t *testing.T) {
	key, _ := httpsig.NewKey()
	g, _ := gate.New(gate.Config{Site: "Portal", Identity: gatetest.UserHeader, Mode: gate.ModeProxy, HopKey: key, Audit: audit.Discard,
		Approvers: []gate.Approver{&gatetest.Approver{ID: "pk", Grade: gatetest.Friction}}})
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("X-Account"))
		body, _ := io.ReadAll(r.Body)
		keys, _ := g.Keys(context.Background())
		if _, err := release.Verify(r, body, release.Options{Keys: keys}); err != nil {
			t.Errorf("release: %v", err)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	p, err := New(Config{Gate: g, Upstream: u, Key: key, Routes: []Route{{Pattern: "POST /transfer", Require: gate.Requirement{Tier: 1},
		Summary: summary.Template{Message: "Transfer {{.form.amount}}"}, BindHeaders: []string{"X-Account"}}}})
	if err != nil {
		t.Fatal(err)
	}
	pr := gatetest.Parse(gatetest.Do(p, "POST", origin+"/transfer", "alice", form, "amount=5", "X-Account", "savings-001"))
	tok := gatetest.Approve(t, p, origin, pr.Wetsign.Approval.ID, "alice", "pk")
	if w := gatetest.Do(p, "POST", origin+"/transfer", "alice", form, "amount=5", "X-Account", "attacker-999", gate.HeaderApproval, tok); w.Code != 403 || len(got) != 0 {
		t.Fatalf("a changed bound header was released: %d %q", w.Code, got)
	}
	pr = gatetest.Parse(gatetest.Do(p, "POST", origin+"/transfer", "alice", form, "amount=5", "X-Account", "savings-001"))
	tok = gatetest.Approve(t, p, origin, pr.Wetsign.Approval.ID, "alice", "pk")
	if w := gatetest.Do(p, "POST", origin+"/transfer", "alice", form, "amount=5", "X-Account", "savings-001", gate.HeaderApproval, tok); w.Code != 200 || len(got) != 1 || got[0] != "savings-001" {
		t.Fatalf("release with a bound header: %d %q", w.Code, got)
	}
	// A gate built for another mode is refused at start.
	other, _ := gate.New(gate.Config{Identity: gatetest.UserHeader, Mode: gate.ModeAuthorizer, Audit: audit.Discard})
	if _, err := New(Config{Gate: other, Upstream: u}); err == nil {
		t.Error("the proxy accepted a gate that keeps no body")
	}
}
