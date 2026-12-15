package authorizer

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/internal/gatetest"
	"github.com/cB-Sigma/wetsign/proxy"
	"github.com/cB-Sigma/wetsign/summary"
)

const origin = "http://portal.test"

func setup(t *testing.T, dialect, prefix string) (*Authorizer, *gate.Gate) {
	t.Helper()
	g, err := gate.New(gate.Config{Site: "Portal", Identity: gatetest.UserHeader, Mode: gate.ModeAuthorizer, Audit: audit.Discard,
		Approvers: []gate.Approver{&gatetest.Approver{ID: "pk", Grade: gatetest.Friction}}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{Gate: g, Dialect: dialect, PathPrefix: prefix, Routes: []proxy.Route{{Pattern: "POST /api/pay",
		Require: gate.Requirement{Tier: gate.TierFriction}, Summary: summary.Template{Message: "Pay {{.json.amount}}", Risk: "payment"}}}})
	if err != nil {
		t.Fatal(err)
	}
	return a, g
}

// check sends what each proxy sends for an original POST /api/pay.
func check(a *Authorizer, dialect, body string, hdr ...string) *httptest.ResponseRecorder {
	var r *http.Request
	if dialect == Envoy {
		r = httptest.NewRequest("POST", origin+"/authz/api/pay?x=1", strings.NewReader(body))
	} else {
		r = httptest.NewRequest("GET", "http://wetsign.internal/authz", strings.NewReader(body))
		r.Header.Set("X-Forwarded-Method", "POST")
		r.Header.Set("X-Forwarded-Host", "portal.test")
		r.Header.Set("X-Forwarded-Uri", "/api/pay?x=1")
	}
	r.Header.Set("X-User", "alice")
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func TestAuthorizerDeniesThenComparesDigests(t *testing.T) {
	for _, dialect := range []string{Envoy, Traefik} {
		t.Run(dialect, func(t *testing.T) {
			prefix := ""
			if dialect == Envoy {
				prefix = "/authz"
			}
			a, g := setup(t, dialect, prefix)
			w := check(a, dialect, `{"amount":5000}`)
			pr := gatetest.Parse(w)
			if w.Code != 401 || pr.Wetsign.Approval.Summary.Message != "Pay 5000" || !strings.Contains(w.Header().Get("WWW-Authenticate"), "wetsign_approval") {
				t.Fatalf("challenge: %d %s", w.Code, w.Body)
			}
			tok := gatetest.Approve(t, g.Handler(), origin, pr.Wetsign.Approval.ID, "alice", "pk")
			// A different body on the retry is denied, and the approval is gone.
			if w := check(a, dialect, `{"amount":9000}`, gate.HeaderApproval, tok); w.Code != 403 {
				t.Fatalf("changed body allowed: %d", w.Code)
			}
			if w := check(a, dialect, `{"amount":5000}`, gate.HeaderApproval, tok); w.Code != 403 {
				t.Fatalf("a burned approval was allowed: %d", w.Code)
			}
			pr = gatetest.Parse(check(a, dialect, `{"amount":5000}`))
			tok = gatetest.Approve(t, g.Handler(), origin, pr.Wetsign.Approval.ID, "alice", "pk")
			w = check(a, dialect, `{"amount":5000}`, gate.HeaderApproval, tok)
			if w.Code != 200 || w.Header().Get(gate.HeaderReceipt) == "" {
				t.Fatalf("allow: %d %s", w.Code, w.Body)
			}
			if w := check(a, dialect, `{"amount":5000}`, gate.HeaderApproval, tok); w.Code != 403 {
				t.Fatalf("replay allowed: %d", w.Code)
			}
		})
	}
}

func TestAuthorizerRefusesWhatItCannotSeeWhole(t *testing.T) {
	a, _ := setup(t, Envoy, "/authz")
	if w := check(a, Envoy, `{"amount":5`, "X-Envoy-Auth-Partial-Body", "true"); w.Code != 403 {
		t.Fatalf("a partial body was accepted: %d", w.Code)
	}
	r := httptest.NewRequest("POST", origin+"/other/api/pay", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code == 200 {
		t.Fatal("a check outside the prefix was allowed")
	}
	// Ungated paths are allowed without a body; variants of gated paths are not.
	r = httptest.NewRequest("GET", origin+"/authz/home", nil)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("ungated: %d", w.Code)
	}
	r = httptest.NewRequest("POST", origin+"/authz/API/pay", strings.NewReader(`{}`))
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code == 200 {
		t.Fatal("a case variant of a gated path was allowed")
	}

	tr, _ := setup(t, Traefik, "")
	for _, drop := range []string{"X-Forwarded-Method", "X-Forwarded-Host", "X-Forwarded-Uri"} {
		r := httptest.NewRequest("GET", "http://wetsign.internal/authz", nil)
		r.Header.Set("X-Forwarded-Method", "POST")
		r.Header.Set("X-Forwarded-Host", "portal.test")
		r.Header.Set("X-Forwarded-Uri", "/api/pay")
		r.Header.Del(drop)
		w := httptest.NewRecorder()
		tr.ServeHTTP(w, r)
		if w.Code == 200 {
			t.Fatalf("a check without %s was allowed", drop)
		}
	}
}
