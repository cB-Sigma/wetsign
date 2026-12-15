package authzen_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/policy/authzen"
)

// approver approves any challenge it is given, at its maximum grade.
type approver struct {
	id  string
	max gate.Grade
}

func (a *approver) Info() gate.ApproverInfo {
	return gate.ApproverInfo{ID: a.id, Kind: "fake", Label: a.id, Max: a.max}
}
func (a *approver) Usable(context.Context, string) (bool, error) { return true, nil }
func (a *approver) Start(_ context.Context, s *gate.Session) (any, error) {
	s.State = json.RawMessage(`{}`)
	return nil, nil
}
func (a *approver) Complete(_ context.Context, s *gate.Session, _ json.RawMessage) (gate.Outcome, error) {
	return gate.Outcome{Status: gate.StatusApproved, Challenge: s.Challenge, Grade: a.max, Evidence: json.RawMessage(`{}`)}, nil
}
func (a *approver) Poll(context.Context, *gate.Session) (gate.Outcome, error) {
	return gate.Outcome{}, gate.ErrUnsupported
}
func (a *approver) Cancel(context.Context, *gate.Session) {}

type site struct {
	t   *testing.T
	srv http.Handler
	mu  sync.Mutex
	ran int
}

func newSite(t *testing.T, policy gate.Policy) *site {
	t.Helper()
	s := &site{t: t}
	g, err := gate.New(gate.Config{
		Site: "Test portal",
		Identity: func(r *http.Request) (gate.Identity, error) {
			if u := r.Header.Get("X-User"); u != "" {
				return gate.Identity{Subject: u}, nil
			}
			return gate.Identity{}, errors.New("anonymous")
		},
		Approvers: []gate.Approver{
			&approver{id: "passkey", max: gate.Grade{Tier: gate.TierFriction, Binding: gate.Verified, Separation: gate.AssuranceNone, Display: gate.AssuranceNone}},
			&approver{id: "phone", max: gate.Grade{Tier: gate.TierPresenceDisplay, Binding: gate.Verified, Separation: gate.Asserted, Display: gate.Asserted}},
		},
		Policy: policy,
		Audit:  audit.JSONLines(io.Discard),
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(g.Prefix(), g.Handler())
	mux.Handle("POST /pay", g.Guard(gate.Route{
		Require: gate.Requirement{Tier: gate.TierFriction},
		Summarize: func(_ *http.Request, body []byte) (gate.Summary, error) {
			return gate.Summary{Message: "Pay " + string(body), Risk: "payment", Fields: []gate.Field{{Label: "amount", Value: string(body)}}}, nil
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		s.ran++
		s.mu.Unlock()
		_, _ = io.WriteString(w, "done")
	})))
	s.srv = mux
	return s
}

func (s *site) do(method, path, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://portal.test"+path, strings.NewReader(body))
	r.Header.Set("X-User", "alice")
	r.Header.Set("Origin", "http://portal.test")
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	s.srv.ServeHTTP(w, r)
	return w
}

type problem struct {
	Wetsign struct {
		Code     string `json:"code"`
		Approval struct {
			ID        string           `json:"id"`
			Required  gate.Requirement `json:"required"`
			Approvers []struct {
				ID string `json:"id"`
			} `json:"approvers"`
		} `json:"approval"`
	} `json:"wetsign"`
}

func parse(w *httptest.ResponseRecorder) problem {
	var p problem
	_ = json.Unmarshal(w.Body.Bytes(), &p)
	return p
}

// approve starts and completes an approval with one approver and returns the retry token.
func (s *site) approve(id, approverID string) string {
	s.t.Helper()
	if w := s.do("POST", "/.wetsign/approvals/"+id+"/start", `{"approver":"`+approverID+`"}`); w.Code != 200 {
		s.t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	w := s.do("POST", "/.wetsign/approvals/"+id+"/complete", `{"approver":"`+approverID+`","response":{}}`)
	var out struct {
		State string `json:"state"`
		Token string `json:"retry_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || out.State != "approved" || out.Token == "" {
		s.t.Fatalf("complete: %d %s", w.Code, w.Body)
	}
	return out.Token
}

// The published loop through a real gate: false with a tier hint raises the challenge, the approval is obtained
// at that tier, and the release ask with the evidence lets the action run.
func TestThroughTheGateRaiseApproveRelease(t *testing.T) {
	var releaseAnswer = `{"decision": true}`
	var mu sync.Mutex
	f, _ := newPDP(t, func(req map[string]any) (int, string) {
		ws := req["context"].(map[string]any)["wetsign"].(map[string]any)
		if ws["phase"] == "challenge" {
			return 200, `{"decision": false, "context": {"wetsign": {"required_tier": 3}}}`
		}
		if ws["approval"].(map[string]any)["tier"] != 3.0 {
			return 200, `{"decision": false}`
		}
		mu.Lock()
		defer mu.Unlock()
		return 200, releaseAnswer
	})
	srv := httptest.NewServer(f)
	defer srv.Close()
	p, err := authzen.New(authzen.Config{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	s := newSite(t, p)

	w := s.do("POST", "/pay", "5000")
	c := parse(w)
	if w.Code != http.StatusUnauthorized || c.Wetsign.Approval.Required.Tier != gate.TierPresenceDisplay ||
		len(c.Wetsign.Approval.Approvers) != 1 || c.Wetsign.Approval.Approvers[0].ID != "phone" {
		t.Fatalf("challenge was not raised: %d %s", w.Code, w.Body)
	}
	// The tier-1 approver is not even startable for the raised challenge.
	if w := s.do("POST", "/.wetsign/approvals/"+c.Wetsign.Approval.ID+"/start", `{"approver":"passkey"}`); w.Code == 200 {
		t.Fatal("a tier-1 approver was started for a tier-3 challenge")
	}
	tok := s.approve(c.Wetsign.Approval.ID, "phone")
	if w := s.do("POST", "/pay", "5000", gate.HeaderApproval, tok); w.Code != 200 || w.Body.String() != "done" {
		t.Fatalf("release: %d %s", w.Code, w.Body)
	}
	req, _, _ := f.last()
	if req["context"].(map[string]any)["wetsign"].(map[string]any)["phase"] != "release" {
		t.Fatal("the release ask was not made")
	}

	// A decision point that says false at release burns the approval: the action does not run, and the token
	// cannot be used again once the decision point changes its mind.
	mu.Lock()
	releaseAnswer = `{"decision": false, "context": {"wetsign": {"required_tier": 1}}}`
	mu.Unlock()
	c = parse(s.do("POST", "/pay", "7000"))
	tok = s.approve(c.Wetsign.Approval.ID, "phone")
	w = s.do("POST", "/pay", "7000", gate.HeaderApproval, tok)
	if w.Code != http.StatusForbidden || parse(w).Wetsign.Code != "policy_denied" {
		t.Fatalf("release false: %d %s", w.Code, w.Body)
	}
	mu.Lock()
	releaseAnswer = `{"decision": true}`
	mu.Unlock()
	w = s.do("POST", "/pay", "7000", gate.HeaderApproval, tok)
	if w.Code != http.StatusForbidden || parse(w).Wetsign.Code != "invalid_approval" {
		t.Fatalf("burnt token reused: %d %s", w.Code, w.Body)
	}
	if s.ran != 1 {
		t.Fatalf("handler ran %d times", s.ran)
	}
}

func TestThroughTheGateDenyAndOutage(t *testing.T) {
	_, p := newPDP(t, fixed(`{"decision": false}`))
	s := newSite(t, p)
	if w := s.do("POST", "/pay", "1"); parse(w).Wetsign.Code != "policy_denied" {
		t.Fatalf("deny: %d %s", w.Code, w.Body)
	}
	_, p = newPDP(t, func(map[string]any) (int, string) { return 502, "" })
	s = newSite(t, p)
	if w := s.do("POST", "/pay", "1"); parse(w).Wetsign.Code != "policy_unavailable" {
		t.Fatalf("outage: %d %s", w.Code, w.Body)
	}
	if s.ran != 0 {
		t.Fatal("handler ran")
	}
}
