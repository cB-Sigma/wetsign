// Package gatetest is test equipment: an approver that approves on request and helpers that walk the wire
// contract against any handler. Nothing outside tests imports it.
package gatetest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

// Approver approves any challenge it is asked to complete, at the grade it was given.
type Approver struct {
	ID    string
	Grade gate.Grade
}

// Friction, Key and Phone are the three built-in grades.
var (
	Friction = gate.Grade{Tier: gate.TierFriction, Binding: gate.Verified, Separation: gate.AssuranceNone, Display: gate.AssuranceNone}
	Key      = gate.Grade{Tier: gate.TierPresence, Binding: gate.Verified, Separation: gate.Verified, Display: gate.AssuranceNone}
	Phone    = gate.Grade{Tier: gate.TierPresenceDisplay, Binding: gate.Verified, Separation: gate.Asserted, Display: gate.Asserted}
)

func (a *Approver) Info() gate.ApproverInfo {
	return gate.ApproverInfo{ID: a.ID, Kind: "test", Label: a.ID, Max: a.Grade}
}
func (a *Approver) Usable(context.Context, string) (bool, error) { return true, nil }
func (a *Approver) Start(context.Context, *gate.Session) (any, error) {
	return map[string]bool{"ok": true}, nil
}
func (a *Approver) Complete(_ context.Context, s *gate.Session, _ json.RawMessage) (gate.Outcome, error) {
	return gate.Outcome{Status: gate.StatusApproved, Challenge: s.Challenge, Grade: a.Grade, Evidence: json.RawMessage(`{"test":true}`)}, nil
}
func (a *Approver) Poll(context.Context, *gate.Session) (gate.Outcome, error) {
	return gate.Outcome{}, gate.ErrUnsupported
}
func (a *Approver) Cancel(context.Context, *gate.Session) {}

// UserHeader is an identity source for tests: the X-User header, signed in just now.
func UserHeader(r *http.Request) (gate.Identity, error) {
	u := r.Header.Get("X-User")
	if u == "" {
		return gate.Identity{}, errors.New("anonymous")
	}
	return gate.Identity{Subject: u, AuthTime: time.Now()}, nil
}

// Do sends one request to h.
func Do(h http.Handler, method, target, user, contentType, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
	if user != "" {
		r.Header.Set("X-User", user)
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// Problem is the wetsign part of a problem response.
type Problem struct {
	Type    string `json:"type"`
	Wetsign struct {
		Code     string `json:"code"`
		Approval struct {
			ID        string `json:"id"`
			Challenge string `json:"challenge"`
			Summary   gate.Summary
			Required  gate.Requirement
		} `json:"approval"`
	} `json:"wetsign"`
}

// Parse reads a problem response.
func Parse(w *httptest.ResponseRecorder) Problem {
	var p Problem
	b, _ := io.ReadAll(w.Result().Body)
	_ = json.Unmarshal(b, &p)
	return p
}

// Approve walks start and complete on the gate's own endpoints (served by api) for an approval and returns the
// retry token.
func Approve(t *testing.T, api http.Handler, origin, approvalID, user, approver string) string {
	t.Helper()
	base := origin + "/.wetsign/approvals/" + approvalID
	if w := Do(api, "POST", base+"/start", user, "application/json", `{"approver":"`+approver+`"}`, "Origin", origin); w.Code != 200 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	w := Do(api, "POST", base+"/complete", user, "application/json", `{"approver":"`+approver+`","response":{}}`, "Origin", origin)
	var out struct {
		Token string `json:"retry_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || out.Token == "" {
		t.Fatalf("complete: %d %s", w.Code, w.Body)
	}
	return out.Token
}
