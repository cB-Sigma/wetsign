package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/approver/byo"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/httpsig"
)

func session() *gate.Session {
	ch := make([]byte, 32)
	_, _ = rand.Read(ch)
	return &gate.Session{ApprovalID: "ap1", Challenge: ch, ActionDigest: make([]byte, 32), ExpiresAt: time.Now().Add(time.Minute),
		Required: gate.Requirement{Tier: gate.TierPresenceDisplay},
		Action:   gate.Action{Subject: "alice", Host: "portal.test", Summary: gate.Summary{Message: "Pay \x1b[2Jnobody", Risk: "payment", Fields: []gate.Field{{Label: "Amount", Value: "5"}}}}}
}

// The reference service and the gate's client agree on the contract, signatures included.
func TestReferenceServiceWithClient(t *testing.T) {
	gk, _ := httpsig.NewKey()
	_, signer, _ := ed25519.GenerateKey(rand.Reader)
	var out bytes.Buffer
	answer := "y\n"
	svc := newService(gk.Lookup(), signer, func(r request, fp string) bool {
		return terminal(bufio.NewReader(strings.NewReader(answer)), &out)(r, fp)
	})
	srv := httptest.NewServer(svc.routes())
	defer srv.Close()
	a, err := byo.New(context.Background(), byo.Config{BaseURL: srv.URL, Tier: gate.TierPresenceDisplay, Key: gk,
		VerifyKey: signer.Public().(ed25519.PublicKey), RequireDifferentApprover: true})
	if err != nil {
		t.Fatal(err)
	}
	poll := func(s *gate.Session) gate.Outcome {
		t.Helper()
		for range 100 {
			o, err := a.Poll(context.Background(), s)
			if err != nil {
				t.Fatal(err)
			}
			if o.Status != gate.StatusPending {
				return o
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("still pending")
		return gate.Outcome{}
	}
	s := session()
	if _, err := a.Start(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	o := poll(s)
	if o.Status != gate.StatusApproved || o.Grade.Binding != gate.Verified || o.Grade.Tier != 3 {
		t.Fatalf("outcome: %+v", o)
	}
	if !strings.Contains(out.String(), "Action: Pay [2Jnobody (payment)") || strings.Contains(out.String(), "\x1b") {
		t.Fatalf("terminal output: %q", out.String())
	}
	answer = "n\n"
	s2 := session()
	if _, err := a.Start(context.Background(), s2); err != nil {
		t.Fatal(err)
	}
	if o := poll(s2); o.Status != gate.StatusDenied {
		t.Fatalf("denied: %+v", o)
	}
}

func TestReferenceServiceRefusesUnsignedAndReplayed(t *testing.T) {
	gk, _ := httpsig.NewKey()
	_, signer, _ := ed25519.GenerateKey(rand.Reader)
	svc := newService(gk.Lookup(), signer, func(request, string) bool { return true })
	srv := httptest.NewServer(svc.routes())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/capabilities")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", srv.URL+"/capabilities", nil)
	if err := httpsig.Sign(req, gk.Private, httpsig.Params{Components: []string{"@method", "@authority", "@path", "@query"},
		Created: time.Now(), KeyID: gk.ID, Nonce: "n1", Tag: "wetsign-approver"}); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{200, 401} {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("attempt %d: %d", i, resp.StatusCode)
		}
	}
}
