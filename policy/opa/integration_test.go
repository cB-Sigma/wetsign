package opa_test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/policy/opa"
)

const opaImage = "openpolicyagent/opa:latest"

func docker(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	cmd := exec.Command("docker", args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker %s: %v: %s", args[0], err, errb.String())
	}
	return strings.TrimSpace(out.String())
}

// TestIntegrationOPA runs the example policy in a real OPA server in a local container. It runs only with
// WETSIGN_INTEGRATION=1 and Docker available.
func TestIntegrationOPA(t *testing.T) {
	if os.Getenv("WETSIGN_INTEGRATION") != "1" {
		t.Skip("set WETSIGN_INTEGRATION=1 to run against a real OPA in Docker")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not available")
	}
	rego, err := os.ReadFile("../../examples/policy/wetsign.rego")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(docker(t, "run", "--rm", opaImage, "version"), "\n") {
		if strings.HasPrefix(line, "Version:") {
			t.Logf("OPA %s (%s)", strings.TrimSpace(strings.TrimPrefix(line, "Version:")), opaImage)
		}
	}
	// Decision logging to the console makes OPA return a decision_id, which becomes the decision's Ref.
	id := docker(t, "run", "-d", "--rm", "-p", "127.0.0.1::8181", opaImage,
		"run", "--server", "--addr", ":8181", "--set", "decision_logs.console=true")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	hostPort := strings.Split(docker(t, "port", id, "8181"), "\n")[0]
	base := "http://" + hostPort

	hc := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := hc.Get(base + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("OPA did not become healthy: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	req, _ := http.NewRequest(http.MethodPut, base+"/v1/policies/wetsign", bytes.NewReader(rego))
	req.Header.Set("Content-Type", "text/plain")
	resp, err := hc.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("loading the example policy: %v %v", err, resp)
	}
	resp.Body.Close()

	p, err := opa.New(opa.Config{URL: base, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(subject, risk, amount string, approval *gate.PolicyApproval) (gate.PolicyDecision, error) {
		in := input(approval)
		in.Action.Subject, in.Action.Summary.Risk = subject, risk
		in.Action.Summary.Fields = []gate.Field{{Label: "amount", Value: amount}}
		return p.Evaluate(context.Background(), in)
	}
	cases := []struct {
		name                  string
		subject, risk, amount string
		approval              *gate.PolicyApproval
		deny                  bool
		require               gate.Requirement
	}{
		{"small payment: allow, no raise", "alice", "payment", "500", nil, false, gate.Requirement{}},
		{"large payment: raise to 3", "alice", "payment", "20000", nil, false, gate.Requirement{Tier: gate.TierPresenceDisplay}},
		{"unreadable amount: raise to 3", "alice", "payment", "5,000", nil, false, gate.Requirement{Tier: gate.TierPresenceDisplay}},
		{"large payment at release: still raised", "alice", "payment", "20000", evidence, false, gate.Requirement{Tier: gate.TierPresenceDisplay}},
		{"delete: verified separation", "alice", "delete", "", nil, false, gate.Requirement{Tier: gate.TierPresence, VerifiedSeparation: true}},
		{"blocked subject: deny", "mallory@example.com", "submit", "", nil, true, gate.Requirement{}},
		{"blocked subject at release: deny", "mallory@example.com", "payment", "1", evidence, true, gate.Requirement{}},
	}
	for _, c := range cases {
		d, err := ask(c.subject, c.risk, c.amount, c.approval)
		if err != nil || d.Deny != c.deny || d.Require != c.require {
			t.Errorf("%s: %+v %v", c.name, d, err)
			continue
		}
		if d.Ref == "" {
			t.Errorf("%s: no decision_id", c.name)
		}
		t.Logf("pass: %s (decision %s)", c.name, d.Ref)
	}

	// A path no rule defines: OPA answers {} and that must never mean allow.
	undefined, err := opa.New(opa.Config{URL: base, Path: "wetsign/no_such_rule"})
	if err != nil {
		t.Fatal(err)
	}
	if d, err := undefined.Evaluate(context.Background(), input(nil)); err == nil {
		t.Errorf("undefined document: no error: %+v", d)
	} else {
		t.Logf("pass: undefined document refused: %v", err)
	}

	// OPA stopped: every ask is an error.
	docker(t, "stop", "-t", "1", id)
	if d, err := ask("alice", "payment", "500", nil); err == nil {
		t.Errorf("OPA stopped: no error: %+v", d)
	} else {
		t.Logf("pass: OPA stopped refused: %v", err)
	}
}
