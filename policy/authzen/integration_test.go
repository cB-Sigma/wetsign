package authzen_test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/policy/authzen"
)

// cerbosImage is a decision point that serves the AuthZEN evaluation endpoint. It is used here as "an AuthZEN
// decision point you may already run", not as a requirement.
const cerbosImage = "ghcr.io/cerbos/cerbos:latest"

// A plain allow-or-deny policy: Cerbos answers AuthZEN with a bare boolean and puts its own data under
// context["cerbos.response"], never under context.wetsign, so it can allow and deny but cannot raise a tier.
const cerbosPolicy = `apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: default
  resource: wetsign_action
  rules:
    - actions: ["post"]
      effect: EFFECT_ALLOW
      roles: ["*"]
    - actions: ["post"]
      effect: EFFECT_DENY
      roles: ["*"]
      condition:
        match:
          expr: request.principal.id == "mallory@example.com"
`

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

// TestIntegrationAuthZENCerbos asks a real AuthZEN decision point (Cerbos in a local container) through the
// adapter and through a gate. It runs only with WETSIGN_INTEGRATION=1 and Docker available.
func TestIntegrationAuthZENCerbos(t *testing.T) {
	if os.Getenv("WETSIGN_INTEGRATION") != "1" {
		t.Skip("set WETSIGN_INTEGRATION=1 to run against a real decision point in Docker")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not available")
	}
	t.Logf("Cerbos %s (%s)", strings.SplitN(docker(t, "run", "--rm", cerbosImage, "--version"), "\n", 2)[0], cerbosImage)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "wetsign.yaml"), []byte(cerbosPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	id := docker(t, "run", "-d", "--rm", "-v", dir+":/policies:ro", "-p", "127.0.0.1::3592", cerbosImage)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	base := "http://" + strings.Split(docker(t, "port", id, "3592"), "\n")[0]
	hc := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := hc.Get(base + "/_cerbos/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("Cerbos did not become healthy: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}

	p, err := authzen.New(authzen.Config{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, ap := range []*gate.PolicyApproval{nil, evidence} {
		d, err := p.Evaluate(ctx, input(ap))
		if err != nil || d.Deny || d.Require != (gate.Requirement{}) || d.Ref == "" {
			t.Errorf("allow (approval %v): %+v %v", ap != nil, d, err)
		}
		in := input(ap)
		in.Action.Subject = "mallory@example.com"
		d, err = p.Evaluate(ctx, in)
		if err != nil || !d.Deny {
			t.Errorf("deny (approval %v): %+v %v", ap != nil, d, err)
		}
	}
	t.Log("pass: allow and deny in both phases")

	// A resource type the decision point has no policy for is not allowed.
	other, _ := authzen.New(authzen.Config{URL: base, ResourceType: "no_such_kind"})
	if d, err := other.Evaluate(ctx, input(nil)); err != nil || !d.Deny {
		t.Errorf("unknown resource type: %+v %v", d, err)
	}
	t.Log("pass: unknown resource type denied")

	// Through a gate: the allowed subject's action runs after approval at the route's own tier; the blocked one
	// is refused before any challenge.
	s := newSite(t, p)
	c := parse(s.do("POST", "/pay", "5000"))
	if c.Wetsign.Approval.Required.Tier != gate.TierFriction {
		t.Fatalf("challenge: %+v", c)
	}
	tok := s.approve(c.Wetsign.Approval.ID, "passkey")
	if w := s.do("POST", "/pay", "5000", gate.HeaderApproval, tok); w.Code != 200 {
		t.Fatalf("release: %d %s", w.Code, w.Body)
	}
	r := s.do("POST", "/pay", "5000", "X-User", "mallory@example.com")
	if parse(r).Wetsign.Code != "policy_denied" {
		t.Fatalf("blocked subject: %d %s", r.Code, r.Body)
	}
	t.Log("pass: gate challenge, approval and release; blocked subject refused")

	docker(t, "stop", "-t", "1", id)
	if d, err := p.Evaluate(ctx, input(nil)); err == nil {
		t.Errorf("decision point stopped: no error: %+v", d)
	}
	t.Log("pass: decision point stopped refused")
}
