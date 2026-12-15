package config

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestTheExampleConfigurationBuilds(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/whoami" {
			if r.Header.Get("Cookie") != "sid=alice" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"sub":"alice","auth_time":1797346800}`)
			return
		}
		_, _ = io.WriteString(w, "app")
	}))
	defer app.Close()
	raw, err := os.ReadFile("../../examples/config/proxy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(raw), "http://app:3000", app.URL)
	doc = strings.Replace(doc, "/var/lib/wetsign/credentials.json", t.TempDir()+"/creds.json", 1)
	f, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	do := func(method, path, cookie, ct, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://portal.example"+path, strings.NewReader(body))
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		w := httptest.NewRecorder()
		srv.Public.ServeHTTP(w, r)
		return w
	}
	if w := do("GET", "/", "", "", ""); w.Code != 200 || w.Body.String() != "app" {
		t.Fatalf("passthrough: %d %s", w.Code, w.Body)
	}
	if w := do("DELETE", "/api/projects/harbor", "", "", ""); w.Code != 403 {
		t.Fatalf("anonymous gated request: %d", w.Code)
	}
	w := do("DELETE", "/api/projects/harbor", "sid=alice", "", "")
	if w.Code != 401 || !strings.Contains(w.Body.String(), "Delete project harbor permanently") {
		t.Fatalf("challenge: %d %s", w.Code, w.Body)
	}
	w = do("POST", "/api/projects/atlas/admins", "sid=alice", "application/json", `{"email":"sam@example.com"}`)
	if w.Code != 401 || !strings.Contains(w.Body.String(), "Add sam@example.com as an admin of atlas") {
		t.Fatalf("challenge: %d %s", w.Code, w.Body)
	}
	// No hardware keys are configured, so the route that needs one is refused, not downgraded.
	if w := do("POST", "/api/workspace/transfer", "sid=alice", "application/x-www-form-urlencoded", "member=ben"); w.Code != 403 || !strings.Contains(w.Body.String(), "no_approver") {
		t.Fatalf("delete without hardware keys: %d %s", w.Code, w.Body)
	}
}

func TestBadConfigurationsAreRefused(t *testing.T) {
	base := "site: S\nmode: proxy\norigins: [\"https://a.example\"]\nupstream: http://app\nidentity: {header: {subject: X-User}}\n"
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"unknown key":         base + "polcy: {}\n",
		"no site":             strings.Replace(base, "site: S\n", "", 1),
		"no identity":         strings.Replace(base, "identity: {header: {subject: X-User}}\n", "", 1),
		"two identities":      base[:strings.Index(base, "identity")] + "identity: {header: {subject: X-User}, endpoint: {url: http://x}}\n",
		"bad mode":            strings.Replace(base, "mode: proxy", "mode: sidecar", 1),
		"tier 0":              base + "routes: [{match: POST /a, tier: 0, message: x}]\n",
		"tier 4":              base + "routes: [{match: POST /a, tier: 4, message: x}]\n",
		"cap out of range":    base + "caps: {passkey: 4}\n",
		"two policies":        base + "policy: {opa: {url: http://o}, authzen: {url: http://a}}\n",
		"receipts both":       base + "receipts: {key_file: k, transit: {address: http://v, key: k}}\n",
		"builtin without rp":  base + "approvers: {builtin: {}}\n",
		"authorizer in proxy": base + "authorizer: {dialect: envoy, listen: \":9000\"}\n",
		"bad duration":        base + "challenge_ttl: soon\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Checked at build: a route whose summary does not compile, a cap for an approver that does not exist.
	for name, extra := range map[string]string{
		"route without a message": "routes: [{match: POST /a, tier: 1}]\n",
		"cap for nobody":          "caps: {nobody: 1}\n",
		"no audit sink":           "audit: {stdout: false}\n",
	} {
		f, err := Parse([]byte(base + extra))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if srv, err := Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
			srv.Close()
			t.Errorf("%s: built", name)
		}
	}
}
