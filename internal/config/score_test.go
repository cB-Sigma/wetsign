package config

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/engine"
	"github.com/cB-Sigma/wetsign/gate"
)

func TestScoreSettingsAreChecked(t *testing.T) {
	base := "site: S\nmode: proxy\norigins: [\"https://portal.example\"]\nupstream: http://app\nidentity: {header: {subject: X-User}}\n"
	good := base + "score:\n  sources:\n  - {type: turnstile, secret_env: TS, hostnames: [portal.example]}\n"
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(base + "score: {builtin: true}\n")); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"unknown type":            strings.Replace(good, "turnstile", "funcaptcha", 1),
		"no secret":               strings.Replace(good, "secret_env: TS, ", "", 1),
		"two secrets":             strings.Replace(good, "secret_env: TS", "secret_env: TS, secret_file: /run/s", 1),
		"no hostnames":            strings.Replace(good, ", hostnames: [portal.example]", "", 1),
		"empty hostnames":         strings.Replace(good, "[portal.example]", "[]", 1),
		"a URL as hostname":       strings.Replace(good, "[portal.example]", "[\"https://portal.example\"]", 1),
		"site_key off hcaptcha":   strings.Replace(good, "hostnames:", "site_key: k, hostnames:", 1),
		"unknown setting":         strings.Replace(good, "hostnames:", "remoteip: true, hostnames:", 1),
		"builtin off, no sources": base + "score: {builtin: false}\n",
		"bad max_age":             strings.Replace(good, "hostnames:", "max_age: soon, hostnames:", 1),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A secret that is not there is an error at build, and the error does not show a secret.
	f, err := Parse([]byte(strings.Replace(good, "secret_env: TS", "secret_env: WETSIGN_TEST_UNSET_SECRET", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if srv, err := Build(context.Background(), f, quiet()); err == nil {
		srv.Close()
		t.Fatal("built with an empty secret")
	}
	t.Setenv("WETSIGN_TEST_TS", "x")
	f, err = Parse([]byte(strings.Replace(good, "secret_env: TS", "secret_env: WETSIGN_TEST_TS, endpoint: \"http://captcha.example/siteverify\"", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if srv, err := Build(context.Background(), f, quiet()); err == nil {
		srv.Close()
		t.Fatal("built with a plain-http endpoint off the loopback interface")
	}
	f, err = Parse([]byte(strings.Replace(good, "secret_env: TS", "secret_file: "+t.TempDir()+"/missing", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if srv, err := Build(context.Background(), f, quiet()); err == nil {
		srv.Close()
		t.Fatal("built with a missing secret file")
	}
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeTurnstile answers every siteverify call: the token "good" passes, anything else is refused.
type fakeTurnstile struct {
	mu    sync.Mutex
	calls int
	host  string
}

func (f *fakeTurnstile) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.calls++
	f.host = r.URL.Host
	f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(raw))
	body := `{"success":false,"error-codes":["invalid-input-response"]}`
	if form.Get("secret") == "ts-secret" && form.Get("response") == "good" && form.Get("remoteip") == "" {
		body = `{"success":true,"hostname":"portal.example","challenge_ts":"` + time.Now().UTC().Format(time.RFC3339) + `"}`
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func withFakeTurnstile(t *testing.T) *fakeTurnstile {
	f := &fakeTurnstile{}
	scoreHTTPClient = &http.Client{Transport: f}
	t.Cleanup(func() { scoreHTTPClient = nil })
	t.Setenv("WETSIGN_TEST_TURNSTILE", "ts-secret")
	return f
}

const scoreSection = `score:
  builtin: false
  sources:
  - {type: turnstile, secret_env: WETSIGN_TEST_TURNSTILE, hostnames: [portal.example]}
`

func TestTheCaptchaTokenDecidesInProxyMode(t *testing.T) {
	fake := withFakeTurnstile(t)
	var seen []string
	app := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get(gate.HeaderCaptcha))
	}))
	defer app.Close()
	doc := "site: S\nmode: proxy\norigins: [\"https://portal.example\"]\nupstream: " + app.URL + "\nidentity: {header: {subject: X-User}}\n" +
		"routes: [{match: POST /api/note, tier: 1, message: Save a note, when: suspected}]\n" + scoreSection
	f, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Build(context.Background(), f, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	send := func(path, token string) int {
		r := httptest.NewRequest("POST", "https://portal.example"+path, strings.NewReader(`{}`))
		r.Header.Set("X-User", "alice")
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set(gate.HeaderCaptcha, token)
		}
		w := httptest.NewRecorder()
		srv.Public.ServeHTTP(w, r)
		return w.Code
	}
	if code := send("/api/note", "good"); code != 200 || len(seen) != 1 || seen[0] != "" {
		t.Fatalf("good token: %d, the application saw %q", code, seen)
	}
	if fake.host != "challenges.cloudflare.com" {
		t.Fatalf("asked %q", fake.host)
	}
	if code := send("/api/note", "bad"); code == 200 || len(seen) != 1 {
		t.Fatalf("refused token: %d", code)
	}
	calls := fake.calls
	if code := send("/api/note", ""); code == 200 || len(seen) != 1 || fake.calls != calls {
		t.Fatalf("no token: %d, provider calls %d -> %d", code, calls, fake.calls)
	}
	// Not forwarded on an ungated request either.
	if code := send("/other", "good"); code != 200 || len(seen) != 2 || seen[1] != "" {
		t.Fatalf("ungated: %d, the application saw %q", code, seen)
	}
}

func TestTheCaptchaTokenDecidesInAuthorizerMode(t *testing.T) {
	withFakeTurnstile(t)
	doc := "site: S\nmode: authorizer\norigins: [\"https://portal.example\"]\nauthorizer: {dialect: envoy, listen: \"127.0.0.1:0\"}\n" +
		"identity: {header: {subject: X-User}}\nroutes: [{match: POST /api/note, tier: 1, message: Save a note, when: suspected}]\n" + scoreSection
	f, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Build(context.Background(), f, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	send := func(token string) int {
		r := httptest.NewRequest("POST", "http://wetsign:9090/api/note", strings.NewReader(`{}`))
		r.Host = "portal.example"
		r.Header.Set("X-User", "alice")
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set(gate.HeaderCaptcha, token)
		}
		w := httptest.NewRecorder()
		srv.Check.ServeHTTP(w, r)
		return w.Code
	}
	if code := send("good"); code != 200 {
		t.Fatalf("good token: %d", code)
	}
	if code := send("bad"); code == 200 {
		t.Fatal("refused token allowed")
	}
	if code := send(""); code == 200 {
		t.Fatal("no token allowed")
	}
}

func TestTheCaptchaTokenDecidesInEngineMode(t *testing.T) {
	withFakeTurnstile(t)
	doc := "site: S\nmode: engine\norigins: [\"https://portal.example\"]\n" + scoreSection
	f, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	f.EngineSecret = strings.Repeat("k", 40)
	srv, err := Build(context.Background(), f, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	send := func(token string) engine.CheckResponse {
		var in engine.CheckRequest
		in.Request.Method, in.Request.Host, in.Request.Path = "POST", "portal.example", "/api/note"
		in.Request.Headers = map[string][]string{"content-type": {"application/json"}}
		if token != "" {
			in.Request.Headers["wetsign-captcha"] = []string{token}
		}
		in.Request.Body = base64.StdEncoding.EncodeToString([]byte(`{}`))
		in.Identity.Subject = "alice"
		in.Route.Tier, in.Route.Message, in.Route.Risk, in.Route.When = 1, "Save a note", "other", "suspected"
		raw, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", "http://127.0.0.1/v1/check", strings.NewReader(string(raw)))
		r.Header.Set("Authorization", "Bearer "+f.EngineSecret)
		w := httptest.NewRecorder()
		srv.Public.ServeHTTP(w, r)
		var out engine.CheckResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return out
	}
	if out := send("good"); out.Decision != "release" || out.Release == nil || !out.Release.Passed {
		t.Fatalf("good token: %+v", out)
	} else {
		for _, h := range out.Release.Headers {
			if strings.EqualFold(h.Label, gate.HeaderCaptcha) {
				t.Fatal("the token is in the released headers")
			}
		}
	}
	if out := send("bad"); out.Decision != "deny" {
		t.Fatalf("refused token: %+v", out)
	}
	if out := send(""); out.Decision != "deny" {
		t.Fatalf("no token: %+v", out)
	}
}
