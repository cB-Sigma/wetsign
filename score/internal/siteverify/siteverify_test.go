package siteverify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

var now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

// fake is an in-process stand-in for a siteverify API.
type fake struct {
	mu     sync.Mutex
	status int
	body   string
	calls  int
	form   url.Values
	ctype  string
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.ctype = r.Header.Get("Content-Type")
	_ = r.ParseForm()
	f.form = r.PostForm
	if f.status != 0 {
		w.WriteHeader(f.status)
	}
	_, _ = w.Write([]byte(f.body))
}

func setup(t *testing.T, mod func(*Config)) (*Verifier, *fake, *httptest.Server) {
	t.Helper()
	f := &fake{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	cfg := Config{Endpoint: srv.URL + "/siteverify", Secret: "s3cret", Hostnames: []string{"Portal.Example"},
		Now: func() time.Time { return now }}
	if mod != nil {
		mod(&cfg)
	}
	v, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v, f, srv
}

func req(token ...string) *http.Request {
	r := httptest.NewRequest("POST", "http://portal.example/pay", nil)
	r.RemoteAddr = "203.0.113.9:4000"
	for _, tok := range token {
		r.Header.Add(gate.HeaderCaptcha, tok)
	}
	return r
}

func TestAGoodTokenPassesAndOnlySecretAndTokenAreSent(t *testing.T) {
	v, f, _ := setup(t, func(c *Config) { c.Extra = url.Values{"sitekey": {"site-1"}} })
	f.body = `{"success":true,"hostname":"portal.example","challenge_ts":"2026-12-15T09:59:30Z","score":0.9}`
	rep, why := v.Verify(context.Background(), req("tok-1"))
	if why != "" || rep.Score == nil || *rep.Score != 0.9 {
		t.Fatalf("good token refused: %q %+v", why, rep)
	}
	if f.ctype != "application/x-www-form-urlencoded" {
		t.Fatalf("content type %q", f.ctype)
	}
	if f.form.Get("secret") != "s3cret" || f.form.Get("response") != "tok-1" || f.form.Get("sitekey") != "site-1" || len(f.form) != 3 {
		t.Fatalf("sent %v; the end user's IP or anything else must not be sent", f.form)
	}
	// Single use on the provider's side: the same token is asked about again, never answered from a cache.
	_, _ = v.Verify(context.Background(), req("tok-1"))
	if f.calls != 2 {
		t.Fatalf("calls = %d, want 2 (no caching)", f.calls)
	}
}

func TestEverythingElseFailsClosed(t *testing.T) {
	good := `"success":true,"hostname":"portal.example","challenge_ts":"2026-12-15T09:59:30Z"`
	long := strings.Repeat("a", MaxToken+1)
	cases := []struct {
		name   string
		mod    func(*Config)
		status int
		body   string
		token  []string
		want   string
		noCall bool
	}{
		{name: "no token", token: nil, want: MissingToken, noCall: true},
		{name: "empty token", token: []string{""}, want: MissingToken, noCall: true},
		{name: "two tokens", token: []string{"a", "b"}, want: MissingToken, noCall: true},
		{name: "oversized token", token: []string{long}, want: MissingToken, noCall: true},
		{name: "success false", body: `{"success":false,"error-codes":["invalid-input-response"]}`, want: Rejected},
		{name: "success missing", body: `{"hostname":"portal.example","challenge_ts":"2026-12-15T09:59:30Z"}`, want: Rejected},
		{name: "server error", status: 500, body: `{` + good + `}`, want: Unavailable},
		{name: "redirect not followed", status: 302, body: `{` + good + `}`, want: Unavailable},
		{name: "malformed JSON", body: `{"success":tru`, want: Unavailable},
		{name: "not JSON", body: `<html>ok</html>`, want: Unavailable},
		{name: "oversized reply", body: `{` + good + `,"x":"` + strings.Repeat("a", maxReply) + `"}`, want: Unavailable},
		{name: "wrong hostname", body: `{"success":true,"hostname":"evil.example","challenge_ts":"2026-12-15T09:59:30Z"}`, want: WrongHostname},
		{name: "no hostname", body: `{"success":true,"challenge_ts":"2026-12-15T09:59:30Z"}`, want: WrongHostname},
		{name: "hostname not provided", body: `{"success":true,"hostname":"not-provided","challenge_ts":"2026-12-15T09:59:30Z"}`, want: WrongHostname},
		{name: "wrong action", mod: func(c *Config) { c.Action = "pay" }, body: `{` + good + `,"action":"login"}`, want: WrongAction},
		{name: "missing action", mod: func(c *Config) { c.Action = "pay" }, body: `{` + good + `}`, want: WrongAction},
		{name: "no timestamp", body: `{"success":true,"hostname":"portal.example"}`, want: Stale},
		{name: "unreadable timestamp", body: `{"success":true,"hostname":"portal.example","challenge_ts":"yesterday"}`, want: Stale},
		{name: "too old", body: `{"success":true,"hostname":"portal.example","challenge_ts":"2026-12-15T09:57:59Z"}`, want: Stale},
		{name: "too old for a short max age", mod: func(c *Config) { c.MaxAge = 10 * time.Second }, body: `{` + good + `}`, want: Stale},
		{name: "from the future", body: `{"success":true,"hostname":"portal.example","challenge_ts":"2026-12-15T10:05:00Z"}`, want: Stale},
		{name: "score above 1", body: `{` + good + `,"score":1.5}`, want: BadScore},
		{name: "score below 0", body: `{` + good + `,"score":-0.1}`, want: BadScore},
		{name: "score not a number", body: `{` + good + `,"score":"0.9"}`, want: Unavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, f, _ := setup(t, c.mod)
			f.status, f.body = c.status, c.body
			tok := c.token
			if tok == nil && !c.noCall {
				tok = []string{"tok"}
			}
			_, why := v.Verify(context.Background(), req(tok...))
			if why != c.want {
				t.Fatalf("reason %q, want %q", why, c.want)
			}
			if c.noCall && f.calls != 0 {
				t.Fatalf("the provider was asked about a token that was refused before")
			}
		})
	}
}

func TestTimestampsInTheProvidersFormats(t *testing.T) {
	for _, ts := range []string{"2026-12-15T09:59:30Z", "2026-12-15T09:59:30.096Z", "2026-12-15T10:59:30+01:00", "2026-12-15T09:59:30+0000", "2026-12-15T09:59:30.123456Z"} {
		v, f, _ := setup(t, nil)
		f.body = `{"success":true,"hostname":"portal.example","challenge_ts":"` + ts + `"}`
		if _, why := v.Verify(context.Background(), req("tok")); why != "" {
			t.Errorf("%s: %q", ts, why)
		}
	}
}

func TestAnUnreachableOrSlowProviderIsUnavailable(t *testing.T) {
	v, _, srv := setup(t, nil)
	srv.Close()
	if _, why := v.Verify(context.Background(), req("tok")); why != Unavailable {
		t.Fatalf("closed server: %q", why)
	}
	stop := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	defer slow.Close()
	defer close(stop)
	v2, err := New(Config{Endpoint: slow.URL, Secret: "s", Hostnames: []string{"portal.example"}, Timeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, why := v2.Verify(context.Background(), req("tok")); why != Unavailable || time.Since(start) > 2*time.Second {
		t.Fatalf("slow server: %q after %s", why, time.Since(start))
	}
}

func TestAnInjectedClientStillFollowsNoRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"hostname":"portal.example","challenge_ts":"2026-12-15T09:59:30Z"}`))
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	v, err := New(Config{Endpoint: redirect.URL, Secret: "s", Hostnames: []string{"portal.example"}, HTTPClient: &http.Client{},
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, why := v.Verify(context.Background(), req("tok")); why != Unavailable {
		t.Fatalf("a redirect was followed: %q", why)
	}
}

func TestConfigurationIsChecked(t *testing.T) {
	ok := Config{Endpoint: "https://api.example/siteverify", Secret: "s", Hostnames: []string{"portal.example"}}
	if _, err := New(ok); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"no secret":       func(c *Config) { c.Secret = "" },
		"no hostnames":    func(c *Config) { c.Hostnames = nil },
		"empty hostname":  func(c *Config) { c.Hostnames = []string{" "} },
		"hostname is URL": func(c *Config) { c.Hostnames = []string{"https://portal.example"} },
		"plain http":      func(c *Config) { c.Endpoint = "http://api.example/siteverify" },
		"not a URL":       func(c *Config) { c.Endpoint = "siteverify" },
		"negative age":    func(c *Config) { c.MaxAge = -time.Second },
	} {
		c := ok
		mod(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: the error shows the secret", name)
		}
	}
}
