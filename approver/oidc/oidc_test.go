package oidc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
)

const (
	origin   = "https://portal.test"
	clientID = "portal"
	secret   = "s3cret"
	acrKey   = "urn:test:loa:key"
)

// fakeIDP is an in-process OpenID provider: discovery, keys, authorize, PAR and token endpoints. It mints ID
// tokens whose claims a test can change.
type fakeIDP struct {
	t       *testing.T
	srv     *httptest.Server
	key     *rsa.PrivateKey
	other   *rsa.PrivateKey // signs "bad signature" tokens under the same key ID
	mu      sync.Mutex
	codes   map[string]url.Values
	pushed  map[string]url.Values
	authReq []url.Values // every authorization request as the provider saw it
	parUsed int
	// Settings a test can change.
	advertisePAR bool
	user         string
	denyLogin    bool
	tokenStatus  int
	badSignature bool
	mint         func(req url.Values, claims map[string]any)
}

func newIDP(t *testing.T) *fakeIDP {
	t.Helper()
	k1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIDP{t: t, key: k1, other: k2, codes: map[string]url.Values{}, pushed: map[string]url.Values{}, advertisePAR: true, user: "alice"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("GET /jwks", f.jwks)
	mux.HandleFunc("GET /authorize", f.authorize)
	mux.HandleFunc("POST /par", f.par)
	mux.HandleFunc("POST /token", f.token)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIDP) discovery(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := map[string]any{
		"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize", "token_endpoint": f.srv.URL + "/token",
		"jwks_uri": f.srv.URL + "/jwks", "response_types_supported": []string{"code"},
		"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
	}
	if f.advertisePAR {
		d["pushed_authorization_request_endpoint"] = f.srv.URL + "/par"
	}
	_ = json.NewEncoder(w).Encode(d)
}

func (f *fakeIDP) jwks(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
}

func clientAuth(r *http.Request) bool {
	u, p, ok := r.BasicAuth()
	return ok && u == clientID && p == secret
}

func (f *fakeIDP) par(w http.ResponseWriter, r *http.Request) {
	if !clientAuth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	uri := "urn:ietf:params:oauth:request_uri:" + rnd()
	f.mu.Lock()
	f.pushed[uri] = r.PostForm
	f.parUsed++
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"request_uri": uri, "expires_in": 60})
}

func rnd() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return b64.EncodeToString(b)
}

func (f *fakeIDP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f.mu.Lock()
	defer f.mu.Unlock()
	if uri := q.Get("request_uri"); uri != "" {
		p, ok := f.pushed[uri]
		if !ok || q.Get("client_id") != clientID || len(q) != 2 {
			http.Error(w, "bad request_uri", http.StatusBadRequest)
			return
		}
		delete(f.pushed, uri)
		q = p
	}
	f.authReq = append(f.authReq, q)
	if q.Get("client_id") != clientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	cb, _ := url.Parse(q.Get("redirect_uri"))
	out := url.Values{"state": {q.Get("state")}}
	if f.denyLogin {
		out.Set("error", "access_denied")
	} else {
		code := rnd()
		f.codes[code] = q
		out.Set("code", code)
	}
	cb.RawQuery = out.Encode()
	http.Redirect(w, r, cb.String(), http.StatusFound)
}

func (f *fakeIDP) token(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tokenStatus != 0 {
		http.Error(w, "boom", f.tokenStatus)
		return
	}
	if !clientAuth(r) {
		http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	req, ok := f.codes[r.PostForm.Get("code")]
	delete(f.codes, r.PostForm.Get("code")) // codes are single use
	d := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != req.Get("redirect_uri") ||
		b64.EncodeToString(d[:]) != req.Get("code_challenge") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
		return
	}
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": f.srv.URL, "aud": clientID, "azp": clientID, "sub": f.user, "exp": now + 300, "iat": now,
		"auth_time": now, "nonce": req.Get("nonce"), "amr": []string{"hwk", "pin"},
	}
	if v := req.Get("acr_values"); v != "" {
		claims["acr"] = strings.Fields(v)[0]
	}
	if f.mint != nil {
		f.mint(req, claims)
	}
	k := f.key
	if f.badSignature {
		k = f.other
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		f.t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	obj, err := sig.Sign(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	idt, _ := obj.CompactSerialize()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at-" + rnd(), "token_type": "Bearer", "expires_in": 300, "id_token": idt})
}

func (f *fakeIDP) lastAuthRequest() url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.authReq[len(f.authReq)-1]
}

func (f *fakeIDP) set(fn func(f *fakeIDP)) { f.mu.Lock(); fn(f); f.mu.Unlock() }

// world is a gate with OIDC approvers in front of two routes.
type world struct {
	t      *testing.T
	idp    *fakeIDP
	g      *gate.Gate
	srv    http.Handler
	events *syncBuffer
	ran    int
	mu     sync.Mutex
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func baseConfig(idp *fakeIDP) Config {
	return Config{Issuer: idp.srv.URL, ClientID: clientID, ClientSecret: secret, RedirectOrigin: origin,
		ACRValues: []string{acrKey}, Pinned: true}
}

func newWorld(t *testing.T, idp *fakeIDP, cfgs ...Config) *world {
	t.Helper()
	if idp == nil {
		idp = newIDP(t)
	}
	if len(cfgs) == 0 {
		cfgs = []Config{baseConfig(idp)}
	}
	w := &world{t: t, idp: idp, events: &syncBuffer{}}
	var aps []gate.Approver
	for _, c := range cfgs {
		a, err := New(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		aps = append(aps, a)
	}
	g, err := gate.New(gate.Config{
		Site: "Test portal", Approvers: aps, Audit: audit.JSONLines(w.events), Origins: []string{origin},
		Identity: func(r *http.Request) (gate.Identity, error) {
			u := r.Header.Get("X-User")
			if u == "" {
				return gate.Identity{}, errors.New("anonymous")
			}
			return gate.Identity{Subject: u}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	w.g = g
	mux := http.NewServeMux()
	mux.Handle(g.Prefix(), g.Handler())
	sum := func(_ *http.Request, body []byte) (gate.Summary, error) {
		return gate.Summary{Message: "Submit filing " + string(body), Risk: "submit"}, nil
	}
	h := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		w.mu.Lock()
		w.ran++
		w.mu.Unlock()
		_, _ = io.WriteString(rw, "ok")
	})
	mux.Handle("POST /t1", g.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierFriction}, Summarize: sum})(h))
	mux.Handle("POST /t2", g.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierPresence}, Summarize: sum})(h))
	w.srv = mux
	return w
}

func (w *world) do(method, target, user, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if user != "" {
		r.Header.Set("X-User", user)
	}
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	w.srv.ServeHTTP(rec, r)
	return rec
}

func jsonOf(rec *httptest.ResponseRecorder) map[string]any {
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

func codeOf(out map[string]any) string {
	ws, _ := out["wetsign"].(map[string]any)
	c, _ := ws["code"].(string)
	return c
}

type challenge struct{ id, value string }

func (w *world) challenge(path, user string) challenge {
	w.t.Helper()
	rec := w.do("POST", origin+path, user, "x")
	if rec.Code != 401 {
		w.t.Fatalf("expected a challenge, got %d %s", rec.Code, rec.Body)
	}
	a := jsonOf(rec)["wetsign"].(map[string]any)["approval"].(map[string]any)
	return challenge{a["id"].(string), a["challenge"].(string)}
}

// start returns the URL the page would open, or fails the test.
func (w *world) start(c challenge, user, approver string) string {
	w.t.Helper()
	rec := w.do("POST", origin+"/.wetsign/approvals/"+c.id+"/start", user, `{"approver":"`+approver+`"}`)
	if rec.Code != 200 {
		w.t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	return jsonOf(rec)["client"].(map[string]any)["url"].(string)
}

var noFollow = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// authorize opens the URL at the provider and returns where it redirects to.
func (w *world) authorize(u string) *url.URL {
	w.t.Helper()
	resp, err := noFollow.Get(u)
	if err != nil {
		w.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		w.t.Fatalf("authorize: %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		w.t.Fatal(err)
	}
	return loc
}

// callback delivers the provider's redirect to the gate as a top-level navigation would: no Origin, no session.
func (w *world) callback(loc *url.URL) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", loc.String(), nil)
	rec := httptest.NewRecorder()
	w.srv.ServeHTTP(rec, r)
	return rec
}

func (w *world) status(c challenge, user string) (int, map[string]any) {
	rec := w.do("GET", origin+"/.wetsign/approvals/"+c.id, user, "")
	return rec.Code, jsonOf(rec)
}

func (w *world) rejections() string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(w.events.String()), "\n") {
		var e audit.Event
		_ = json.Unmarshal([]byte(line), &e)
		if e.Event == audit.Rejected {
			out = append(out, e.Reason)
		}
	}
	return strings.Join(out, " | ")
}

// approveFlow runs start, authorize and callback, and returns the callback response.
func (w *world) approveFlow(c challenge, approver string) *httptest.ResponseRecorder {
	return w.callback(w.authorize(w.start(c, "alice", approver)))
}

func TestHappyPathWithPAR(t *testing.T) {
	w := newWorld(t, nil)
	c := w.challenge("/t2", "alice")
	u := w.start(c, "alice", "oidc")
	pu, _ := url.Parse(u)
	if q := pu.Query(); len(q) != 2 || q.Get("request_uri") == "" || q.Get("client_id") != clientID {
		t.Fatalf("with PAR the browser URL must carry only client_id and request_uri: %s", u)
	}
	cb := w.callback(w.authorize(u))
	if cb.Code != 200 || !strings.Contains(cb.Body.String(), "Approved") {
		t.Fatalf("callback: %d %s (%s)", cb.Code, cb.Body, w.rejections())
	}
	if csp := cb.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(cb.Body.String(), "<script") {
		t.Fatalf("callback page must be static under a strict CSP: %q", csp)
	}
	req := w.idp.lastAuthRequest()
	want, _ := b64.DecodeString(c.value)
	if req.Get("nonce") != b64.EncodeToString(want) || req.Get("max_age") != "0" || req.Get("prompt") != "login" ||
		req.Get("acr_values") != acrKey || !strings.HasPrefix(req.Get("state"), c.id+".") {
		t.Fatalf("authorization request: %v", req)
	}
	var claims map[string]map[string]map[string]any
	if err := json.Unmarshal([]byte(req.Get("claims")), &claims); err != nil || claims["id_token"]["acr"]["essential"] != true ||
		claims["id_token"]["auth_time"]["essential"] != true {
		t.Fatalf("claims request: %s", req.Get("claims"))
	}
	if strings.Contains(cb.Body.String(), "retry") {
		t.Fatal("the callback page must not carry the retry token")
	}
	// The retry token goes to the session that owns the approval, once.
	if st, _ := w.status(c, "mallory"); st == 200 {
		t.Fatal("another user can read the approval")
	}
	st, out := w.status(c, "alice")
	tok, _ := out["retry_token"].(string)
	if st != 200 || tok == "" || out["state"] != "approved" {
		t.Fatalf("status: %d %v", st, out)
	}
	if _, again := w.status(c, "alice"); again["retry_token"] != nil {
		t.Fatal("retry token issued twice")
	}
	if rec := w.do("POST", origin+"/t2", "alice", "x", gate.HeaderApproval, tok); rec.Code != 200 || w.ran != 1 {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body)
	}
	// The receipt records the asserted grade and the evidence, never the token.
	for _, line := range strings.Split(w.events.String(), "\n") {
		if strings.Contains(line, audit.Released) && strings.Contains(line, "eyJ") && strings.Contains(line, "at-") {
			t.Fatal("token material in the audit stream")
		}
	}
}

func TestHappyPathWithoutPAR(t *testing.T) {
	idp := newIDP(t)
	idp.advertisePAR = false
	w := newWorld(t, idp)
	c := w.challenge("/t1", "alice")
	u := w.start(c, "alice", "oidc")
	if pu, _ := url.Parse(u); pu.Query().Get("nonce") == "" || pu.Query().Get("code_challenge") == "" {
		t.Fatalf("without PAR the URL carries the request: %s", u)
	}
	if cb := w.callback(w.authorize(u)); cb.Code != 200 {
		t.Fatalf("callback: %d (%s)", cb.Code, w.rejections())
	}
	if idp.parUsed != 0 {
		t.Fatal("PAR used although not advertised")
	}
	// PAR off ignores an advertised endpoint.
	idp2 := newIDP(t)
	cfg := baseConfig(idp2)
	cfg.UsePAR = "off"
	w2 := newWorld(t, idp2, cfg)
	if cb := w2.approveFlow(w2.challenge("/t1", "alice"), "oidc"); cb.Code != 200 || idp2.parUsed != 0 {
		t.Fatalf("PAR off: %d par=%d", cb.Code, idp2.parUsed)
	}
}

func TestPublicClientUsesPKCEAndNoSecret(t *testing.T) {
	idp := newIDP(t)
	cfg := baseConfig(idp)
	cfg.ClientSecret = ""
	cfg.UsePAR = "off"
	w := newWorld(t, idp, cfg)
	// The fake demands the secret, so the exchange must fail; what matters is that nothing was approved.
	if cb := w.approveFlow(w.challenge("/t1", "alice"), "oidc"); cb.Code == 200 {
		t.Fatal("approved without client authentication")
	}
	if !strings.Contains(w.rejections(), "HTTP 401") {
		t.Fatalf("reason: %s", w.rejections())
	}
}

// Every rejection leaves the approval unapproved, renders "Not approved" and records why.
func TestRejections(t *testing.T) {
	cases := []struct {
		name   string
		mint   func(req url.Values, c map[string]any)
		setup  func(f *fakeIDP)
		reason string
	}{
		{"wrong nonce", func(_ url.Values, c map[string]any) { c["nonce"] = b64.EncodeToString(make([]byte, 32)) }, nil, "not this approval's challenge"},
		{"missing nonce", func(_ url.Values, c map[string]any) { delete(c, "nonce") }, nil, "no nonce"},
		{"missing auth_time", func(_ url.Values, c map[string]any) { delete(c, "auth_time") }, nil, "no numeric auth_time"},
		{"string auth_time", func(_ url.Values, c map[string]any) { c["auth_time"] = "now" }, nil, "no numeric auth_time"},
		{"re-used session", func(_ url.Values, c map[string]any) { c["auth_time"] = time.Now().Add(-30 * time.Second).Unix() }, nil, "before this approval"},
		{"future auth_time", func(_ url.Values, c map[string]any) { c["auth_time"] = time.Now().Add(time.Minute).Unix() }, nil, "in the future"},
		{"old iat", func(_ url.Values, c map[string]any) { c["iat"] = time.Now().Add(-time.Minute).Unix() }, nil, "not issued for this approval"},
		{"missing acr", func(_ url.Values, c map[string]any) { delete(c, "acr") }, nil, "no acr"},
		{"downgraded acr", func(_ url.Values, c map[string]any) { c["acr"] = "urn:test:loa:password" }, nil, "not one of the configured values"},
		{"wrong aud", func(_ url.Values, c map[string]any) { c["aud"] = "someone-else" }, nil, "audience"},
		{"wrong azp", func(_ url.Values, c map[string]any) { c["azp"] = "someone-else" }, nil, "azp"},
		{"wrong iss", func(_ url.Values, c map[string]any) { c["iss"] = "https://evil.example" }, nil, "different provider"},
		{"expired", func(_ url.Values, c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }, nil, "expired"},
		{"different subject", func(_ url.Values, c map[string]any) { c["sub"] = "bob" }, nil, "different subject"},
		{"bad signature", nil, func(f *fakeIDP) { f.badSignature = true }, "signature"},
		{"token endpoint 500", nil, func(f *fakeIDP) { f.tokenStatus = 500 }, "HTTP 500"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idp := newIDP(t)
			idp.mint = tc.mint
			if tc.setup != nil {
				tc.setup(idp)
			}
			w := newWorld(t, idp)
			c := w.challenge("/t2", "alice")
			cb := w.approveFlow(c, "oidc")
			if cb.Code == 200 || !strings.Contains(cb.Body.String(), "Not approved") {
				t.Fatalf("callback: %d %s", cb.Code, cb.Body)
			}
			if !strings.Contains(w.rejections(), tc.reason) {
				t.Fatalf("reason %q not in %q", tc.reason, w.rejections())
			}
			if _, out := w.status(c, "alice"); out["state"] == "approved" || out["retry_token"] != nil {
				t.Fatalf("approved anyway: %v", out)
			}
		})
	}
}

func TestNonceOfAnotherApproval(t *testing.T) {
	idp := newIDP(t)
	w := newWorld(t, idp)
	a := w.challenge("/t2", "alice")
	b := w.challenge("/t2", "alice")
	ua := w.start(a, "alice", "oidc")
	ub := w.start(b, "alice", "oidc")
	w.authorize(ua) // records a's request
	aNonce := idp.lastAuthRequest().Get("nonce")
	idp.set(func(f *fakeIDP) { f.mint = func(_ url.Values, c map[string]any) { c["nonce"] = aNonce } })
	if cb := w.callback(w.authorize(ub)); cb.Code == 200 {
		t.Fatal("b approved with a's nonce")
	}
	if !strings.Contains(w.rejections(), "not this approval's challenge") {
		t.Fatalf("reason: %s", w.rejections())
	}
}

func TestWrongStateAndReplay(t *testing.T) {
	w := newWorld(t, nil)
	a := w.challenge("/t2", "alice")
	b := w.challenge("/t2", "alice")
	locA := w.authorize(w.start(a, "alice", "oidc"))
	locB := w.authorize(w.start(b, "alice", "oidc"))

	// A state with a's approval ID but a forged random part.
	forged := *locA
	q := forged.Query()
	q.Set("state", a.id+".forged")
	forged.RawQuery = q.Encode()
	if cb := w.callback(&forged); cb.Code == 200 {
		t.Fatal("forged state accepted")
	}
	// It is dropped at the callback and does not spend one of the approval's attempts.
	if r := w.rejections(); r != "" {
		t.Fatalf("a forged callback was counted as an attempt: %s", r)
	}
	// A state without an approval ID, and one for an approval that was never started.
	for _, s := range []string{"nodot", "unknown.x"} {
		bad := *locA
		q := bad.Query()
		q.Set("state", s)
		bad.RawQuery = q.Encode()
		if cb := w.callback(&bad); cb.Code == 200 {
			t.Fatalf("state %q accepted", s)
		}
	}
	// a's own callback is still fine once; replaying it is refused.
	if cb := w.callback(locA); cb.Code != 200 {
		t.Fatalf("a: %d (%s)", cb.Code, w.rejections())
	}
	if cb := w.callback(locA); cb.Code == 200 {
		t.Fatal("replayed callback accepted")
	}
	// a's code under b's state: the provider refuses the used code (and its PKCE verifier is b's), and nothing is approved.
	mixed := *locB
	q = mixed.Query()
	q.Set("code", locA.Query().Get("code"))
	mixed.RawQuery = q.Encode()
	if cb := w.callback(&mixed); cb.Code == 200 {
		t.Fatal("a's code accepted for b")
	}
	// Replaying a's code and state against b: b's stored state hash does not match.
	replay := *locA
	q = replay.Query()
	q.Set("state", b.id+"."+strings.SplitN(locA.Query().Get("state"), ".", 2)[1])
	replay.RawQuery = q.Encode()
	if cb := w.callback(&replay); cb.Code == 200 {
		t.Fatal("a's state replayed onto b")
	}
	if _, out := w.status(b, "alice"); out["state"] == "approved" {
		t.Fatal("b approved")
	}
}

func TestAccessDeniedCallback(t *testing.T) {
	idp := newIDP(t)
	idp.denyLogin = true
	w := newWorld(t, idp)
	c := w.challenge("/t1", "alice")
	if cb := w.approveFlow(c, "oidc"); cb.Code == 200 {
		t.Fatal("access_denied approved")
	}
	if _, out := w.status(c, "alice"); out["state"] != "denied" {
		t.Fatalf("an access_denied callback with the right state denies: %v", out)
	}
	if !strings.Contains(w.rejections(), "access_denied") {
		t.Fatalf("reason: %s", w.rejections())
	}
}

func TestPARRequiredButNotAdvertised(t *testing.T) {
	idp := newIDP(t)
	idp.advertisePAR = false
	cfg := baseConfig(idp)
	cfg.UsePAR = "required"
	w := newWorld(t, idp, cfg)
	c := w.challenge("/t1", "alice")
	rec := w.do("POST", origin+"/.wetsign/approvals/"+c.id+"/start", "alice", `{"approver":"oidc"}`)
	if rec.Code == 200 || codeOf(jsonOf(rec)) != "approver_failed" {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
}

func TestAMRAndSubjectMap(t *testing.T) {
	idp := newIDP(t)
	cfg := baseConfig(idp)
	cfg.AcceptAMR = []string{"swk"}
	w := newWorld(t, idp, cfg)
	if cb := w.approveFlow(w.challenge("/t1", "alice"), "oidc"); cb.Code == 200 || !strings.Contains(w.rejections(), "amr") {
		t.Fatalf("amr without an accepted method: %d %s", cb.Code, w.rejections())
	}
	idp2 := newIDP(t)
	idp2.user = "uid-42"
	idp2.mint = func(_ url.Values, c map[string]any) { c["preferred_username"] = "alice" }
	cfg2 := baseConfig(idp2)
	cfg2.SubjectMap = func(c map[string]any) (string, error) { s, _ := c["preferred_username"].(string); return s, nil }
	w2 := newWorld(t, idp2, cfg2)
	if cb := w2.approveFlow(w2.challenge("/t1", "alice"), "oidc"); cb.Code != 200 {
		t.Fatalf("subject map: %d %s", cb.Code, w2.rejections())
	}
}

func TestACRSClaim(t *testing.T) {
	idp := newIDP(t)
	idp.mint = func(_ url.Values, c map[string]any) { delete(c, "acr"); c["acrs"] = []string{"c9", "c1"} }
	cfg := baseConfig(idp)
	cfg.ACRClaim, cfg.ACRValues = "acrs", []string{"c1"}
	w := newWorld(t, idp, cfg)
	if cb := w.approveFlow(w.challenge("/t2", "alice"), "oidc"); cb.Code != 200 {
		t.Fatalf("acrs: %s", w.rejections())
	}
	idp.set(func(f *fakeIDP) { f.mint = func(_ url.Values, c map[string]any) { c["acrs"] = []string{"c2"} } })
	if cb := w.approveFlow(w.challenge("/t2", "alice"), "oidc"); cb.Code == 200 {
		t.Fatal("acrs without the configured context accepted")
	}
	idp.set(func(f *fakeIDP) { f.mint = func(_ url.Values, c map[string]any) { c["acrs"] = "c1" } })
	if cb := w.approveFlow(w.challenge("/t2", "alice"), "oidc"); cb.Code == 200 {
		t.Fatal("acrs as a string accepted")
	}
}

func TestTierIsFixedInCode(t *testing.T) {
	idp := newIDP(t)
	mk := func(pinned bool, acr []string) gate.Grade {
		cfg := baseConfig(idp)
		cfg.Pinned, cfg.ACRValues = pinned, acr
		a, err := New(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		return a.Info().Max
	}
	tier1 := gate.Grade{Tier: gate.TierFriction, Binding: gate.Asserted, Separation: gate.AssuranceNone, Display: gate.AssuranceNone}
	tier2 := gate.Grade{Tier: gate.TierPresence, Binding: gate.Asserted, Separation: gate.Asserted, Display: gate.AssuranceNone}
	if g := mk(false, nil); g != tier1 {
		t.Fatalf("no acr: %+v", g)
	}
	if g := mk(false, []string{acrKey}); g != tier1 {
		t.Fatalf("unpinned: %+v", g)
	}
	if g := mk(true, nil); g != tier1 {
		t.Fatalf("pinned without acr values: %+v", g)
	}
	if g := mk(true, []string{acrKey}); g != tier2 {
		t.Fatalf("pinned: %+v", g)
	}
}

func TestUnpinnedCannotSatisfyTier2(t *testing.T) {
	idp := newIDP(t)
	weak := baseConfig(idp)
	weak.ID, weak.Pinned = "weak", false
	// Only the unpinned adapter: a tier-2 action has no approver and is refused.
	w := newWorld(t, idp, weak)
	if rec := w.do("POST", origin+"/t2", "alice", "x"); rec.Code != 403 || codeOf(jsonOf(rec)) != "no_approver" {
		t.Fatalf("tier 2 with only an unpinned adapter: %d %s", rec.Code, rec.Body)
	}
	// Both: the unpinned one cannot even be started for tier 2; the pinned one can.
	strong := baseConfig(idp)
	strong.ID = "strong"
	w2 := newWorld(t, idp, weak, strong)
	c := w2.challenge("/t2", "alice")
	rec := w2.do("POST", origin+"/.wetsign/approvals/"+c.id+"/start", "alice", `{"approver":"weak"}`)
	if rec.Code != 403 || codeOf(jsonOf(rec)) != "tier_too_low" {
		t.Fatalf("weak start: %d %s", rec.Code, rec.Body)
	}
	if cb := w2.approveFlow(c, "strong"); cb.Code != 200 {
		t.Fatalf("strong: %d %s", cb.Code, w2.rejections())
	}
	// The unpinned adapter's approval of a tier-1 action is recorded as tier 1.
	c1 := w2.challenge("/t1", "alice")
	if cb := w2.approveFlow(c1, "weak"); cb.Code != 200 {
		t.Fatalf("weak tier 1: %s", w2.rejections())
	}
}

func TestConfigValidation(t *testing.T) {
	idp := newIDP(t)
	bad := []func(c *Config){
		func(c *Config) { c.ClientID = "" },
		func(c *Config) { c.Issuer = "http://idp.example" },
		func(c *Config) { c.RedirectOrigin = "https://portal.test/path" },
		func(c *Config) { c.ACRClaim = "amr" },
		func(c *Config) { c.UsePAR = "sometimes" },
		func(c *Config) { c.ClockSkew = 6 * time.Second },
		func(c *Config) { c.ID = "a/b" },
	}
	for i, mut := range bad {
		cfg := baseConfig(idp)
		mut(&cfg)
		if _, err := New(context.Background(), cfg); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}
