package authorizer

// Integration tests against real proxies. They run only with WETSIGN_INTEGRATION=1 and Docker (or, for Traefik, a
// release binary named by WETSIGN_TRAEFIK_BIN). The test process listens on free loopback ports for the check
// endpoint, the gate's own endpoints and a recording upstream application; the proxy runs with host networking
// and a configuration generated into a temporary directory.
//
//	WETSIGN_ENVOY_IMAGE    default envoyproxy/envoy:v1.32-latest
//	WETSIGN_TRAEFIK_IMAGE  default ghcr.io/traefik/traefik:v3.3 (the same image as traefik:v3.3 on Docker Hub);
//	                       3.3 is the first release whose ForwardAuth accepts forwardBody (3.2.5 refuses the field)
//	WETSIGN_TRAEFIK_BIN    a traefik binary to run as a process instead of the image
//
// Each test first runs the proxy without the header rules of the examples ("defaults") and records what it does with
// Wetsign-Receipt and Wetsign-Approval, then runs the numbered checks against the example configuration. The
// numbers in the log lines follow examples/envoy/README.md and examples/traefik/README.md.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/internal/gatetest"
	"github.com/cB-Sigma/wetsign/proxy"
	"github.com/cB-Sigma/wetsign/receipt"
	"github.com/cB-Sigma/wetsign/summary"
)

// proxyMaxBody is the body limit configured on each proxy's hook. The gate's own limit (1 MiB by default) is larger.
const proxyMaxBody = 8192

// seen is one request as a test server received it.
type seen struct {
	Method string
	URI    string // the request target exactly as received
	Path   string // decoded path, as Go's server reads it
	Host   string
	Header http.Header
	Body   []byte
	// Length and Chunked are how the body was framed on the wire.
	Length  int64
	Chunked bool
	// Gated is the pattern a net/http ServeMux with the gated route would dispatch this request to, and Canonical
	// whether the mux would serve it without redirecting first.
	Gated     bool
	Canonical bool
}

type recorder struct {
	mu   sync.Mutex
	reqs []seen
}

func (rc *recorder) wrap(next http.Handler) http.Handler {
	app := http.NewServeMux()
	app.Handle("POST /api/pay", http.NotFoundHandler())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, pat := app.Handler(r)
		rc.mu.Lock()
		rc.reqs = append(rc.reqs, seen{Method: r.Method, URI: r.RequestURI, Path: r.URL.Path, Host: r.Host, Header: r.Header.Clone(),
			Body: body, Length: r.ContentLength, Chunked: len(r.TransferEncoding) > 0, Gated: pat == "POST /api/pay", Canonical: path.Clean(r.URL.Path) == r.URL.Path})
		rc.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}

func (rc *recorder) take() []seen {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	out := rc.reqs
	rc.reqs = nil
	return out
}

// world is everything a test runs against one proxy.
type world struct {
	t        *testing.T
	dialect  string
	prefix   string
	g        *gate.Gate
	checks   recorder // what the proxy sent the authorizer
	upstream recorder // what reached the application
	checkSrv *http.Server
	check    string // host:port of the check endpoint
	public   string // host:port of the gate's own endpoints
	app      string // host:port of the application
	port     int    // the proxy's listener
	base     string // http://127.0.0.1:port, the site's origin
	client   *http.Client
}

func listen(t *testing.T, h http.Handler) (*http.Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv, ln.Addr().String()
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func newWorld(t *testing.T, dialect, prefix string) *world {
	t.Helper()
	w := &world{t: t, dialect: dialect, prefix: prefix, port: freePort(t)}
	w.base = fmt.Sprintf("http://127.0.0.1:%d", w.port)
	g, err := gate.New(gate.Config{Site: "Portal", Identity: gatetest.UserHeader, Mode: gate.ModeAuthorizer, Audit: audit.Discard,
		Origins: []string{w.base}, Approvers: []gate.Approver{&gatetest.Approver{ID: "pk", Grade: gatetest.Friction}}})
	if err != nil {
		t.Fatal(err)
	}
	w.g = g
	a, err := New(Config{Gate: g, Dialect: dialect, PathPrefix: prefix, Routes: []proxy.Route{{Pattern: "POST /api/pay",
		Require: gate.Requirement{Tier: gate.TierFriction}, Summary: summary.Template{Message: "Pay {{.json.amount}}", Risk: "payment"}}}})
	if err != nil {
		t.Fatal(err)
	}
	w.checkSrv, w.check = listen(t, w.checks.wrap(a))
	_, w.public = listen(t, g.Handler())
	_, w.app = listen(t, w.upstream.wrap(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(rw, "application")
	})))
	w.client = &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return w
}

type reply struct {
	Status int
	Header http.Header
	Body   []byte
}

// send sends one request through the proxy. target is written to the wire as given.
func (w *world) send(method, target, user, body string, hdr ...string) reply {
	w.t.Helper()
	return w.do(method, target, user, body, false, hdr...)
}

// sendChunked is send with the body in chunked transfer encoding, without a Content-Length.
func (w *world) sendChunked(method, target, user, body string, hdr ...string) reply {
	w.t.Helper()
	return w.do(method, target, user, body, true, hdr...)
}

func (w *world) do(method, target, user, body string, chunked bool, hdr ...string) reply {
	w.t.Helper()
	var rd io.Reader = strings.NewReader(body)
	if chunked {
		rd = io.MultiReader(rd) // a reader of unknown length: the client sends it chunked
	}
	req, err := http.NewRequest(method, w.base+"/", rd)
	if err != nil {
		w.t.Fatal(err)
	}
	req.URL.Opaque = target // sent verbatim: no cleaning or re-escaping by the client
	if user != "" {
		req.Header.Set("X-User", user)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Add(hdr[i], hdr[i+1])
	}
	res, err := w.client.Do(req)
	if err != nil {
		w.t.Fatalf("%s %s: %v", method, target, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return reply{Status: res.StatusCode, Header: res.Header, Body: b}
}

// waitReady polls the proxy until a request reaches the application.
func (w *world) waitReady(logs func() string) {
	w.t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if l := logs(); strings.Contains(l, "Error while building configuration") || strings.Contains(l, "error initializing configuration") {
			w.t.Fatalf("the proxy refused its configuration:\n%s", l)
		}
		req, _ := http.NewRequest("GET", w.base+"/ready", nil)
		if res, err := w.client.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode == 200 && len(w.upstream.take()) > 0 {
				w.checks.take()
				return
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	w.t.Fatalf("the proxy did not become ready on %s\n%s", w.base, logs())
}

// originalTarget is the request target the authorizer was asked about, read the way the authorizer reads it.
func (w *world) originalTarget(s seen) string {
	if w.dialect == Envoy {
		return strings.TrimPrefix(s.URI, w.prefix)
	}
	return s.Header.Get("X-Forwarded-Method") + " " + s.Header.Get("X-Forwarded-Uri")
}

func redact(h http.Header) string {
	var keys []string
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		v := strings.Join(h[k], ", ")
		switch http.CanonicalHeaderKey(k) {
		case gate.HeaderApproval, gate.HeaderReceipt:
			v = fmt.Sprintf("<%d bytes>", len(v))
		}
		fmt.Fprintf(&b, "\n\t\t%s: %s", k, v)
	}
	return b.String()
}

func problemOf(t *testing.T, r reply) gatetest.Problem {
	t.Helper()
	var p gatetest.Problem
	if err := json.Unmarshal(r.Body, &p); err != nil {
		t.Fatalf("not a problem body (%d): %q", r.Status, r.Body)
	}
	return p
}

// approve walks start and complete through the proxy, as the page would, with the site's Origin.
func (w *world) approve(id, user string) string {
	w.t.Helper()
	base := "/.wetsign/approvals/" + id
	if r := w.send("POST", base+"/start", user, `{"approver":"pk"}`, "Origin", w.base); r.Status != 200 {
		w.t.Fatalf("start through the proxy: %d %s", r.Status, r.Body)
	}
	r := w.send("POST", base+"/complete", user, `{"approver":"pk","response":{}}`, "Origin", w.base)
	var out struct {
		Token string `json:"retry_token"`
	}
	_ = json.Unmarshal(r.Body, &out)
	if r.Status != 200 || out.Token == "" {
		w.t.Fatalf("complete through the proxy: %d %s", r.Status, r.Body)
	}
	return out.Token
}

func contentDigest(b []byte) string {
	d := sha256.Sum256(b)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(d[:]) + ":"
}

// exercise runs the numbered checks of the authorizer-mode contract against a running proxy.
func (w *world) exercise() {
	t := w.t
	const body = `{"amount":5000}`

	// 1. An ungated path passes through untouched, and the check request shows how the proxy asks.
	r := w.send("GET", "/home?q=1", "alice", "")
	ups := w.upstream.take()
	checks := w.checks.take()
	if r.Status != 200 || string(r.Body) != "application" || len(ups) != 1 || ups[0].Method != "GET" || ups[0].URI != "/home?q=1" {
		t.Fatalf("1. ungated request: %d %q, upstream %+v", r.Status, r.Body, ups)
	}
	if len(checks) != 1 {
		t.Fatalf("1. expected one check request, got %d", len(checks))
	}
	t.Logf("1. ungated GET /home?q=1: client %d; check request %s %s Host=%s headers:%s", r.Status, checks[0].Method, checks[0].URI,
		checks[0].Host, redact(checks[0].Header))

	// 1b. The page's evidence and CAPTCHA token reach the gate and, with the example's header rules, not the
	// application.
	r = w.send("GET", "/home", "alice", "", gate.HeaderEvidence, "ev", gate.HeaderCaptcha, "tok")
	ups, checks = w.upstream.take(), w.checks.take()
	if r.Status != 200 || len(ups) != 1 || len(checks) != 1 {
		t.Fatalf("1b. ungated request with evidence: %d, upstream %d, checks %d", r.Status, len(ups), len(checks))
	}
	if checks[0].Header.Get(gate.HeaderEvidence) != "ev" || checks[0].Header.Get(gate.HeaderCaptcha) != "tok" {
		t.Errorf("1b. the proxy did not show the gate the evidence and CAPTCHA headers:%s", redact(checks[0].Header))
	}
	if ups[0].Header.Get(gate.HeaderEvidence) != "" || ups[0].Header.Get(gate.HeaderCaptcha) != "" {
		t.Errorf("1b. the proxy forwarded the evidence or CAPTCHA header to the application")
	}

	// 2. The first attempt at a gated action is challenged, and the challenge reaches the client intact.
	r = w.send("POST", "/api/pay?x=1", "alice", body)
	checks = w.checks.take()
	if n := len(w.upstream.take()); n != 0 {
		t.Fatalf("2. the upstream received %d requests on a challenged attempt", n)
	}
	p := problemOf(t, r)
	if r.Status != 401 || r.Header.Get("Content-Type") != "application/problem+json" || p.Type != gate.ProblemApprovalRequired ||
		p.Wetsign.Approval.ID == "" || p.Wetsign.Approval.Summary.Message != "Pay 5000" ||
		!strings.Contains(r.Header.Get("WWW-Authenticate"), `wetsign_approval="`+p.Wetsign.Approval.ID+`"`) {
		t.Fatalf("2. challenge: %d %v %s", r.Status, r.Header, r.Body)
	}
	if len(checks) != 1 || string(checks[0].Body) != body {
		t.Fatalf("2. the authorizer was not shown the body: %+v", checks)
	}
	t.Logf("2. gated POST /api/pay?x=1: client %d, Content-Type %q, Cache-Control %q, WWW-Authenticate present; check request %s %s Host=%s body=%d bytes headers:%s",
		r.Status, r.Header.Get("Content-Type"), r.Header.Get("Cache-Control"), checks[0].Method, checks[0].URI, checks[0].Host,
		len(checks[0].Body), redact(checks[0].Header))

	// 10. The page-side flow goes through the proxy, and the gate's endpoints are not put through the hook.
	tok := w.approve(p.Wetsign.Approval.ID, "alice")
	for _, c := range w.checks.take() {
		t.Fatalf("10. a gate endpoint went through the hook: %s %s (%s)", c.Method, c.URI, w.originalTarget(c))
	}
	if n := len(w.upstream.take()); n != 0 {
		t.Fatalf("10. a gate endpoint reached the application")
	}
	t.Logf("10. approve start and complete through the proxy with Origin %s: 200; no check request for /.wetsign/", w.base)

	// 3. The retry with the token reaches the upstream once, with the same bytes and a valid receipt.
	r = w.send("POST", "/api/pay?x=1", "alice", body, gate.HeaderApproval, tok)
	ups = w.upstream.take()
	w.checks.take()
	if r.Status != 200 || string(r.Body) != "application" || len(ups) != 1 {
		t.Fatalf("3. retry: %d %s, upstream got %d", r.Status, r.Body, len(ups))
	}
	got := ups[0]
	if got.Method != "POST" || got.URI != "/api/pay?x=1" || string(got.Body) != body {
		t.Fatalf("3. the upstream received %s %s %q", got.Method, got.URI, got.Body)
	}
	if n := len(got.Header.Values(gate.HeaderReceipt)); n != 1 {
		t.Fatalf("3. the upstream request carries %d receipt headers", n)
	}
	keys, err := w.g.Keys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rc, err := receipt.Verify(got.Header.Get(gate.HeaderReceipt), keys)
	if err != nil {
		t.Fatalf("3. receipt: %v", err)
	}
	if rc.Mode != gate.ModeAuthorizer || rc.Action.ContentDigest != contentDigest(got.Body) || rc.Action.Method != "POST" ||
		rc.Action.Path != "/api/pay" || rc.Action.Query != "x=1" || rc.Subject != "alice" ||
		!strings.EqualFold(rc.Action.Host, got.Host) {
		t.Fatalf("3. the receipt does not describe what the upstream received: %+v (upstream Host %s)", rc.Action, got.Host)
	}
	t.Logf("3. retry: client %d; upstream received POST %s Host=%s body %q once, receipt verified (mode %s, host %s, digest matches); upstream headers:%s",
		r.Status, got.URI, got.Host, got.Body, rc.Mode, rc.Action.Host, redact(got.Header))
	if got.Header.Get(gate.HeaderApproval) != "" {
		t.Errorf("3. the proxy forwarded the client's %s header (the used token) to the upstream", gate.HeaderApproval)
	}

	// 3, again with the body in chunked transfer encoding: the proxy re-frames the body for the check request and
	// for the upstream, and both must still carry the same bytes.
	r = w.sendChunked("POST", "/api/pay", "alice", body)
	c := w.checks.take()
	tok2 := w.approve(problemOf(t, r).Wetsign.Approval.ID, "alice")
	r = w.sendChunked("POST", "/api/pay", "alice", body, gate.HeaderApproval, tok2)
	ups = w.upstream.take()
	w.checks.take()
	if r.Status != 200 || len(ups) != 1 || string(ups[0].Body) != body {
		t.Fatalf("3. chunked retry: %d %s, upstream %d", r.Status, r.Body, len(ups))
	}
	if rc, err := receipt.Verify(ups[0].Header.Get(gate.HeaderReceipt), keys); err != nil || rc.Action.ContentDigest != contentDigest(ups[0].Body) {
		t.Fatalf("3. chunked retry: receipt %v", err)
	}
	t.Logf("3. chunked body from the client: the check request was framed with length %d chunked %v; the upstream got the same %d bytes framed with length %d chunked %v; receipt digest matches",
		c[0].Length, c[0].Chunked, len(ups[0].Body), ups[0].Length, ups[0].Chunked)

	// 5. A used token is not accepted again.
	r = w.send("POST", "/api/pay?x=1", "alice", body, gate.HeaderApproval, tok)
	if n := len(w.upstream.take()); r.Status != 403 || n != 0 {
		t.Fatalf("5. replay: %d, upstream got %d", r.Status, n)
	}
	w.checks.take()
	t.Logf("5. replay of a used token: client %d, code %q, upstream nothing", r.Status, problemOf(t, r).Wetsign.Code)

	// 4. A changed body on the retry is refused, nothing reaches the upstream, and the token is burned.
	r = w.send("POST", "/api/pay?x=1", "alice", body)
	tok = w.approve(problemOf(t, r).Wetsign.Approval.ID, "alice")
	r = w.send("POST", "/api/pay?x=1", "alice", `{"amount":9000}`, gate.HeaderApproval, tok)
	if n := len(w.upstream.take()); r.Status != 403 || n != 0 {
		t.Fatalf("4. changed body: %d, upstream got %d", r.Status, n)
	}
	code := problemOf(t, r).Wetsign.Code
	r = w.send("POST", "/api/pay?x=1", "alice", body, gate.HeaderApproval, tok)
	if n := len(w.upstream.take()); r.Status != 403 || n != 0 {
		t.Fatalf("4. the token survived a changed retry: %d, upstream got %d", r.Status, n)
	}
	w.checks.take()
	t.Logf("4. changed body on the retry: client 403 (%s), upstream nothing; the honest retry afterwards: 403 (%s)", code, problemOf(t, r).Wetsign.Code)

	// 6. A client-supplied receipt on an ungated request: does the proxy pass it on?
	r = w.send("GET", "/home", "alice", "", gate.HeaderReceipt, "forged.receipt.value")
	ups = w.upstream.take()
	w.checks.take()
	if r.Status != 200 || len(ups) != 1 {
		t.Fatalf("6. ungated request with a receipt header: %d, upstream got %d", r.Status, len(ups))
	}
	t.Logf("6. client-supplied %s on ungated GET /home: forwarded to the upstream = %v (value %q)", gate.HeaderReceipt,
		ups[0].Header.Get(gate.HeaderReceipt) != "", ups[0].Header.Get(gate.HeaderReceipt))
	if ups[0].Header.Get(gate.HeaderReceipt) != "" {
		t.Errorf("6. a client-supplied %s reached the upstream", gate.HeaderReceipt)
	}
	// The same on a gated path's first attempt: the challenge stops it, so nothing is forwarded.
	r = w.send("POST", "/api/pay", "alice", body, gate.HeaderReceipt, "forged.receipt.value")
	if n := len(w.upstream.take()); r.Status != 401 || n != 0 {
		t.Fatalf("6. gated request with a forged receipt: %d, upstream got %d", r.Status, n)
	}
	w.checks.take()

	// Spoofed forwarding headers from the client must not change what the authorizer is asked about.
	r = w.send("POST", "/api/pay", "alice", body, "X-Forwarded-Method", "GET", "X-Forwarded-Uri", "/home", "X-Forwarded-Host", "other.example")
	checks = w.checks.take()
	if n := len(w.upstream.take()); r.Status != 401 || n != 0 {
		t.Fatalf("spoofed X-Forwarded-*: %d, upstream got %d; check: %+v", r.Status, n, checks)
	}
	if len(checks) == 1 {
		t.Logf("spoofed X-Forwarded-Method/Uri/Host from the client: client %d, upstream nothing; the check request said X-Forwarded-Method=%v X-Forwarded-Uri=%v X-Forwarded-Host=%v",
			r.Status, checks[0].Header.Values("X-Forwarded-Method"), checks[0].Header.Values("X-Forwarded-Uri"), checks[0].Header.Values("X-Forwarded-Host"))
	}

	// 7. A gated body over the proxy's limit is refused and the upstream receives nothing.
	big := `{"amount":5000,"pad":"` + strings.Repeat("x", proxyMaxBody) + `"}`
	r = w.send("POST", "/api/pay", "alice", big)
	checks = w.checks.take()
	if n := len(w.upstream.take()); r.Status < 400 || n != 0 {
		t.Fatalf("7. over-limit body: %d, upstream got %d", r.Status, n)
	}
	t.Logf("7. gated POST with a %d-byte body (proxy limit %d): client %d Content-Type %q body %q; check requests: %d; upstream nothing",
		len(big), proxyMaxBody, r.Status, r.Header.Get("Content-Type"), truncate(r.Body), len(checks))
	// The same over an ungated path, for the record.
	r = w.send("POST", "/upload", "alice", big)
	ups = w.upstream.take()
	w.checks.take()
	t.Logf("7. ungated POST /upload with the same body: client %d, upstream received %d requests", r.Status, len(ups))

	// 9. Path variants of the gated route.
	gap := false
	for _, v := range []string{"/API/pay", "/api//pay", "/api/pay/", "/api/%70ay", "/api/./pay", "/api/%2e/pay", "/api/pay;x", "/api%2fpay"} {
		r = w.send("POST", v, "alice", body)
		checks = w.checks.take()
		ups = w.upstream.take()
		var asked []string
		for _, c := range checks {
			asked = append(asked, fmt.Sprintf("%s %s => %q", c.Method, c.URI, w.originalTarget(c)))
		}
		var reached []string
		for _, u := range ups {
			reached = append(reached, fmt.Sprintf("%s %s (path %q, gated handler %v, canonical %v, receipt %v)", u.Method, u.URI, u.Path,
				u.Gated, u.Canonical, u.Header.Get(gate.HeaderReceipt) != ""))
			if u.Gated && u.Header.Get(gate.HeaderReceipt) == "" {
				gap = true
			}
		}
		code := ""
		if json.Valid(r.Body) {
			code = problemOf(t, r).Wetsign.Code
		}
		t.Logf("9. POST %s: client %d %s; authorizer asked: %v; upstream: %v", v, r.Status, code, asked, reached)
		if r.Status != 401 {
			continue
		}
		// Challenged: approve it and retry the same variant, and compare what the receipt says was approved with
		// what the application received.
		tok := w.approve(problemOf(t, r).Wetsign.Approval.ID, "alice")
		r = w.send("POST", v, "alice", body, gate.HeaderApproval, tok)
		w.checks.take()
		ups = w.upstream.take()
		if r.Status != 200 || len(ups) != 1 {
			t.Logf("9. POST %s retry after approval: client %d %s, upstream got %d", v, r.Status, truncate(r.Body), len(ups))
			continue
		}
		u := ups[0]
		rc, err := receipt.Verify(u.Header.Get(gate.HeaderReceipt), keys)
		if err != nil {
			t.Errorf("9. POST %s: the upstream request has no valid receipt: %v", v, err)
			continue
		}
		escaped, _, _ := strings.Cut(u.URI, "?")
		t.Logf("9. POST %s retry after approval: client %d; upstream received %s %s (path %q, gated handler %v); receipt action.path %q",
			v, r.Status, u.Method, u.URI, u.Path, u.Gated, rc.Action.Path)
		if rc.Action.Path != escaped {
			t.Errorf("9. POST %s: the receipt says path %q was approved but the upstream received %q", v, rc.Action.Path, escaped)
		}
	}
	if gap {
		t.Errorf("9. a path variant reached the application's gated handler without a receipt")
	}
}

func truncate(b []byte) string {
	if len(b) > 160 {
		return string(b[:160]) + "..."
	}
	return string(b)
}

// authorizerDown stops the check endpoint and confirms that a gated request is refused, not passed.
func (w *world) authorizerDown() {
	t := w.t
	_ = w.checkSrv.Close()
	r := w.send("POST", "/api/pay", "alice", `{"amount":5000}`)
	if n := len(w.upstream.take()); r.Status < 400 || n != 0 {
		t.Fatalf("8. authorizer down: %d, upstream got %d", r.Status, n)
	}
	t.Logf("8. authorizer down, gated POST: client %d %q; upstream nothing", r.Status, truncate(r.Body))
	r = w.send("GET", "/home", "alice", "")
	if n := len(w.upstream.take()); r.Status < 400 || n != 0 {
		t.Fatalf("8. authorizer down, ungated GET: %d, upstream got %d", r.Status, n)
	}
	t.Logf("8. authorizer down, ungated GET: client %d; upstream nothing", r.Status)
}

// ---- running the proxies ----

func integration(t *testing.T) {
	t.Helper()
	if os.Getenv("WETSIGN_INTEGRATION") != "1" {
		t.Skip("set WETSIGN_INTEGRATION=1 to run against real proxies")
	}
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// image makes sure Docker is usable and the image is present, or skips.
func image(t *testing.T, img string) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not installed")
	}
	if out, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		t.Skipf("docker is not usable: %v %s", err, out)
	}
	if exec.Command("docker", "image", "inspect", img).Run() == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "pull", img).CombinedOutput(); err != nil {
		t.Skipf("image %s is not available: %v %s", img, err, out)
	}
}

// container runs an image with host networking and dir mounted read-only at mount. It returns a function that
// prints the container's log.
func container(t *testing.T, img, dir, mount string, args ...string) func() string {
	t.Helper()
	run := append([]string{"run", "-d", "--rm", "--network", "host", "-v", dir + ":" + mount + ":ro", img}, args...)
	out, err := exec.Command("docker", run...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run %s: %v %s", img, err, out)
	}
	id := strings.TrimSpace(string(out))
	logs := func() string {
		b, _ := exec.Command("docker", "logs", "--tail", "60", id).CombinedOutput()
		return string(b)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("proxy log:\n%s", logs())
		}
		_ = exec.Command("docker", "rm", "-f", id).Run()
	})
	return logs
}

func writeConfig(t *testing.T, name, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func hostPort(t *testing.T, addr string) (string, string) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return h, p
}

// defaults records what a proxy does with the two wetsign headers when the configuration does nothing about them.
func (w *world) defaults() {
	t := w.t
	r := w.send("GET", "/home", "alice", "", gate.HeaderReceipt, "forged.receipt.value")
	ups := w.upstream.take()
	if r.Status != 200 || len(ups) != 1 {
		t.Fatalf("defaults: %d, upstream got %d", r.Status, len(ups))
	}
	t.Logf("6. without header hygiene: client-supplied %s on ungated GET /home forwarded to the upstream = %v", gate.HeaderReceipt,
		ups[0].Header.Get(gate.HeaderReceipt) != "")
	r = w.send("POST", "/api/pay", "alice", `{"amount":5000}`)
	tok := w.approve(problemOf(t, r).Wetsign.Approval.ID, "alice")
	r = w.send("POST", "/api/pay", "alice", `{"amount":5000}`, gate.HeaderApproval, tok, gate.HeaderReceipt, "forged.receipt.value")
	ups = w.upstream.take()
	if r.Status != 200 || len(ups) != 1 {
		t.Fatalf("defaults: retry %d, upstream got %d", r.Status, len(ups))
	}
	n := len(ups[0].Header.Values(gate.HeaderReceipt))
	_, err := receipt.Verify(ups[0].Header.Get(gate.HeaderReceipt), mustKeys(t, w.g))
	t.Logf("3. without header hygiene: on an approved retry the upstream got %s = %v and %d %s value(s), the first one valid = %v",
		gate.HeaderApproval, ups[0].Header.Get(gate.HeaderApproval) != "", n, gate.HeaderReceipt, err == nil)
	if err != nil || n != 1 {
		t.Errorf("a client-supplied %s survived next to the gate's on an approved request", gate.HeaderReceipt)
	}
}

func mustKeys(t *testing.T, g *gate.Gate) []receipt.JWK {
	t.Helper()
	keys, err := g.Keys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestIntegrationEnvoy(t *testing.T) {
	integration(t)
	img := env("WETSIGN_ENVOY_IMAGE", "envoyproxy/envoy:v1.32-latest")
	image(t, img)
	if v, err := exec.Command("docker", "run", "--rm", img, "--version").CombinedOutput(); err == nil {
		t.Logf("proxy: %s", strings.TrimSpace(string(v)))
	}
	start := func(t *testing.T, hygiene bool) *world {
		w := newWorld(t, Envoy, "/authz")
		dir := writeConfig(t, "envoy.yaml", envoyConfig(t, w, hygiene))
		logs := container(t, img, dir, "/etc/envoy", "-c", "/etc/envoy/envoy.yaml", "--log-level", "warn")
		w.waitReady(logs)
		return w
	}
	t.Run("defaults", func(t *testing.T) { start(t, false).defaults() })
	w := start(t, true)
	w.exercise()
	w.authorizerDown()
}

// envoyConfig is examples/envoy/envoy.yaml with the test's addresses. hygiene adds the two header rules: the
// client's Wetsign-Receipt is removed before the check, and Wetsign-Approval is not forwarded upstream.
func envoyConfig(t *testing.T, w *world, hygiene bool) string {
	ch, cp := hostPort(t, w.check)
	ph, pp := hostPort(t, w.public)
	ah, ap := hostPort(t, w.app)
	cluster := func(name, host, port string) string {
		return fmt.Sprintf(`
  - name: %s
    type: STATIC
    connect_timeout: 1s
    load_assignment:
      cluster_name: %s
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: {address: %s, port_value: %s}`, name, name, host, port)
	}
	strip, drop := "", ""
	if hygiene {
		strip = `
          - name: envoy.filters.http.header_mutation
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation
              mutations:
                request_mutations:
                - remove: wetsign-receipt`
		drop = `
                request_headers_to_remove: [wetsign-approval, wetsign-evidence, wetsign-captcha]`
	}
	return fmt.Sprintf(`static_resources:
  listeners:
  - name: site
    address:
      socket_address: {address: 127.0.0.1, port_value: %d}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: site
          route_config:
            virtual_hosts:
            - name: site
              domains: ["*"]
              routes:
              - match: {prefix: /.wetsign/}
                route: {cluster: wetsign_public}
                typed_per_filter_config:
                  envoy.filters.http.ext_authz:
                    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                    disabled: true
              - match: {prefix: /}
                route: {cluster: app}%s
          http_filters:%s
          - name: envoy.filters.http.ext_authz
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
              transport_api_version: V3
              failure_mode_allow: false
              with_request_body:
                max_request_bytes: %d
                allow_partial_message: false
              allowed_headers:
                patterns:
                - {exact: cookie}
                - {exact: content-type}
                - {exact: content-encoding}
                - {exact: wetsign-approval}
                - {exact: wetsign-evidence}
                - {exact: wetsign-captcha}
                - {exact: x-user}
              http_service:
                server_uri:
                  uri: http://%s
                  cluster: wetsign_authz
                  timeout: 2s
                path_prefix: %s
                authorization_response:
                  allowed_upstream_headers:
                    patterns:
                    - {exact: wetsign-receipt}
                  allowed_client_headers:
                    patterns:
                    - {exact: www-authenticate}
                    - {exact: content-type}
                    - {exact: cache-control}
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:%s%s%s
`, w.port, drop, strip, proxyMaxBody, w.check, w.prefix, cluster("wetsign_authz", ch, cp), cluster("wetsign_public", ph, pp), cluster("app", ah, ap))
}

func TestIntegrationTraefik(t *testing.T) {
	integration(t)
	bin := os.Getenv("WETSIGN_TRAEFIK_BIN")
	img := env("WETSIGN_TRAEFIK_IMAGE", "ghcr.io/traefik/traefik:v3.3")
	var version []byte
	var err error
	if bin != "" {
		version, err = exec.Command(bin, "version").CombinedOutput()
		if err != nil {
			t.Skipf("WETSIGN_TRAEFIK_BIN=%s cannot be run: %v", bin, err)
		}
	} else {
		image(t, img)
		version, _ = exec.Command("docker", "run", "--rm", img, "version").CombinedOutput()
	}
	t.Logf("proxy: %s", strings.Join(strings.Fields(string(version)), " "))
	start := func(t *testing.T, hygiene bool) *world {
		w := newWorld(t, Traefik, "")
		dir := writeConfig(t, "dynamic.yaml", traefikConfig(t, w, hygiene))
		args := []string{fmt.Sprintf("--entryPoints.web.address=127.0.0.1:%d", w.port), "--log.level=WARN"}
		var logs func() string
		if bin != "" {
			args = append(args, "--providers.file.filename="+filepath.Join(dir, "dynamic.yaml"))
			logs = process(t, bin, args...)
		} else {
			args = append(args, "--providers.file.filename=/etc/traefik/dynamic.yaml")
			logs = container(t, img, dir, "/etc/traefik", args...)
		}
		w.waitReady(logs)
		return w
	}
	t.Run("defaults", func(t *testing.T) { start(t, false).defaults() })
	w := start(t, true)
	w.exercise()
	w.authorizerDown()
}

// process runs a proxy binary and returns a function that prints its output.
func process(t *testing.T, bin string, args ...string) func() string {
	t.Helper()
	var out bytes.Buffer
	var mu sync.Mutex
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = &lockedWriter{&out, &mu}, &lockedWriter{&out, &mu}
	if err := cmd.Start(); err != nil {
		t.Skipf("%s cannot be started: %v", bin, err)
	}
	logs := func() string { mu.Lock(); defer mu.Unlock(); return out.String() }
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("proxy log:\n%s", logs())
		}
	})
	return logs
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// traefikConfig is examples/traefik/dynamic.yaml with the test's addresses. hygiene adds a middleware that removes
// Wetsign-Approval from what is forwarded upstream.
func traefikConfig(t *testing.T, w *world, hygiene bool) string {
	t.Helper()
	chain, strip := "[wetsign-approval]", ""
	if hygiene {
		chain = "[wetsign-approval, wetsign-strip]"
		strip = `
    wetsign-strip:
      headers:
        customRequestHeaders:
          Wetsign-Approval: ""
          Wetsign-Evidence: ""
          Wetsign-Captcha: ""`
	}
	return fmt.Sprintf(`http:
  routers:
    wetsign:
      entryPoints: [web]
      rule: "PathPrefix(`+"`/.wetsign/`"+`)"
      priority: 1000
      service: wetsign
    site:
      entryPoints: [web]
      rule: "PathPrefix(`+"`/`"+`)"
      priority: 1
      middlewares: %s
      service: app
  middlewares:
    wetsign-approval:
      forwardAuth:
        address: http://%s/authz
        forwardBody: true
        maxBodySize: %d
        trustForwardHeader: false
        authRequestHeaders: [X-User, Cookie, Content-Type, Content-Encoding, Wetsign-Approval, Wetsign-Evidence, Wetsign-Captcha]
        authResponseHeaders: [Wetsign-Receipt]%s
  services:
    wetsign:
      loadBalancer:
        servers: [{url: "http://%s"}]
    app:
      loadBalancer:
        servers: [{url: "http://%s"}]
`, chain, w.check, proxyMaxBody, strip, w.public, w.app)
}
