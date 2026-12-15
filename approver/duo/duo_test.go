package duo

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
)

const (
	ikey = "DIXXXXXXXXXXXXXXXXXX"
	skey = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
)

// fakeDuo checks every request's signature with its own implementation of the documented v5 scheme and answers
// from canned responses.
type fakeDuo struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	preauth  string // JSON "response" object
	auth     string
	status   []string // successive auth_status responses; the last one repeats
	httpCode int
	raw      string // a raw body to send instead of an envelope
	lastAuth map[string]string
	preCalls int
	badSigs  int
}

func newFake(t *testing.T) *fakeDuo {
	f := &fakeDuo{t: t,
		preauth: `{"result":"auth","txid":"tx-1","verification_code":"074","expiration":0}`,
		auth:    `{"txid":"tx-1"}`,
		status:  []string{`{"result":"waiting","status":"pushed","status_msg":"Pushed a login request to your device..."}`, `{"result":"allow","status":"allow","status_msg":"Success. Logging you in..."}`},
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func enc(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.IndexByte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.~-", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func (f *fakeDuo) verify(r *http.Request, body []byte) bool {
	date := r.Header.Get("Date")
	if _, err := time.Parse("Mon, 02 Jan 2006 15:04:05 -0000", date); err != nil {
		return false
	}
	q, _ := url.ParseQuery(r.URL.RawQuery)
	var keys []string
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, enc(k)+"="+enc(q.Get(k)))
	}
	bh := sha512.Sum512(body)
	hh := sha512.Sum512(nil)
	canon := strings.Join([]string{date, r.Method, strings.ToLower(r.Host), r.URL.Path, strings.Join(parts, "&"), hex.EncodeToString(bh[:]), hex.EncodeToString(hh[:])}, "\n")
	m := hmac.New(sha512.New, []byte(skey))
	m.Write([]byte(canon))
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(ikey+":"+hex.EncodeToString(m.Sum(nil))))
	return hmac.Equal([]byte(r.Header.Get("Authorization")), []byte(want))
}

func (f *fakeDuo) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.verify(r, body) {
		f.badSigs++
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"stat":"FAIL","code":40103,"message":"Invalid signature in request credentials"}`)
		return
	}
	if f.httpCode != 0 {
		w.WriteHeader(f.httpCode)
		_, _ = io.WriteString(w, `{"stat":"FAIL","code":50000,"message":"error"}`)
		return
	}
	if f.raw != "" {
		_, _ = io.WriteString(w, f.raw)
		return
	}
	var resp string
	switch r.Method + " " + r.URL.Path {
	case "POST /auth/v2/preauth":
		f.preCalls++
		resp = f.preauth
	case "POST /auth/v2/auth":
		if r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(400)
			return
		}
		f.lastAuth = map[string]string{}
		_ = json.Unmarshal(body, &f.lastAuth)
		resp = f.auth
	case "GET /auth/v2/auth_status":
		if r.URL.Query().Get("txid") != "tx-1" {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"stat":"FAIL","code":40002,"message":"Invalid request parameters"}`)
			return
		}
		resp = f.status[0]
		if len(f.status) > 1 {
			f.status = f.status[1:]
		}
	default:
		w.WriteHeader(404)
		return
	}
	_, _ = io.WriteString(w, `{"stat":"OK","response":`+resp+`}`)
}

func (f *fakeDuo) set(fn func(f *fakeDuo)) { f.mu.Lock(); fn(f); f.mu.Unlock() }

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

func newApprover(t *testing.T, f *fakeDuo, mut func(*Config)) (*Approver, *clock) {
	t.Helper()
	clk := &clock{now: time.Now()}
	u, _ := url.Parse(f.srv.URL)
	cfg := Config{APIHost: u.Host, IntegrationKey: ikey, SecretKey: skey, Scheme: "http", Now: clk.Now}
	if mut != nil {
		mut(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a, clk
}

func session() *gate.Session {
	ch := make([]byte, 32)
	for i := range ch {
		ch[i] = byte(i + 0xa0)
	}
	return &gate.Session{ApprovalID: "ap1", Challenge: ch, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(3 * time.Minute),
		Action: gate.Action{Subject: "alice", Summary: gate.Summary{Message: "Pay ₹5,000 to Acme Ltd", Risk: "payment", Site: "Portal",
			Fields: []gate.Field{{Label: "Account", Value: "XX12 & co=1"}}}}}
}

func TestHappyPathVerifiedPush(t *testing.T) {
	f := newFake(t)
	a, _ := newApprover(t, f, nil)
	s := session()
	client, err := a.Start(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if c := client.(map[string]any); c["code"] != "074" || !strings.Contains(c["message"].(string), "074") {
		t.Fatalf("client: %v", client)
	}
	got := f.lastAuth
	if got["txid"] != "tx-1" || got["factor"] != "push" || got["device"] != "auto" || got["async"] != "1" || got["username"] != "alice" || got["type"] != "approval: payment" {
		t.Fatalf("auth params: %v", got)
	}
	info, err := url.ParseQuery(got["pushinfo"])
	if err != nil || info.Get("Action") != "Pay ₹5,000 to Acme Ltd" || info.Get("Account") != "XX12 & co=1" || info.Get("Check") != "a0a1a2a3" || info.Get("Site") != "Portal" {
		t.Fatalf("pushinfo: %q %v", got["pushinfo"], err)
	}
	out, err := a.Poll(context.Background(), s)
	if err != nil || out.Status != gate.StatusPending {
		t.Fatalf("first poll: %+v %v", out, err)
	}
	out, err = a.Poll(context.Background(), s)
	if err != nil || out.Status != gate.StatusApproved || string(out.Challenge) != string(s.Challenge) || out.Grade != maxGrade {
		t.Fatalf("second poll: %+v %v", out, err)
	}
	if strings.Contains(string(out.Evidence), skey) || !strings.Contains(string(out.Evidence), `"verified_push":true`) {
		t.Fatalf("evidence: %s", out.Evidence)
	}
}

func TestPlainPush(t *testing.T) {
	f := newFake(t)
	off := false
	a, _ := newApprover(t, f, func(c *Config) { c.VerifiedPush = &off })
	s := session()
	client, err := a.Start(context.Background(), s)
	if err != nil || f.preCalls != 0 || f.lastAuth["txid"] != "" {
		t.Fatalf("plain push must not call preauth: %v %d %v", err, f.preCalls, f.lastAuth)
	}
	if c := client.(map[string]any); c["code"] != nil || c["message"] != "Approve the request in Duo Mobile" {
		t.Fatalf("client: %v", c)
	}
}

func started(t *testing.T, f *fakeDuo) (*Approver, *gate.Session, *clock) {
	t.Helper()
	a, clk := newApprover(t, f, nil)
	s := session()
	if _, err := a.Start(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	return a, s, clk
}

func TestPollOutcomes(t *testing.T) {
	cases := []struct {
		name   string
		status string
		want   gate.Status // "" means an error
	}{
		{"deny", `{"result":"deny","status":"deny","status_msg":"Login request denied."}`, gate.StatusDenied},
		{"fraud", `{"result":"deny","status":"fraud","status_msg":"x"}`, gate.StatusDenied},
		{"timeout", `{"result":"deny","status":"timeout","status_msg":"Login timed out."}`, gate.StatusDenied},
		{"bypass", `{"result":"allow","status":"bypass","status_msg":"Allowing unknown user"}`, ""},
		{"trusted device", `{"result":"allow","status":"allow","status_msg":"Success","trusted_device_token":"tok"}`, ""},
		{"trusted device null", `{"result":"allow","status":"allow","status_msg":"Success","trusted_device_token":null}`, ""},
		{"remembered message", `{"result":"allow","status":"allow","status_msg":"Remembered device: skipping"}`, ""},
		{"unknown result", `{"result":"maybe","status":"allow"}`, ""},
		{"unknown waiting status", `{"result":"waiting","status":"calling"}`, ""},
		{"empty", `{}`, ""},
		{"allow", `{"result":"allow","status":"allow","status_msg":"Success. Logging you in..."}`, gate.StatusApproved},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			f.status = []string{tc.status}
			a, s, _ := started(t, f)
			out, err := a.Poll(context.Background(), s)
			if tc.want == "" {
				if err == nil || out.Status == gate.StatusApproved {
					t.Fatalf("accepted: %+v", out)
				}
				return
			}
			if err != nil || out.Status != tc.want {
				t.Fatalf("got %+v %v", out, err)
			}
		})
	}
}

func TestWaitingPastPushLifetimeIsDenied(t *testing.T) {
	f := newFake(t)
	f.status = []string{`{"result":"waiting","status":"pushed"}`}
	a, s, clk := started(t, f)
	clk.Advance(90 * time.Second)
	if out, err := a.Poll(context.Background(), s); err != nil || out.Status != gate.StatusDenied {
		t.Fatalf("got %+v %v", out, err)
	}
	f.set(func(f *fakeDuo) { f.status = []string{`{"result":"allow","status":"allow"}`} })
	if out, err := a.Poll(context.Background(), s); err == nil || out.Status == gate.StatusApproved {
		t.Fatal("a late allow was accepted")
	}
}

func TestStartFailures(t *testing.T) {
	cases := []struct {
		name string
		mut  func(f *fakeDuo)
		cfg  func(c *Config)
	}{
		{"bad signature", nil, func(c *Config) { c.SecretKey = "wrong" }},
		{"http 500", func(f *fakeDuo) { f.httpCode = 500 }, nil},
		{"malformed json", func(f *fakeDuo) { f.raw = `{"stat":"OK","response":` }, nil},
		{"stat fail", func(f *fakeDuo) { f.raw = `{"stat":"FAIL","code":40002}` }, nil},
		{"preauth allow (bypass user)", func(f *fakeDuo) { f.preauth = `{"result":"allow","status_msg":"Allowing unknown user"}` }, nil},
		{"preauth enroll", func(f *fakeDuo) { f.preauth = `{"result":"enroll"}` }, nil},
		{"no verification code", func(f *fakeDuo) { f.preauth = `{"result":"auth","devices":[]}` }, nil},
		{"txid mismatch", func(f *fakeDuo) { f.auth = `{"txid":"tx-other"}` }, nil},
		{"no txid", func(f *fakeDuo) { f.auth = `{}` }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			if tc.mut != nil {
				tc.mut(f)
			}
			a, _ := newApprover(t, f, tc.cfg)
			s := session()
			if _, err := a.Start(context.Background(), s); err == nil {
				t.Fatal("started")
			}
			if s.State != nil {
				t.Fatal("state stored after a failed start")
			}
		})
	}
	// The fake refused the wrongly signed request: the signature is what Duo checks.
	f := newFake(t)
	a, _ := newApprover(t, f, func(c *Config) { c.SecretKey = "wrong" })
	_, err := a.Start(context.Background(), session())
	if f.badSigs == 0 || err == nil || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("bad signature: %d %v", f.badSigs, err)
	}
}

func TestPollFailures(t *testing.T) {
	for name, mut := range map[string]func(f *fakeDuo){
		"http 500":       func(f *fakeDuo) { f.httpCode = 500 },
		"malformed json": func(f *fakeDuo) { f.raw = `not json` },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			a, s, _ := started(t, f)
			f.set(mut)
			if out, err := a.Poll(context.Background(), s); err == nil || out.Status == gate.StatusApproved {
				t.Fatalf("got %+v", out)
			}
		})
	}
	// A state from another approval (another challenge) is refused before Duo is asked.
	f := newFake(t)
	a, s, _ := started(t, f)
	other := session()
	other.Challenge = make([]byte, 32)
	other.State = s.State
	if _, err := a.Poll(context.Background(), other); err == nil {
		t.Fatal("state of another challenge accepted")
	}
}

func TestThroughGate(t *testing.T) {
	f := newFake(t)
	a, _ := newApprover(t, f, func(c *Config) { c.Now = nil })
	g, err := gate.New(gate.Config{Site: "Portal", Approvers: []gate.Approver{a}, Audit: audit.Discard, Origins: []string{"https://portal.test"},
		Identity: func(r *http.Request) (gate.Identity, error) {
			if u := r.Header.Get("X-User"); u != "" {
				return gate.Identity{Subject: u}, nil
			}
			return gate.Identity{}, errors.New("anonymous")
		}})
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	mux := http.NewServeMux()
	mux.Handle(g.Prefix(), g.Handler())
	mux.Handle("POST /pay", g.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierPresenceDisplay},
		Summarize: func(*http.Request, []byte) (gate.Summary, error) {
			return gate.Summary{Message: "Pay", Risk: "payment"}, nil
		}})(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran++ })))
	do := func(method, path, body string, hdr ...string) map[string]any {
		r := httptest.NewRequest(method, "https://portal.test"+path, strings.NewReader(body))
		r.Header.Set("X-User", "alice")
		r.Header.Set("Origin", "https://portal.test")
		r.Header.Set("Content-Type", "application/json")
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	id := do("POST", "/pay", "{}")["wetsign"].(map[string]any)["approval"].(map[string]any)["id"].(string)
	do("POST", "/.wetsign/approvals/"+id+"/start", `{"approver":"duo"}`)
	if st := do("GET", "/.wetsign/approvals/"+id, ""); st["retry_token"] != nil {
		t.Fatal("token while waiting")
	}
	st := do("GET", "/.wetsign/approvals/"+id, "")
	tok, _ := st["retry_token"].(string)
	if tok == "" {
		t.Fatalf("status: %v", st)
	}
	do("POST", "/pay", "{}", gate.HeaderApproval, tok)
	if ran != 1 {
		t.Fatal("not released")
	}
}
