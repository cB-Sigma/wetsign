package otp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/httpsig"
	"github.com/cB-Sigma/wetsign/internal/gatetest"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeSender captures messages instead of sending them.
type fakeSender struct {
	mu   sync.Mutex
	sent []sent
	fail bool
}

type sent struct {
	to   Recipient
	text string
	ref  string
}

func (f *fakeSender) Send(ctx context.Context, to Recipient, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("gateway down; message was: " + text)
	}
	f.sent = append(f.sent, sent{to, text, MessageRef(ctx)})
	return nil
}

func (f *fakeSender) last(t *testing.T) sent {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sent) == 0 {
		t.Fatal("no message sent")
	}
	return f.sent[len(f.sent)-1]
}

var codeRE = regexp.MustCompile(`code (\d{6,8}) `)

func codeOf(t *testing.T, text string) string {
	t.Helper()
	m := codeRE.FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("no code in %q", text)
	}
	return m[1]
}

type harness struct {
	t       *testing.T
	clk     *clock
	sender  *fakeSender
	srv     http.Handler
	ran     int
	message string
}

const origin = "http://portal.test"

func numbers(_ context.Context, subject string) (Recipient, error) {
	switch subject {
	case "alice":
		return Recipient{Phone: "+919876543210"}, nil
	case "bob":
		return Recipient{Phone: "+919812345678"}, nil
	}
	return Recipient{}, errors.New("no number")
}

func newHarness(t *testing.T, extra ...gate.Approver) *harness {
	t.Helper()
	h := &harness{t: t, clk: &clock{t: time.Unix(1_800_000_000, 0)}, sender: &fakeSender{}, message: "Pay ₹5,000 to Acme Ltd"}
	ap, err := New(Config{Sender: h.sender, Recipient: numbers, Now: h.clk.now})
	if err != nil {
		t.Fatal(err)
	}
	g, err := gate.New(gate.Config{Site: "Test portal", Identity: gatetest.UserHeader, Approvers: append([]gate.Approver{ap}, extra...),
		Audit: audit.Discard, Now: h.clk.now})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(g.Prefix(), g.Handler())
	sum := func(_ *http.Request, _ []byte) (gate.Summary, error) {
		return gate.Summary{Message: h.message, Risk: "payment"}, nil
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { h.ran++; w.WriteHeader(200) })
	mux.Handle("POST /pay", g.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierFriction}, Summarize: sum})(ok))
	mux.Handle("POST /sign", g.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierPresence}, Summarize: sum})(ok))
	mux.Handle("POST /file", g.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierPresenceDisplay}, Summarize: sum})(ok))
	h.srv = mux
	return h
}

func (h *harness) do(method, path, user, body string, hdr ...string) *httptest.ResponseRecorder {
	hdr = append(hdr, "Origin", origin)
	return gatetest.Do(h.srv, method, origin+path, user, "application/json", body, hdr...)
}

func (h *harness) challenge(path, user string) gatetest.Problem {
	h.t.Helper()
	w := h.do("POST", path, user, `{"n":1}`)
	if w.Code != http.StatusUnauthorized {
		h.t.Fatalf("challenge: %d %s", w.Code, w.Body)
	}
	return gatetest.Parse(w)
}

func (h *harness) start(id, user string) *httptest.ResponseRecorder {
	return h.do("POST", "/.wetsign/approvals/"+id+"/start", user, `{"approver":"otp"}`)
}

func (h *harness) complete(id, user, code string) (int, map[string]any) {
	w := h.do("POST", "/.wetsign/approvals/"+id+"/complete", user, `{"approver":"otp","response":{"code":"`+code+`"}}`)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func wcode(out map[string]any) string {
	ws, _ := out["wetsign"].(map[string]any)
	c, _ := ws["code"].(string)
	return c
}

func wrong(code string) string {
	b := []byte(code)
	b[0] = '0' + (b[0]-'0'+1)%10
	return string(b)
}

func TestHappyPathOnTierOneRoute(t *testing.T) {
	h := newHarness(t)
	p := h.challenge("/pay", "alice")
	w := h.start(p.Wetsign.Approval.ID, "alice")
	if w.Code != 200 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	msg := h.sender.last(t)
	code := codeOf(t, msg.text)
	if strings.Contains(w.Body.String(), code) {
		t.Fatalf("the code reached the browser: %s", w.Body)
	}
	var started struct {
		Client struct {
			Message string `json:"message"`
			Input   string `json:"input"`
			Digits  int    `json:"digits"`
			Ref     string `json:"ref"`
		} `json:"client"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &started)
	if started.Client.Message != "Enter the code sent to the phone ending ••10" || started.Client.Input != "code" || started.Client.Digits != 6 {
		t.Fatalf("client: %+v", started.Client)
	}
	if msg.to.Phone != "+919876543210" || msg.ref != started.Client.Ref || !strings.Contains(msg.text, "Ref "+msg.ref) {
		t.Fatalf("message: %+v ref %q", msg, started.Client.Ref)
	}
	if !strings.Contains(msg.text, "Pay Rs 5,000 to Acme Ltd") || !strings.HasPrefix(msg.text, "Test portal: code ") {
		t.Fatalf("text: %q", msg.text)
	}
	st, out := h.complete(p.Wetsign.Approval.ID, "alice", code)
	tok, _ := out["retry_token"].(string)
	if st != 200 || out["state"] != "approved" || tok == "" {
		t.Fatalf("complete: %d %v", st, out)
	}
	if w := h.do("POST", "/pay", "alice", `{"n":1}`, gate.HeaderApproval, tok); w.Code != 200 || h.ran != 1 {
		t.Fatalf("retry: %d %s", w.Code, w.Body)
	}
}

func TestNotOfferedAboveTierOne(t *testing.T) {
	// Only OTP: the higher routes are refused outright.
	h := newHarness(t)
	for _, path := range []string{"/sign", "/file"} {
		w := h.do("POST", path, "alice", `{"n":1}`)
		if w.Code != http.StatusForbidden || gatetest.Parse(w).Wetsign.Code != "no_approver" {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	// With a tier-3 approver present the challenge exists, but OTP is neither offered nor startable.
	h = newHarness(t, &gatetest.Approver{ID: "phone", Grade: gatetest.Phone})
	for _, path := range []string{"/sign", "/file"} {
		w := h.do("POST", path, "alice", `{"n":1}`)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: %d", path, w.Code)
		}
		if strings.Contains(w.Body.String(), `"id":"otp"`) {
			t.Fatalf("%s: otp offered: %s", path, w.Body)
		}
		id := gatetest.Parse(w).Wetsign.Approval.ID
		if w := h.start(id, "alice"); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "tier_too_low") {
			t.Fatalf("%s start: %d %s", path, w.Code, w.Body)
		}
	}
	if len(h.sender.sent) != 0 {
		t.Fatal("a message was sent for a route OTP cannot serve")
	}
}

func TestWrongCodesDeny(t *testing.T) {
	h := newHarness(t)
	id := h.challenge("/pay", "alice").Wetsign.Approval.ID
	h.start(id, "alice")
	code := codeOf(t, h.sender.last(t).text)
	for i := 0; i < 2; i++ {
		if st, out := h.complete(id, "alice", wrong(code)); st != 200 || out["state"] != "pending" {
			t.Fatalf("wrong %d: %d %v", i, st, out)
		}
	}
	if st, out := h.complete(id, "alice", "12ab"); st != http.StatusForbidden || wcode(out) != "denied" {
		t.Fatalf("third wrong: %d %v", st, out)
	}
	if st, out := h.complete(id, "alice", code); st == 200 || out["retry_token"] != nil {
		t.Fatalf("right code after denial: %d %v", st, out)
	}
}

func TestCodeOfAnotherApprovalRejected(t *testing.T) {
	h := newHarness(t)
	a := h.challenge("/pay", "alice").Wetsign.Approval.ID
	b := h.challenge("/pay", "alice").Wetsign.Approval.ID
	h.start(a, "alice")
	codeA := codeOf(t, h.sender.last(t).text)
	h.start(b, "alice")
	codeB := codeOf(t, h.sender.last(t).text)
	if codeA == codeB {
		t.Skip("codes collided by chance")
	}
	if st, out := h.complete(b, "alice", codeA); st != 200 || out["state"] != "pending" {
		t.Fatalf("A's code on B: %d %v", st, out)
	}
	if st, out := h.complete(b, "alice", codeB); st != 200 || out["state"] != "approved" {
		t.Fatalf("B's code: %d %v", st, out)
	}
}

func TestExpiry(t *testing.T) {
	h := newHarness(t)
	id := h.challenge("/pay", "alice").Wetsign.Approval.ID
	h.start(id, "alice")
	code := codeOf(t, h.sender.last(t).text)
	h.clk.add(3*time.Minute + time.Second)
	if st, out := h.complete(id, "alice", code); st != http.StatusGone || out["retry_token"] != nil {
		t.Fatalf("after expiry: %d %v", st, out)
	}
}

func TestResendInvalidatesOldCode(t *testing.T) {
	h := newHarness(t)
	id := h.challenge("/pay", "alice").Wetsign.Approval.ID
	h.start(id, "alice")
	old := codeOf(t, h.sender.last(t).text)
	if w := h.start(id, "alice"); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "rate_limited") {
		t.Fatalf("immediate re-send: %d %s", w.Code, w.Body)
	}
	if len(h.sender.sent) != 1 {
		t.Fatal("a refused re-send still sent a message")
	}
	h.clk.add(31 * time.Second)
	if w := h.start(id, "alice"); w.Code != 200 {
		t.Fatalf("re-send: %d %s", w.Code, w.Body)
	}
	fresh := codeOf(t, h.sender.last(t).text)
	if fresh != old {
		if st, out := h.complete(id, "alice", old); st != 200 || out["state"] != "pending" {
			t.Fatalf("old code: %d %v", st, out)
		}
	}
	if st, out := h.complete(id, "alice", fresh); st != 200 || out["state"] != "approved" {
		t.Fatalf("new code: %d %v", st, out)
	}
}

func TestResendKeepsUsedTries(t *testing.T) {
	h := newHarness(t)
	id := h.challenge("/pay", "alice").Wetsign.Approval.ID
	h.start(id, "alice")
	code := codeOf(t, h.sender.last(t).text)
	h.complete(id, "alice", wrong(code))
	h.complete(id, "alice", wrong(code))
	h.clk.add(31 * time.Second)
	h.start(id, "alice")
	fresh := codeOf(t, h.sender.last(t).text)
	if st, out := h.complete(id, "alice", wrong(fresh)); st != http.StatusForbidden || wcode(out) != "denied" {
		t.Fatalf("a re-send gave back tries: %d %v", st, out)
	}
}

func TestSenderFailureRefuses(t *testing.T) {
	h := newHarness(t)
	h.sender.fail = true
	id := h.challenge("/pay", "alice").Wetsign.Approval.ID
	w := h.start(id, "alice")
	if w.Code < 400 || strings.Contains(w.Body.String(), "code ") || strings.Contains(w.Body.String(), "gateway down") {
		t.Fatalf("start with failing sender: %d %s", w.Code, w.Body)
	}
	if st, _ := h.complete(id, "alice", "000000"); st == 200 {
		t.Fatal("complete accepted without a started attempt")
	}
}

func TestRecipientLookupFailure(t *testing.T) {
	h := newHarness(t)
	id := h.challenge("/pay", "carol").Wetsign.Approval.ID
	w := h.start(id, "carol")
	if w.Code != http.StatusConflict || gatetest.Parse(w).Wetsign.Code != "not_enrolled" {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
}

func TestMessageFitsWithLongVerb(t *testing.T) {
	h := newHarness(t)
	h.message = "Transfer ₹12,34,56,789 from the district treasury account to " + strings.Repeat("a very long payee name ", 10)
	id := h.challenge("/pay", "alice").Wetsign.Approval.ID
	if w := h.start(id, "alice"); w.Code != 200 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	text := h.sender.last(t).text
	code := codeOf(t, text)
	if len(text) > 160 || !strings.Contains(text, "Transfer Rs 12,34,56,789") || !strings.Contains(text, "...") || !strings.Contains(text, "Ref ") {
		t.Fatalf("text (%d): %q", len(text), text)
	}
	for _, r := range text {
		if !gsmSafe(r) {
			t.Fatalf("unsafe character %q in %q", r, text)
		}
	}
	if st, out := h.complete(id, "alice", code); st != 200 || out["state"] != "approved" {
		t.Fatalf("complete: %d %v", st, out)
	}
}

func TestRender(t *testing.T) {
	long := strings.Repeat("x", 300)
	for _, tc := range []struct{ site, message string }{{"", "Pay"}, {long, long}, {"स्थल", "भुगतान ₹5"}, {"A\x00B", "Del\u202eete"}} {
		out, err := render(DefaultTemplate, tc.site, tc.message, "01234567", "abcdef")
		if err != nil || len(out) > 160 || !strings.Contains(out, "code 01234567 to ") || !strings.HasSuffix(out, "Ref abcdef") {
			t.Fatalf("%q: %q %v", tc.message, out, err)
		}
		for _, r := range out {
			if !gsmSafe(r) {
				t.Fatalf("unsafe %q in %q", r, out)
			}
		}
	}
}

func TestConfigValidation(t *testing.T) {
	s := &fakeSender{}
	bad := []Config{
		{Sender: s},
		{Recipient: numbers},
		{Sender: s, Recipient: numbers, Digits: 5},
		{Sender: s, Recipient: numbers, Digits: 9},
		{Sender: s, Recipient: numbers, MaxTries: 11},
		{Sender: s, Recipient: numbers, Template: "code {code}"},
		{Sender: s, Recipient: numbers, Template: "{message}"},
		{Sender: s, Recipient: numbers, Template: "{code} {code} {message}"},
		{Sender: s, Recipient: numbers, Template: "{code} {message} {other}"},
		{Sender: s, Recipient: numbers, Template: "€ {code} {message}"},
		{Sender: s, Recipient: numbers, Template: strings.Repeat("x", 140) + "{code}{message}"},
		{Recipient: numbers, HTTP: &HTTPSender{URL: "http://sms.example/send"}},
	}
	for i, c := range bad {
		if _, err := New(c); err == nil {
			t.Fatalf("config %d accepted", i)
		}
	}
	a, err := New(Config{Sender: s, Recipient: numbers})
	if err != nil {
		t.Fatal(err)
	}
	if a.Info().Max != maxGrade || maxGrade.Tier != gate.TierFriction || maxGrade.Binding != gate.Asserted {
		t.Fatalf("max: %+v", a.Info().Max)
	}
}

func TestCodesAreUniformDigits(t *testing.T) {
	ch := []byte("challenge")
	for _, n := range []int{6, 7, 8} {
		lead := 0
		var first [10]int
		for i := 0; i < 5000; i++ {
			secret := []byte{byte(i), byte(i >> 8), 1, 2, 3}
			c := Code(secret, ch, n)
			if len(c) != n || strings.Trim(c, "0123456789") != "" {
				t.Fatalf("code %q", c)
			}
			if c[0] == '0' {
				lead++
			}
			first[c[0]-'0']++
		}
		if lead == 0 {
			t.Fatalf("%d digits: no leading zero in 5000 codes", n)
		}
		for d, k := range first {
			if k < 350 || k > 650 { // expected 500 each
				t.Fatalf("%d digits: first digit %d appeared %d times", n, d, k)
			}
		}
	}
	if Code([]byte("k"), []byte("a"), 6) == Code([]byte("k"), []byte("b"), 6) && Code([]byte("k"), []byte("c"), 6) == Code([]byte("k"), []byte("a"), 6) {
		t.Fatal("the code does not depend on the challenge")
	}
}

func TestHTTPSender(t *testing.T) {
	key, err := httpsig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	status := 202
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, err := httpsig.Verify(r, body, httpsig.VerifyOptions{Tag: Tag,
			Required: []string{"@method", "@authority", "@path", "content-digest", "content-type"},
			Key: func(id string) ed25519.PublicKey {
				if id == key.ID {
					return key.Private.Public().(ed25519.PublicKey)
				}
				return nil
			}})
		if err != nil {
			w.WriteHeader(401)
			return
		}
		_ = json.Unmarshal(body, &got)
		w.WriteHeader(status)
	}))
	defer srv.Close()
	s := &HTTPSender{URL: srv.URL + "/send", Key: key}
	if err := s.Send(withRef(context.Background(), "abc123"), Recipient{Phone: "+919876543210"}, "code 123456"); err != nil {
		t.Fatal(err)
	}
	if got["to"] != "+919876543210" || got["text"] != "code 123456" || got["ref"] != "abc123" {
		t.Fatalf("body: %v", got)
	}
	status = 500
	err = s.Send(context.Background(), Recipient{Phone: "+919876543210"}, "code 654321")
	if err == nil || strings.Contains(err.Error(), "654321") {
		t.Fatalf("non-2xx: %v", err)
	}
	other, _ := httpsig.NewKey()
	status = 200
	if err := (&HTTPSender{URL: srv.URL, Key: other}).Send(context.Background(), Recipient{Phone: "+919876543210"}, "x"); err == nil {
		t.Fatal("a request signed with an unknown key was accepted")
	}
}

func TestConcurrentGuessesCannotExceedTheLimit(t *testing.T) {
	h := newHarness(t)
	id := h.challenge("/pay", "alice").Wetsign.Approval.ID
	h.start(id, "alice")
	code := codeOf(t, h.sender.last(t).text)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.complete(id, "alice", wrong(code))
		}()
	}
	wg.Wait()
	if st, out := h.complete(id, "alice", code); st == 200 || out["retry_token"] != nil {
		t.Fatalf("right code after 20 concurrent wrong ones: %d %v", st, out)
	}
}
