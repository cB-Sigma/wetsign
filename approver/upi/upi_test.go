package upi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/internal/gatetest"
)

var secret = []byte("0123456789abcdef0123456789abcdef-test-only")

// fakeGateway records orders and verifies callbacks with the generic HMAC driver.
type fakeGateway struct {
	HMACWebhook
	mu     sync.Mutex
	orders []Order
	fail   bool
}

func (f *fakeGateway) CreateOrder(_ context.Context, o Order) (Created, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return Created{}, io.ErrUnexpectedEOF
	}
	f.orders = append(f.orders, o)
	return Created{QRPayload: "upi://pay?pa=acme@bank&am=5000.00&tr=" + o.Reference, ExpiresAt: time.Now().Add(5 * time.Minute)}, nil
}

type harness struct {
	t      *testing.T
	gw     *fakeGateway
	srv    http.Handler
	ran    int
	fields []gate.Field
}

const origin = "http://portal.test"

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, gw: &fakeGateway{HMACWebhook: HMACWebhook{Secret: secret}},
		fields: []gate.Field{{Label: "Amount", Value: "₹5,000"}, {Label: "Payee", Value: "Acme Ltd"}}}
	ap, err := New(Config{Gateway: h.gw, Amount: FromSummaryFields("Amount", "Payee")})
	if err != nil {
		t.Fatal(err)
	}
	g, err := gate.New(gate.Config{Site: "Test portal", Identity: gatetest.UserHeader, Approvers: []gate.Approver{ap}, Audit: audit.Discard})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(g.Prefix(), g.Handler())
	sum := func(*http.Request, []byte) (gate.Summary, error) {
		return gate.Summary{Message: "Pay ₹5,000 to Acme Ltd", Risk: "payment", Fields: h.fields}, nil
	}
	mux.Handle("POST /pay", g.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierPresenceDisplay}, Summarize: sum})(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { h.ran++; w.WriteHeader(200) })))
	h.srv = mux
	return h
}

func (h *harness) do(method, path, user, body string, hdr ...string) *httptest.ResponseRecorder {
	if method != "GET" {
		hdr = append(hdr, "Origin", origin)
	}
	return gatetest.Do(h.srv, method, origin+path, user, "application/json", body, hdr...)
}

// begin challenges and starts the approver; it returns the approval ID and the order reference.
func (h *harness) begin() (string, string) {
	h.t.Helper()
	w := h.do("POST", "/pay", "alice", `{"amount":5000}`)
	if w.Code != http.StatusUnauthorized {
		h.t.Fatalf("challenge: %d %s", w.Code, w.Body)
	}
	p := gatetest.Parse(w)
	ch, err := base64.RawURLEncoding.DecodeString(p.Wetsign.Approval.Challenge)
	if err != nil {
		h.t.Fatal(err)
	}
	id := p.Wetsign.Approval.ID
	w = h.do("POST", "/.wetsign/approvals/"+id+"/start", "alice", `{"approver":"upi"}`)
	if w.Code != 200 {
		h.t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	var out struct {
		Client struct {
			Message   string `json:"message"`
			QR        string `json:"qr_svg"`
			Reference string `json:"reference"`
			Intent    string `json:"intent"`
		} `json:"client"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	c := out.Client
	if c.Reference != Reference(ch) || !strings.HasPrefix(c.QR, "<svg") || c.Message != "Scan with any UPI app and approve ₹5,000 to Acme Ltd" ||
		!strings.HasSuffix(c.Intent, c.Reference) {
		h.t.Fatalf("client: %+v", c)
	}
	return id, c.Reference
}

func payment(ref string, amount int64, currency, status, method string) string {
	b, _ := json.Marshal(map[string]any{"reference": ref, "amount_minor": amount, "currency": currency, "status": status,
		"payment_id": "pay_1", "method": method})
	return string(b)
}

func sign(body string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(body))
	return hex.EncodeToString(m.Sum(nil))
}

func (h *harness) callback(body, sig string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", origin+"/.wetsign/x/upi-upi/callback", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Signature", sig)
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, r)
	return w
}

type status struct {
	State string `json:"state"`
	Token string `json:"retry_token"`
}

func (h *harness) status(id string) status {
	h.t.Helper()
	w := h.do("GET", "/.wetsign/approvals/"+id, "alice", "")
	var s status
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	return s
}

func TestHappyPathThroughCallback(t *testing.T) {
	h := newHarness(t)
	id, ref := h.begin()
	if o := h.gw.orders; len(o) != 1 || o[0].AmountMinor != 500000 || o[0].Currency != "INR" || o[0].Payee != "Acme Ltd" || o[0].Reference != ref {
		t.Fatalf("orders: %+v", o)
	}
	if s := h.status(id); s.State != "pending" || s.Token != "" {
		t.Fatalf("before callback: %+v", s)
	}
	body := payment(ref, 500000, "INR", "captured", "upi")
	if w := h.callback(body, sign(body)); w.Code != 200 || w.Body.Len() != 0 {
		t.Fatalf("callback: %d %q", w.Code, w.Body)
	}
	s := h.status(id)
	if s.State != "approved" || s.Token == "" {
		t.Fatalf("after callback: %+v", s)
	}
	if w := h.do("POST", "/pay", "alice", `{"amount":5000}`, gate.HeaderApproval, s.Token); w.Code != 200 || h.ran != 1 {
		t.Fatalf("retry: %d %s", w.Code, w.Body)
	}
	// A replay of the same callback after the approval was used changes nothing and says nothing.
	if w := h.callback(body, sign(body)); w.Code != 200 || w.Body.Len() != 0 || h.ran != 1 {
		t.Fatalf("replay: %d %q ran=%d", w.Code, w.Body, h.ran)
	}
}

func TestMismatchedPaymentsDoNotApprove(t *testing.T) {
	for name, mk := range map[string]func(ref string) string{
		"amount":   func(ref string) string { return payment(ref, 499999, "INR", "captured", "upi") },
		"currency": func(ref string) string { return payment(ref, 500000, "USD", "captured", "upi") },
		"failed":   func(ref string) string { return payment(ref, 500000, "INR", "failed", "upi") },
		"card":     func(ref string) string { return payment(ref, 500000, "INR", "captured", "card") },
		"other reference": func(string) string {
			return payment(Reference([]byte("another challenge")), 500000, "INR", "captured", "upi")
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			id, ref := h.begin()
			body := mk(ref)
			if w := h.callback(body, sign(body)); w.Code != 200 || w.Body.Len() != 0 {
				t.Fatalf("callback: %d %q", w.Code, w.Body)
			}
			if s := h.status(id); s.State == "approved" || s.Token != "" {
				t.Fatalf("approved by %s: %+v", name, s)
			}
		})
	}
}

func TestFailedThenCapturedApproves(t *testing.T) {
	h := newHarness(t)
	id, ref := h.begin()
	failed := payment(ref, 500000, "INR", "failed", "upi")
	h.callback(failed, sign(failed))
	ok := payment(ref, 500000, "INR", "captured", "upi")
	h.callback(ok, sign(ok))
	if s := h.status(id); s.State != "approved" || s.Token == "" {
		t.Fatalf("status: %+v", s)
	}
}

func TestBadSignatureIsRefusedAndChangesNothing(t *testing.T) {
	h := newHarness(t)
	id, ref := h.begin()
	body := payment(ref, 500000, "INR", "captured", "upi")
	for _, sig := range []string{"", "zz", sign(body + " "), strings.Repeat("0", 64)} {
		if w := h.callback(body, sig); w.Code != http.StatusUnauthorized {
			t.Fatalf("sig %q: %d", sig, w.Code)
		}
	}
	if s := h.status(id); s.State != "pending" {
		t.Fatalf("status: %+v", s)
	}
	// Nothing was counted against the approval: a genuine callback still approves it.
	h.callback(body, sign(body))
	if s := h.status(id); s.State != "approved" {
		t.Fatalf("after genuine callback: %+v", s)
	}
}

func TestBrowserCannotForgeACapturedPayment(t *testing.T) {
	h := newHarness(t)
	id, ref := h.begin()
	pay := payment(ref, 500000, "INR", "captured", "upi")
	forged := []string{
		pay,
		`{"payment":` + pay + `,"mac":"` + strings.Repeat("00", 32) + `"}`,
		`{"payment":` + pay + `,"mac":"` + sign(pay) + `"}`, // signed with the gateway secret, not the envelope key
		`{"payment":` + pay + `}`,
	}
	for _, f := range forged {
		w := h.do("POST", "/.wetsign/approvals/"+id+"/complete", "alice", `{"approver":"upi","response":`+f+`}`)
		if w.Code == 200 || strings.Contains(w.Body.String(), "retry_token") {
			t.Fatalf("forged %s: %d %s", f, w.Code, w.Body)
		}
	}
	if s := h.status(id); s.State == "approved" {
		t.Fatalf("status: %+v", s)
	}
}

func TestEnvelopeIsBoundToTheApproval(t *testing.T) {
	gw := &fakeGateway{HMACWebhook: HMACWebhook{Secret: secret}}
	a, err := New(Config{Gateway: gw, Amount: FromSummaryFields("Amount", "Payee")})
	if err != nil {
		t.Fatal(err)
	}
	ch := []byte("challenge-1")
	s := &gate.Session{ApprovalID: "A1", Challenge: ch, ExpiresAt: time.Now().Add(time.Minute),
		Action: gate.Action{Summary: gate.Summary{Fields: []gate.Field{{Label: "Amount", Value: "5000"}, {Label: "Payee", Value: "Acme"}}}}}
	s.State, _ = json.Marshal(state{Reference: Reference(ch), Amount: 500000, Currency: "INR"})
	pay := []byte(payment(Reference(ch), 500000, "INR", "captured", "upi"))
	p, err := gw.VerifyCallback(&http.Request{Header: http.Header{"X-Signature": {sign(string(pay))}}}, pay)
	if err != nil {
		t.Fatal(err)
	}
	pj, _ := json.Marshal(p)
	env := func(approvalID string) json.RawMessage {
		b, _ := json.Marshal(envelope{Payment: pj, MAC: hex.EncodeToString(a.mac(approvalID, pj))})
		return b
	}
	if out, err := a.Complete(context.Background(), s, env("A1")); err != nil || out.Status != gate.StatusApproved || string(out.Challenge) != string(ch) {
		t.Fatalf("own envelope: %+v %v", out, err)
	}
	if out, err := a.Complete(context.Background(), s, env("A2")); err == nil || out.Status == gate.StatusApproved {
		t.Fatalf("another approval's envelope: %+v", out)
	}
	other, _ := New(Config{Gateway: gw, Amount: FromSummaryFields("Amount", "Payee")})
	b, _ := json.Marshal(envelope{Payment: pj, MAC: hex.EncodeToString(other.mac("A1", pj))})
	if _, err := a.Complete(context.Background(), s, b); err == nil {
		t.Fatal("an envelope from another process key was accepted")
	}
}

func TestUnknownReferenceIsAnswered200(t *testing.T) {
	h := newHarness(t)
	id, _ := h.begin()
	for _, ref := range []string{Reference([]byte("nobody")), "not-a-reference", ""} {
		body := payment(ref, 500000, "INR", "captured", "upi")
		w := h.callback(body, sign(body))
		if ref == "" {
			if w.Code != http.StatusUnauthorized { // the driver refuses an incomplete body
				t.Fatalf("empty ref: %d", w.Code)
			}
			continue
		}
		if w.Code != 200 || w.Body.Len() != 0 {
			t.Fatalf("%q: %d %q", ref, w.Code, w.Body)
		}
	}
	if s := h.status(id); s.State != "pending" {
		t.Fatalf("status: %+v", s)
	}
}

func TestStartRefusesWithoutAmount(t *testing.T) {
	for name, fields := range map[string][]gate.Field{
		"no amount":    {{Label: "Payee", Value: "Acme Ltd"}},
		"no payee":     {{Label: "Amount", Value: "5000"}},
		"bad amount":   {{Label: "Amount", Value: "5,00"}, {Label: "Payee", Value: "Acme Ltd"}},
		"two amounts":  {{Label: "Amount", Value: "5000"}, {Label: "Amount", Value: "1"}, {Label: "Payee", Value: "Acme Ltd"}},
		"empty payee":  {{Label: "Amount", Value: "5000"}, {Label: "Payee", Value: " "}},
		"zero amount":  {{Label: "Amount", Value: "0"}, {Label: "Payee", Value: "Acme Ltd"}},
		"other labels": {{Label: "amount", Value: "5000"}, {Label: "payee", Value: "Acme Ltd"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.fields = fields
			w := h.do("POST", "/pay", "alice", `{"amount":5000}`)
			id := gatetest.Parse(w).Wetsign.Approval.ID
			w = h.do("POST", "/.wetsign/approvals/"+id+"/start", "alice", `{"approver":"upi"}`)
			if w.Code != http.StatusBadRequest || gatetest.Parse(w).Wetsign.Code != "unreadable_action" || len(h.gw.orders) != 0 {
				t.Fatalf("start: %d %s orders=%d", w.Code, w.Body, len(h.gw.orders))
			}
		})
	}
}

func TestGatewayFailureRefusesStart(t *testing.T) {
	h := newHarness(t)
	h.gw.fail = true
	w := h.do("POST", "/pay", "alice", `{"amount":5000}`)
	id := gatetest.Parse(w).Wetsign.Approval.ID
	if w := h.do("POST", "/.wetsign/approvals/"+id+"/start", "alice", `{"approver":"upi"}`); w.Code < 400 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
}

func TestParseRupees(t *testing.T) {
	good := map[string]int64{
		"₹5,000": 500000, "5000.50": 500050, "1,24,000.50": 12400050, "₹ 1,24,000": 12400000, "124,000": 12400000,
		"1,234,567.5": 123456750, "12,34,567": 123456700, "5": 500, "0.50": 50, "99,999": 9999900, "₹1": 100,
	}
	for in, want := range good {
		if got, err := ParseRupees(in); err != nil || got != want {
			t.Errorf("%q: %d %v, want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"5,00", "5000.123", "-5", "5e3", "", "₹", "0", "0.00", "05000", "5,0000", ",500", "500,", "5000.",
		".50", "1,23,4567", "12,345,67", "5 000", "+5", "Rs 5000", "₹₹5", "5000.5a", "1,24,000.50.1", "99999999999999", "५०००", "0x10"} {
		if got, err := ParseRupees(in); err == nil {
			t.Errorf("%q accepted as %d", in, got)
		}
	}
}

func TestFormatAmount(t *testing.T) {
	for minor, want := range map[int64]string{500000: "₹5,000", 12400050: "₹1,24,000.50", 100: "₹1", 5: "₹0.05", 123456789: "₹12,34,567.89"} {
		if got := FormatAmount(minor, "INR"); got != want {
			t.Errorf("%d: %q, want %q", minor, got, want)
		}
	}
	if got := FormatAmount(1250, "USD"); got != "USD 12.50" {
		t.Errorf("USD: %q", got)
	}
}

func TestReference(t *testing.T) {
	a, b := Reference([]byte("challenge")), Reference([]byte("challenge"))
	if a != b || !validReference(a) || len(a) != 22 || a == Reference([]byte("challengf")) {
		t.Fatalf("reference %q %q", a, b)
	}
	d := sha256.Sum256([]byte("wetsign-upi-v1\x00challenge"))
	if want := "ws" + refEncoding.EncodeToString(d[:])[:20]; a != want {
		t.Fatalf("reference %q, want %q", a, want)
	}
	for _, c := range a {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		default:
			t.Fatalf("character %q", c)
		}
	}
}

func TestMaxGradeIsFixed(t *testing.T) {
	a, err := New(Config{Gateway: &fakeGateway{}, Amount: FromSummaryFields("Amount", "Payee")})
	if err != nil {
		t.Fatal(err)
	}
	m := a.Info().Max
	if m.Tier != gate.TierPresenceDisplay || m.Binding != gate.Asserted || m.Separation != gate.Asserted || m.Display != gate.Asserted {
		t.Fatalf("max: %+v", m)
	}
	if _, err := New(Config{Amount: FromSummaryFields("A", "P")}); err == nil {
		t.Fatal("no gateway accepted")
	}
	if _, err := New(Config{Gateway: &fakeGateway{}}); err == nil {
		t.Fatal("no amount reader accepted")
	}
	// Unmounted, it cannot start.
	if _, err := a.Start(context.Background(), &gate.Session{Challenge: []byte("c")}); err == nil {
		t.Fatal("started without a gate")
	}
}

func TestHMACWebhookCreateOrder(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-Signature") != sign(string(body)) {
			w.WriteHeader(401)
			return
		}
		_ = json.Unmarshal(body, &got)
		_, _ = io.WriteString(w, `{"qr_payload":"upi://pay?tr=x","expires_at":1800000300}`)
	}))
	defer srv.Close()
	g := &HMACWebhook{Secret: secret, CreateURL: srv.URL}
	c, err := g.CreateOrder(context.Background(), Order{Reference: "wsabc", AmountMinor: 500000, Currency: "INR", Payee: "Acme", Note: "Pay"})
	if err != nil || c.QRPayload != "upi://pay?tr=x" || c.ExpiresAt.Unix() != 1800000300 {
		t.Fatalf("created: %+v %v", c, err)
	}
	if got["reference"] != "wsabc" || got["amount_minor"] != float64(500000) || got["payee"] != "Acme" {
		t.Fatalf("order: %v", got)
	}
	if _, err := (&HMACWebhook{Secret: []byte("short"), CreateURL: srv.URL}).CreateOrder(context.Background(), Order{}); err == nil {
		t.Fatal("short secret accepted")
	}
	if _, err := (&HMACWebhook{Secret: secret, CreateURL: "http://gateway.example/orders"}).CreateOrder(context.Background(), Order{}); err == nil {
		t.Fatal("plain http to a remote host accepted")
	}
	wrong := &HMACWebhook{Secret: append([]byte("x"), secret...), CreateURL: srv.URL}
	if _, err := wrong.CreateOrder(context.Background(), Order{}); err == nil {
		t.Fatal("a non-2xx answer was accepted")
	}
}

func TestHMACWebhookVerifyCallbackIsStrict(t *testing.T) {
	g := &HMACWebhook{Secret: secret}
	ok := payment("wsx", 1, "INR", "captured", "upi")
	for _, body := range []string{
		`{"reference":"wsx","amount_minor":1,"currency":"INR","status":"captured","payment_id":"p","method":"upi","extra":1}`,
		`{"reference":"wsx","currency":"INR","status":"captured","payment_id":"p","method":"upi"}`,
		ok + ok,
		`not json`,
	} {
		r := &http.Request{Header: http.Header{"X-Signature": {sign(body)}}}
		if _, err := g.VerifyCallback(r, []byte(body)); err == nil {
			t.Fatalf("accepted %s", body)
		}
	}
	two := &http.Request{Header: http.Header{"X-Signature": {sign(ok), sign(ok)}}}
	if _, err := g.VerifyCallback(two, []byte(ok)); err == nil {
		t.Fatal("two signatures accepted")
	}
}
