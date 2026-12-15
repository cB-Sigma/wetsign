// Package upi treats a UPI payment's own approval as the approval of a gated payment action. When an action is a
// payment paid by UPI, the person already approves payee and amount on their phone with their UPI PIN; this
// approver adds no second prompt. It shows a QR code for a gateway order whose reference is derived from the
// gate's challenge, and it accepts the payment gateway's server-to-server callback as the approval only after
// binding it to the stored action: same reference, same amount, same currency, captured, paid by UPI.
//
// Status: experimental. Tested against in-process fakes only, never against a real payment gateway or bank.
//
// What it proves. Its maximum is tier 3, with binding, separation and display all asserted, fixed in code:
//
//   - binding: the gateway's signed callback names a reference derived from this challenge, and the amount the
//     stored action states. That is the gateway's word, checked by its signature, not a signature over the
//     challenge.
//   - separation: the PIN is entered in a UPI app on a phone. A person paying by intent on the same phone, or a
//     UPI app on the desktop, is not on separate hardware; the site cannot tell.
//   - display: the UPI app shows payee and amount, not what the payment is for. The site cannot verify what it
//     showed.
//
// Use it only for payment actions, and only where the amount and the payee can be read from the stored action's
// summary (Config.Amount; FromSummaryFields for the common case).
//
// The reference. "ws" followed by the first 20 characters of the lowercase, unpadded base32 encoding of
// SHA-256("wetsign-upi-v1" || 0x00 || challenge): 22 lowercase letters and digits, deterministic for a challenge.
// It assumes the gateway accepts an order reference of 22 alphanumeric characters; most document a longer limit,
// none was checked.
//
// The callback. The gateway posts to {prefix}x/upi-{id}/callback. The driver checks the gateway's signature; a
// bad one is answered 401 and nothing else happens. Once the signature verified the answer is always 200 (gateways
// retry otherwise) and says nothing about whether an approval matched. The verified payment is handed to the gate
// wrapped in an HMAC under a key generated when the approver is built, so that a browser posting to the gate's
// complete endpoint, which reaches the same Complete method with any body it likes, cannot forge a captured
// payment. Complete re-derives the reference from the challenge and the amount from the stored action, and checks
// every field against them.
package upi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

// maxGrade is the most this approver can ever prove. It is fixed here; the gate's caps can only lower it.
var maxGrade = gate.Grade{Tier: gate.TierPresenceDisplay, Binding: gate.Asserted, Separation: gate.Asserted, Display: gate.Asserted}

const (
	refContext      = "wetsign-upi-v1\x00"
	envelopeContext = "wetsign-upi-callback-v1\x00"
	maxCallbackBody = 64 << 10
	maxQRPayload    = 2048
)

var refEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Reference derives the gateway order reference from a challenge.
func Reference(challenge []byte) string {
	d := sha256.Sum256(append([]byte(refContext), challenge...))
	return "ws" + refEncoding.EncodeToString(d[:])[:20]
}

func validReference(r string) bool {
	if len(r) != 22 || !strings.HasPrefix(r, "ws") {
		return false
	}
	for _, c := range r[2:] {
		switch {
		case c >= 'a' && c <= 'z', c >= '2' && c <= '7':
		default:
			return false
		}
	}
	return true
}

// Order is what the approver asks the gateway to create.
type Order struct {
	Reference   string
	AmountMinor int64 // paise for INR
	Currency    string
	Payee       string
	Note        string
}

// Created is the gateway's answer: what the QR code carries (a upi://pay?... intent or the gateway's QR URL) and
// when the order lapses.
type Created struct {
	QRPayload string
	ExpiresAt time.Time
}

// Payment is a callback the driver has verified.
type Payment struct {
	Reference        string `json:"reference"`
	AmountMinor      int64  `json:"amount_minor"`
	Currency         string `json:"currency"`
	Status           string `json:"status"` // "captured", "failed", ...
	GatewayPaymentID string `json:"gateway_payment_id"`
	Method           string `json:"method"` // "upi", "card", "netbanking", ...
}

// Gateway is the driver for one payment gateway. VerifyCallback must check the gateway's signature over the raw
// body and return an error for anything it cannot verify or parse.
type Gateway interface {
	CreateOrder(ctx context.Context, o Order) (Created, error)
	VerifyCallback(r *http.Request, body []byte) (Payment, error)
}

// Config configures the approver.
type Config struct {
	// ID names the approver. Default "upi". The callback is served at {prefix}x/upi-{ID}/callback.
	ID    string
	Label string
	// Gateway is the payment gateway driver. Required.
	Gateway Gateway
	// Amount reads the amount in minor units, the currency and the payee from the stored action. Required. An
	// error means this action cannot be approved by payment.
	Amount func(gate.Action) (minor int64, currency string, payee string, err error)
	// RequireMethod is the payment method a callback must report. Default "upi": a card or net-banking payment on
	// the same order is not this approval.
	RequireMethod string
	// Timeout bounds the call that creates an order. Default 10 seconds.
	Timeout time.Duration
}

// Approver is the UPI approver. It is a gate.Extension: the gate must mount it.
type Approver struct {
	cfg Config
	key []byte // authenticates verified payments handed from the callback to Complete

	mu   sync.Mutex
	host gate.Host
}

// New validates the configuration.
func New(cfg Config) (*Approver, error) {
	if cfg.ID == "" {
		cfg.ID = "upi"
	}
	if cfg.Label == "" {
		cfg.Label = "Pay with any UPI app"
	}
	if cfg.Gateway == nil || cfg.Amount == nil {
		return nil, errors.New("wetsign upi: Gateway and Amount are required")
	}
	if cfg.RequireMethod == "" {
		cfg.RequireMethod = "upi"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &Approver{cfg: cfg, key: key}, nil
}

func (a *Approver) Info() gate.ApproverInfo {
	return gate.ApproverInfo{ID: a.cfg.ID, Kind: "upi", Label: a.cfg.Label, Max: maxGrade}
}

// Usable is true: whether an action is payable is decided per action at Start.
func (a *Approver) Usable(context.Context, string) (bool, error) { return true, nil }

func (a *Approver) getHost() gate.Host {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.host
}

func (a *Approver) mapKey(ref string) string { return "x:upi:" + a.cfg.ID + ":" + ref }

type state struct {
	Reference string `json:"reference"`
	Amount    int64  `json:"amount"`
	Currency  string `json:"currency"`
}

// amount runs the adopter's reader and checks its answer.
func (a *Approver) amount(act gate.Action) (int64, string, string, error) {
	minor, cur, payee, err := a.cfg.Amount(act)
	if err != nil || minor <= 0 || len(cur) != 3 || strings.ToUpper(cur) != cur || strings.TrimSpace(payee) == "" {
		return 0, "", "", errors.New("upi: no payable amount in the action")
	}
	return minor, cur, payee, nil
}

func (a *Approver) Start(ctx context.Context, s *gate.Session) (any, error) {
	h := a.getHost()
	if h == nil {
		return nil, errors.New("upi: the approver is not mounted on a gate")
	}
	minor, cur, payee, err := a.amount(s.Action)
	if err != nil {
		return nil, gate.Refusal(http.StatusBadRequest, "unreadable_action", "this action has no amount and payee that can be paid by UPI")
	}
	ref := Reference(s.Challenge)
	// The gateway names only the reference; this maps it back to the approval. The same challenge always gives the
	// same reference, so a restart finds its own entry.
	if err := h.Store().Create(ctx, a.mapKey(ref), []byte(s.ApprovalID), s.ExpiresAt); err != nil {
		if !errors.Is(err, gate.ErrExists) {
			return nil, err
		}
		got, err := h.Store().Get(ctx, a.mapKey(ref))
		if err != nil || subtle.ConstantTimeCompare(got, []byte(s.ApprovalID)) != 1 {
			return nil, errors.New("upi: the reference belongs to another approval")
		}
	}
	octx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	created, err := a.cfg.Gateway.CreateOrder(octx, Order{Reference: ref, AmountMinor: minor, Currency: cur, Payee: payee, Note: note(s.Action.Summary.Message)})
	if err != nil {
		return nil, errors.New("upi: the gateway did not create the order")
	}
	if created.QRPayload == "" || len(created.QRPayload) > maxQRPayload {
		return nil, errors.New("upi: the gateway returned no usable QR payload")
	}
	svg, err := qrSVG(created.QRPayload)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(state{Reference: ref, Amount: minor, Currency: cur})
	if err != nil {
		return nil, err
	}
	s.State = raw
	out := map[string]any{
		"message":   "Scan with any UPI app and approve " + FormatAmount(minor, cur) + " to " + payee,
		"qr_svg":    svg,
		"reference": ref,
	}
	if strings.HasPrefix(created.QRPayload, "upi://") {
		out["intent"] = created.QRPayload // for a person paying on the phone the page is open on
	}
	return out, nil
}

// note is what the order says the payment is for: the action's message, bounded.
func note(message string) string {
	r := []rune(strings.TrimSpace(message))
	if len(r) > 50 {
		r = r[:50]
	}
	return string(r)
}

// envelope carries a verified payment from the callback to Complete.
type envelope struct {
	Payment json.RawMessage `json:"payment"`
	MAC     string          `json:"mac"`
}

func (a *Approver) mac(approvalID string, payment []byte) []byte {
	m := hmac.New(sha256.New, a.key)
	m.Write([]byte(envelopeContext))
	m.Write([]byte(approvalID))
	m.Write([]byte{0})
	m.Write(payment)
	return m.Sum(nil)
}

// Evidence is what a UPI approval writes into the receipt.
type Evidence struct {
	Reference        string `json:"reference"`
	GatewayPaymentID string `json:"gateway_payment_id"`
	AmountMinor      int64  `json:"amount_minor"`
	Currency         string `json:"currency"`
	Method           string `json:"method"`
}

// Complete accepts only a payment the callback verified and wrapped for this approval. Anything else, including
// whatever a browser posts to the gate's complete endpoint, is an error.
func (a *Approver) Complete(_ context.Context, s *gate.Session, response json.RawMessage) (gate.Outcome, error) {
	var env envelope
	if err := json.Unmarshal(response, &env); err != nil || len(env.Payment) == 0 {
		return gate.Outcome{}, errors.New("upi: not a verified callback")
	}
	got, err := hex.DecodeString(env.MAC)
	if err != nil || !hmac.Equal(got, a.mac(s.ApprovalID, env.Payment)) {
		return gate.Outcome{}, errors.New("upi: not a verified callback")
	}
	var p Payment
	if err := json.Unmarshal(env.Payment, &p); err != nil {
		return gate.Outcome{}, errors.New("upi: unreadable payment")
	}
	var st state
	if err := json.Unmarshal(s.State, &st); err != nil {
		return gate.Outcome{}, errors.New("upi: unreadable state")
	}
	// Everything relied on is derived again from what the gate stored, not taken from the state alone.
	ref := Reference(s.Challenge)
	minor, cur, _, err := a.amount(s.Action)
	if err != nil {
		return gate.Outcome{}, err
	}
	switch {
	case st.Reference != ref || st.Amount != minor || st.Currency != cur:
		return gate.Outcome{}, errors.New("upi: the approver state does not match the stored action")
	case p.Reference != ref:
		return gate.Outcome{Status: gate.StatusDenied, Reason: "the payment is for another order"}, nil
	case p.AmountMinor != minor || p.Currency != cur:
		return gate.Outcome{Status: gate.StatusDenied, Reason: "the payment amount differs from the action"}, nil
	case p.Method != a.cfg.RequireMethod:
		return gate.Outcome{Status: gate.StatusDenied, Reason: "the payment was not made by " + a.cfg.RequireMethod}, nil
	case p.Status != "captured":
		// A failed attempt can be followed by a successful one on the same order: not terminal.
		return gate.Outcome{}, errors.New("upi: payment not captured")
	case p.GatewayPaymentID == "":
		return gate.Outcome{}, errors.New("upi: payment has no gateway ID")
	}
	ev, err := json.Marshal(Evidence{Reference: ref, GatewayPaymentID: p.GatewayPaymentID, AmountMinor: p.AmountMinor, Currency: p.Currency, Method: p.Method})
	if err != nil {
		return gate.Outcome{}, err
	}
	// The challenge reported is the session's own: the captured payment names a reference derived from exactly
	// this challenge, under the gateway's verified signature and this process's envelope key.
	return gate.Outcome{Status: gate.StatusApproved, Challenge: s.Challenge, Grade: maxGrade, Evidence: ev}, nil
}

// Poll has nothing to ask: the callback completes the approval. The page polls the gate's status, which issues the
// retry token once the callback has been accepted.
func (a *Approver) Poll(context.Context, *gate.Session) (gate.Outcome, error) {
	return gate.Outcome{Status: gate.StatusPending}, nil
}

func (a *Approver) Cancel(context.Context, *gate.Session) {}

// Mount implements gate.Extension. The gate calls it once, when it is built, before any Start.
func (a *Approver) Mount(h gate.Host) (string, http.Handler) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.host != nil {
		return "", nil
	}
	a.host = h
	mux := http.NewServeMux()
	mux.HandleFunc("POST /callback", a.callback)
	return "upi-" + a.cfg.ID, mux
}

func (a *Approver) callback(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCallbackBody))
	if err != nil {
		http.Error(w, "unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	p, err := a.cfg.Gateway.VerifyCallback(r, body)
	if err != nil {
		http.Error(w, "signature not verified", http.StatusUnauthorized)
		return
	}
	// From here on the answer is 200 whatever happens: the gateway would retry otherwise, and the answer must not
	// tell anyone whether an approval matched.
	defer w.WriteHeader(http.StatusOK)
	if !validReference(p.Reference) {
		return
	}
	h := a.getHost()
	ctx := r.Context()
	id, err := h.Store().Get(ctx, a.mapKey(p.Reference))
	if err != nil {
		return
	}
	payment, err := json.Marshal(p)
	if err != nil {
		return
	}
	env, err := json.Marshal(envelope{Payment: payment, MAC: hex.EncodeToString(a.mac(string(id), payment))})
	if err != nil {
		return
	}
	// The gate records the outcome and audits a rejection itself.
	_, _ = h.Complete(ctx, string(id), a.cfg.ID, env)
}
