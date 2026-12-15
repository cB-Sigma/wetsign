package upi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// HMACWebhook is a generic gateway driver and a template for a real one. It matches no particular gateway's
// production API: every gateway signs, names and shapes its callbacks differently, and none was tested. Copy it
// and adapt it to the gateway's documentation.
//
// Creating an order is one POST to CreateURL, with the hex HMAC-SHA256 of the raw body under Secret in
// SignatureHeader:
//
//	{"reference": "ws...", "amount_minor": 500000, "currency": "INR", "payee": "Acme Ltd", "note": "Pay ...",
//	 "created_at": 1800000000}
//
// and a 2xx answer of {"qr_payload": "upi://pay?...", "expires_at": 1800000300}.
//
// A callback carries the hex HMAC-SHA256 of its raw body under Secret in SignatureHeader, exactly once, and the
// body
//
//	{"reference": "ws...", "amount_minor": 500000, "currency": "INR", "status": "captured",
//	 "payment_id": "pay_123", "method": "upi"}
//
// with no other fields. The signature is checked in constant time over the bytes received, before anything is
// parsed.
type HMACWebhook struct {
	// Secret shared with the gateway. At least 32 bytes.
	Secret []byte
	// SignatureHeader carries the signature. Default "X-Signature".
	SignatureHeader string
	// CreateURL is where orders are created. https is required unless the host is loopback.
	CreateURL string
	// Timeout bounds one call. Default 10 seconds.
	Timeout time.Duration
	Client  *http.Client
	// Now is the clock. For tests.
	Now func() time.Time
}

func (g *HMACWebhook) header() string {
	if g.SignatureHeader == "" {
		return "X-Signature"
	}
	return g.SignatureHeader
}

func (g *HMACWebhook) sign(body []byte) string {
	m := hmac.New(sha256.New, g.Secret)
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// VerifyCallback checks the signature over the raw body, then parses it strictly.
func (g *HMACWebhook) VerifyCallback(r *http.Request, body []byte) (Payment, error) {
	if len(g.Secret) < 32 {
		return Payment{}, errors.New("upi webhook: secret too short")
	}
	vals := r.Header.Values(g.header())
	if len(vals) != 1 {
		return Payment{}, errors.New("upi webhook: exactly one signature expected")
	}
	got, err := hex.DecodeString(strings.TrimSpace(vals[0]))
	if err != nil {
		return Payment{}, errors.New("upi webhook: malformed signature")
	}
	want, _ := hex.DecodeString(g.sign(body))
	if !hmac.Equal(got, want) {
		return Payment{}, errors.New("upi webhook: signature does not verify")
	}
	var in struct {
		Reference string `json:"reference"`
		Amount    *int64 `json:"amount_minor"`
		Currency  string `json:"currency"`
		Status    string `json:"status"`
		PaymentID string `json:"payment_id"`
		Method    string `json:"method"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() {
		return Payment{}, errors.New("upi webhook: malformed body")
	}
	if in.Reference == "" || in.Amount == nil || in.Currency == "" || in.Status == "" || in.Method == "" {
		return Payment{}, errors.New("upi webhook: incomplete body")
	}
	return Payment{Reference: in.Reference, AmountMinor: *in.Amount, Currency: in.Currency, Status: in.Status,
		GatewayPaymentID: in.PaymentID, Method: in.Method}, nil
}

// CreateOrder posts a signed order.
func (g *HMACWebhook) CreateOrder(ctx context.Context, o Order) (Created, error) {
	if len(g.Secret) < 32 {
		return Created{}, errors.New("upi webhook: secret too short")
	}
	u, err := url.Parse(g.CreateURL)
	if err != nil || u.Host == "" {
		return Created{}, errors.New("upi webhook: CreateURL must be https (or http on a loopback address)")
	}
	loopbackHTTP := u.Scheme == "http" && loopback(u.Hostname())
	if u.Scheme != "https" && !loopbackHTTP {
		return Created{}, errors.New("upi webhook: CreateURL must be https (or http on a loopback address)")
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	timeout := g.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := g.Client
	if client == nil {
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	body, err := json.Marshal(map[string]any{"reference": o.Reference, "amount_minor": o.AmountMinor, "currency": o.Currency,
		"payee": o.Payee, "note": o.Note, "created_at": now().Unix()})
	if err != nil {
		return Created{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.CreateURL, bytes.NewReader(body))
	if err != nil {
		return Created{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(g.header(), g.sign(body))
	resp, err := client.Do(req)
	if err != nil {
		return Created{}, errors.New("upi webhook: the gateway did not answer")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return Created{}, errors.New("upi webhook: unreadable answer")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Created{}, fmt.Errorf("upi webhook: HTTP %d", resp.StatusCode)
	}
	var out struct {
		QR      string `json:"qr_payload"`
		Expires int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.QR == "" {
		return Created{}, errors.New("upi webhook: malformed answer")
	}
	c := Created{QRPayload: out.QR}
	if out.Expires > 0 {
		c.ExpiresAt = time.Unix(out.Expires, 0)
	}
	return c, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
