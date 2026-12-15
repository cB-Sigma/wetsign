// Package duo asks for approval through the Duo Auth API: the gate's server sends a push to the user's phone with
// the action's summary as pushinfo, and polls the result of that one transaction over Duo's authenticated
// server-to-server channel. The desktop browser is not in the path.
//
// Experimental: tested against a fake Duo server only, never against a real Duo account.
//
// Its maximum is fixed in code at tier 3 (presence and display), with binding, separation and display all
// asserted. They rest on Duo: that the push went to the enrolled phone, that Duo Mobile showed the pushinfo, and
// that the allow it reports came from a person tapping Approve. Nothing is signed over the gate's challenge, so
// the binding is to Duo's transaction, not verified by the gate. Only an "allow" whose status is "allow" counts:
// bypass users, remembered devices and anything the adapter does not recognise are refused. With VerifiedPush,
// the user must also type into the phone a code the page shows, so a desktop-only agent cannot approve silently.
//
// What it cannot prove: that the person read the pushinfo, or that the phone is not mirrored onto the desktop.
package duo

import (
	"bytes"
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
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

// maxGrade is the most a Duo approval can prove. It is fixed here.
var maxGrade = gate.Grade{Tier: gate.TierPresenceDisplay, Binding: gate.Asserted, Separation: gate.Asserted, Display: gate.Asserted}

// pushLifetime is how long Duo keeps a push open. A transaction still waiting after this (plus slack for the
// round trips) is treated as timed out, whatever Duo says.
const pushLifetime = 60 * time.Second

// Config configures the Duo approver.
type Config struct {
	// ID names the approver. Default "duo".
	ID    string
	Label string
	// APIHost is the Auth API host shown in the Duo Admin Panel ("api-XXXXXXXX.duosecurity.com").
	APIHost        string
	IntegrationKey string
	// SecretKey signs every request. It is never logged or returned.
	SecretKey string
	// Username maps the gate's subject to a Duo username. Default: the subject as it is.
	Username func(subject string) string
	// VerifiedPush asks for Verified Duo Push: a code shown on the page that the user types into Duo Mobile. On by
	// default; nil means true. When on and Duo does not issue a code, Start fails rather than fall back to a plain
	// push.
	VerifiedPush *bool
	// HTTPClient for calls to Duo. Defaults to a client with Timeout.
	HTTPClient *http.Client
	// Timeout bounds each call. Default 10 seconds.
	Timeout time.Duration
	// Scheme is "https" unless a test sets "http".
	Scheme string
	// Now is the clock. For tests.
	Now func() time.Time
}

// Approver is the Duo approver.
type Approver struct {
	cfg      Config
	client   *http.Client
	verified bool
}

var _ gate.Approver = (*Approver)(nil)

// New validates the configuration. It does not contact Duo.
func New(cfg Config) (*Approver, error) {
	if cfg.ID == "" {
		cfg.ID = "duo"
	}
	if cfg.Label == "" {
		cfg.Label = "Approve in Duo Mobile"
	}
	if cfg.APIHost == "" || strings.ContainsAny(cfg.APIHost, "/?#@ ") || cfg.IntegrationKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("wetsign duo: APIHost, IntegrationKey and SecretKey are required")
	}
	if cfg.Username == nil {
		cfg.Username = func(s string) string { return s }
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.Scheme == "" {
		cfg.Scheme = "https"
	}
	if cfg.Scheme != "https" && cfg.Scheme != "http" {
		return nil, errors.New("wetsign duo: Scheme must be https")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	verified := cfg.VerifiedPush == nil || *cfg.VerifiedPush
	return &Approver{cfg: cfg, client: client, verified: verified}, nil
}

func (a *Approver) Info() gate.ApproverInfo {
	return gate.ApproverInfo{ID: a.cfg.ID, Kind: "duo", Label: a.cfg.Label, Max: maxGrade}
}

// Usable is true: enrolment is Duo's business, and calling /preauth here would let its answer shape the decision.
func (a *Approver) Usable(context.Context, string) (bool, error) { return true, nil }

// ---- request signing (Duo's v5 scheme: HMAC-SHA512 over a canonical request) ----

// duoEscape percent-encodes everything except ASCII letters, digits, '_', '.', '~' and '-', with uppercase hex.
func duoEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') || c == '_' || c == '.' || c == '~' || c == '-' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// canonParams sorts and encodes query parameters.
func canonParams(p map[string]string) string {
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = duoEscape(k) + "=" + duoEscape(p[k])
	}
	return strings.Join(parts, "&")
}

func sha512hex(b []byte) string {
	d := sha512.Sum512(b)
	return hex.EncodeToString(d[:])
}

// Canonical returns the v5 string to sign: date, method, host, path, query, body hash, and the hash of the
// (here always empty) X-Duo- headers, joined by newlines.
func Canonical(date, method, host, path, query string, body []byte) string {
	return strings.Join([]string{date, strings.ToUpper(method), strings.ToLower(host), path, query, sha512hex(body), sha512hex(nil)}, "\n")
}

// Sign returns the hex HMAC-SHA512 of the canonical request under the secret key.
func Sign(secret, canonical string) string {
	m := hmac.New(sha512.New, []byte(secret))
	m.Write([]byte(canonical))
	return hex.EncodeToString(m.Sum(nil))
}

// call sends one signed request and returns Duo's "response" object. A non-200 status, a "stat" other than OK or
// an unreadable body is an error.
func (a *Approver) call(ctx context.Context, method, path string, params map[string]string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	date := a.cfg.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 -0000")
	var body []byte
	query := ""
	target := a.cfg.Scheme + "://" + a.cfg.APIHost + path
	if method == http.MethodGet {
		query = canonParams(params)
		if query != "" {
			target += "?" + query
		}
	} else {
		// JSON bodies are hashed exactly as sent; Go sorts map keys, so the bytes are stable.
		var err error
		if body, err = json.Marshal(params); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Date", date)
	if method != http.MethodGet {
		req.Header.Set("Content-Type", "application/json")
	}
	sig := Sign(a.cfg.SecretKey, Canonical(date, method, a.cfg.APIHost, path, query, body))
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(a.cfg.IntegrationKey+":"+sig)))
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("duo %s did not answer", path)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return fmt.Errorf("duo %s: unreadable response", path)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("duo %s: HTTP %d", path, resp.StatusCode)
	}
	var env struct {
		Stat     string          `json:"stat"`
		Response json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Stat != "OK" || len(env.Response) == 0 {
		return fmt.Errorf("duo %s: malformed or failed response", path)
	}
	if err := json.Unmarshal(env.Response, out); err != nil {
		return fmt.Errorf("duo %s: malformed response", path)
	}
	return nil
}

// ---- the approver ----

// state is kept per approval: the transaction and when it started.
type state struct {
	TxID        string `json:"txid"`
	Started     int64  `json:"t"`
	Fingerprint string `json:"f"` // challenge fingerprint sent in pushinfo
	Verified    bool   `json:"v,omitempty"`
}

func fingerprint(challenge []byte) string {
	h := hex.EncodeToString(challenge)
	if len(h) > 8 {
		h = h[:8]
	}
	return h
}

// pushinfo is built only from the stored summary and the challenge fingerprint, never from the request.
func pushinfo(s *gate.Session) string {
	sum := s.Action.Summary
	parts := []string{"Action=" + url.QueryEscape(sum.Message)}
	if sum.Site != "" {
		parts = append(parts, "Site="+url.QueryEscape(sum.Site))
	}
	for _, f := range sum.Fields {
		parts = append(parts, url.QueryEscape(f.Label)+"="+url.QueryEscape(f.Value))
	}
	parts = append(parts, "Check="+fingerprint(s.Challenge))
	out := strings.Join(parts, "&")
	if len(out) > 19000 {
		out = out[:19000]
	}
	return out
}

// Start sends the push. With VerifiedPush, /preauth is called only to obtain the verification code and its
// transaction ID; its result never approves anything, and any result other than "auth" (including "allow" for a
// bypass user) fails the start.
func (a *Approver) Start(ctx context.Context, s *gate.Session) (any, error) {
	user := a.cfg.Username(s.Action.Subject)
	if user == "" {
		return nil, errors.New("wetsign duo: no Duo username for this subject")
	}
	params := map[string]string{
		"username": user, "factor": "push", "device": "auto", "async": "1",
		"type": "approval: " + s.Action.Summary.Risk, "display_username": user, "pushinfo": pushinfo(s),
	}
	code := ""
	preTx := ""
	if a.verified {
		var pre struct {
			Result string `json:"result"`
			TxID   string `json:"txid"`
			Code   string `json:"verification_code"`
		}
		if err := a.call(ctx, http.MethodPost, "/auth/v2/preauth", map[string]string{"username": user, "client_supports_verified_push": "1"}, &pre); err != nil {
			return nil, err
		}
		if pre.Result != "auth" {
			return nil, fmt.Errorf("wetsign duo: preauth answered %q; only a push can approve", short(pre.Result))
		}
		if pre.TxID == "" || !digits(pre.Code, 3, 6) {
			return nil, errors.New("wetsign duo: Verified Duo Push is configured but Duo issued no verification code")
		}
		preTx, code = pre.TxID, pre.Code
		params["txid"] = preTx
	}
	var res struct {
		TxID string `json:"txid"`
	}
	if err := a.call(ctx, http.MethodPost, "/auth/v2/auth", params, &res); err != nil {
		return nil, err
	}
	if res.TxID == "" || (preTx != "" && res.TxID != preTx) {
		return nil, errors.New("wetsign duo: the push returned an unexpected transaction")
	}
	raw, err := json.Marshal(state{TxID: res.TxID, Started: a.cfg.Now().Unix(), Fingerprint: fingerprint(s.Challenge), Verified: code != ""})
	if err != nil {
		return nil, err
	}
	s.State = raw
	client := map[string]any{"message": "Approve the request in Duo Mobile"}
	if code != "" {
		client["message"] = "Enter " + code + " in Duo Mobile to approve"
		client["code"] = code
	}
	return client, nil
}

func digits(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func short(s string) string {
	if len(s) > 20 {
		return s[:20]
	}
	return s
}

func (a *Approver) Complete(context.Context, *gate.Session, json.RawMessage) (gate.Outcome, error) {
	return gate.Outcome{}, gate.ErrUnsupported
}

// Evidence goes into the receipt.
type Evidence struct {
	TxID         string `json:"txid"`
	Status       string `json:"status"`
	VerifiedPush bool   `json:"verified_push"`
}

// Poll reads the transaction's status. Only result "allow" with status "allow" and no remembered-device token
// approves; "waiting" is pending; a deny, fraud, timeout or lock-out denies; everything else is an error.
func (a *Approver) Poll(ctx context.Context, s *gate.Session) (gate.Outcome, error) {
	var st state
	if err := json.Unmarshal(s.State, &st); err != nil || st.TxID == "" || st.Fingerprint != fingerprint(s.Challenge) {
		return gate.Outcome{}, errors.New("no Duo transaction was started for this approval")
	}
	var raw json.RawMessage
	if err := a.call(ctx, http.MethodGet, "/auth/v2/auth_status", map[string]string{"txid": st.TxID}, &raw); err != nil {
		return gate.Outcome{}, err
	}
	var r struct {
		Result    string `json:"result"`
		Status    string `json:"status"`
		StatusMsg string `json:"status_msg"`
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &r) != nil || json.Unmarshal(raw, &fields) != nil {
		return gate.Outcome{}, errors.New("duo /auth/v2/auth_status: malformed response")
	}
	_, remembered := fields["trusted_device_token"]
	expired := a.cfg.Now().Unix() > st.Started+int64((pushLifetime+15*time.Second)/time.Second)
	msg := strings.ToLower(r.StatusMsg)
	switch r.Result {
	case "waiting":
		if expired {
			return gate.Outcome{Status: gate.StatusDenied, Reason: "the Duo push timed out"}, nil
		}
		if r.Status != "pushed" && r.Status != "push_failed" {
			return gate.Outcome{}, fmt.Errorf("unexpected Duo status %q while waiting", short(r.Status))
		}
		return gate.Outcome{Status: gate.StatusPending}, nil
	case "deny":
		switch r.Status {
		case "deny", "fraud", "timeout", "locked_out":
			return gate.Outcome{Status: gate.StatusDenied, Reason: "Duo: " + r.Status}, nil
		}
		return gate.Outcome{Status: gate.StatusDenied, Reason: "Duo denied"}, nil
	case "allow":
		if r.Status != "allow" {
			return gate.Outcome{}, fmt.Errorf("Duo allowed without a push (status %q)", short(r.Status)) //nolint:staticcheck // ST1005: "Duo" is a proper noun (the vendor's name)
		}
		if remembered {
			return gate.Outcome{}, errors.New("Duo allowed on a remembered device") //nolint:staticcheck // ST1005: "Duo" is a proper noun (the vendor's name)
		}
		if strings.Contains(msg, "bypass") || strings.Contains(msg, "remember") || strings.Contains(msg, "trusted") {
			return gate.Outcome{}, errors.New("Duo allowed without a push") //nolint:staticcheck // ST1005: "Duo" is a proper noun (the vendor's name)
		}
		if expired {
			return gate.Outcome{}, errors.New("Duo allowed after the push's lifetime") //nolint:staticcheck // ST1005: "Duo" is a proper noun (the vendor's name)
		}
		ev, err := json.Marshal(Evidence{TxID: st.TxID, Status: r.Status, VerifiedPush: st.Verified})
		if err != nil {
			return gate.Outcome{}, err
		}
		// Duo signs nothing over the gate's challenge, so the adapter reports the session's own challenge. That is
		// sound only because of how this answer was obtained: the txid comes from this session's Start, stored in
		// this approval's server-side state; the push it names carried pushinfo built from this session's stored
		// summary and challenge fingerprint; and the allow was read from Duo over the authenticated
		// server-to-server channel, not relayed by a browser. The binding is graded "asserted" for that reason.
		return gate.Outcome{Status: gate.StatusApproved, Challenge: s.Challenge, Grade: maxGrade, Evidence: ev}, nil
	default:
		return gate.Outcome{}, fmt.Errorf("unknown Duo result %q", short(r.Result))
	}
}

// Cancel does nothing: the Auth API has no call to withdraw a push, and the gate has voided the challenge.
func (a *Approver) Cancel(context.Context, *gate.Session) {}
