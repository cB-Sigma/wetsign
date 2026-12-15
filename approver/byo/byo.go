// Package byo is the client side of wetsign's bring-your-own approver contract: four HTTP operations through
// which any system the adopter already runs (a citizen app, a bank's signing app, a ticketing workflow) can be
// asked to approve an action. The contract is described in docs/byo/approver.openapi.yaml.
//
//	GET    {base}/capabilities     what the service shows and where the act happens (read once, at construction)
//	POST   {base}/approvals        ask for an approval of one challenge
//	GET    {base}/approvals/{id}   pending, approved, denied or expired
//	DELETE {base}/approvals/{id}   cancel, best effort
//
// Every request is signed by the gate (RFC 9421, tag "wetsign-approver"). An approval counts only if it echoes the
// gate's challenge exactly; with VerifyKey configured it must also carry an Ed25519 signature over the challenge.
//
// Its maximum is the tier the operator configures (1 to 3), fixed at construction; what the service declares
// about itself can lower an approval's grade but never raise it. Binding is verified only with VerifyKey (the
// gate checks the signature over its own challenge); otherwise it is asserted. Separation (tier 2 and up) and
// display (tier 3) are always asserted: they are the operator's promise about the service, which the gate cannot
// check.
//
// What it cannot prove: anything about the service's own users, devices or screens. A service whose approvals can
// be given from the requester's own browser is tier 1 whatever it is configured as; RequireDifferentApprover
// narrows that risk for workflow tools.
package byo

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/httpsig"
)

var b64 = base64.RawURLEncoding

// SignatureContext prefixes the challenge in the service's signature: Ed25519 over SignatureContext || challenge.
const SignatureContext = "wetsign-approver-v1\x00"

// Tag is the purpose tag of the gate's request signatures.
const Tag = "wetsign-approver"

// Config configures one bring-your-own approver.
type Config struct {
	// ID names the approver. Default "byo".
	ID    string
	Label string
	// BaseURL of the service. https is required unless the host is localhost or a loopback address.
	BaseURL string
	// Tier is the most this service can prove, as the operator judges it: 1, 2 or 3.
	Tier gate.Tier
	// Key signs every request the gate sends. Required.
	Key *httpsig.Key
	// VerifyKey, when set, demands an Ed25519 signature over the challenge on every approval, and makes the
	// binding verified.
	VerifyKey ed25519.PublicKey
	// RequireDifferentApprover demands approver_subject on every approval, different from the requester.
	RequireDifferentApprover bool
	// Timeout bounds each call. Default 10 seconds.
	Timeout    time.Duration
	HTTPClient *http.Client
	// Now is the clock. For tests.
	Now func() time.Time
}

// Capabilities is what the service declares about itself.
type Capabilities struct {
	Name           string `json:"name"`
	ShowsAction    bool   `json:"shows_action"`
	SeparateDevice bool   `json:"separate_device"`
	MaxTier        *int   `json:"max_tier,omitempty"`
}

// Approver is the client.
type Approver struct {
	cfg    Config
	base   string
	client *http.Client
	max    gate.Grade
	caps   *Capabilities // nil when the service could not be read at construction
}

var _ gate.Approver = (*Approver)(nil)

func loopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// New validates the configuration and reads the service's capabilities. An unreachable service does not fail
// construction: the approver then refuses every Start.
func New(ctx context.Context, cfg Config) (*Approver, error) {
	if cfg.ID == "" {
		cfg.ID = "byo"
	}
	if cfg.Label == "" {
		cfg.Label = "Approve in your organisation's app"
	}
	if !cfg.Tier.Valid() {
		return nil, errors.New("wetsign byo: Tier must be 1, 2 or 3")
	}
	if cfg.Key == nil || len(cfg.Key.Private) != ed25519.PrivateKeySize || cfg.Key.ID == "" {
		return nil, errors.New("wetsign byo: a signing Key is required")
	}
	if cfg.VerifyKey != nil && len(cfg.VerifyKey) != ed25519.PublicKeySize {
		return nil, errors.New("wetsign byo: VerifyKey is not an Ed25519 public key")
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("wetsign byo: BaseURL is not a usable URL")
	}
	loopbackHTTP := u.Scheme == "http" && loopback(u.Hostname())
	if u.Scheme != "https" && !loopbackHTTP {
		return nil, errors.New("wetsign byo: BaseURL must use https")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	a := &Approver{cfg: cfg, base: strings.TrimRight(cfg.BaseURL, "/"), client: client}
	binding := gate.Asserted
	if cfg.VerifyKey != nil {
		binding = gate.Verified
	}
	a.max = gate.Grade{Tier: cfg.Tier, Binding: binding, Separation: gate.AssuranceNone, Display: gate.AssuranceNone}
	if cfg.Tier >= gate.TierPresence {
		a.max.Separation = gate.Asserted
	}
	if cfg.Tier >= gate.TierPresenceDisplay {
		a.max.Display = gate.Asserted
	}
	var caps Capabilities
	if err := a.do(ctx, http.MethodGet, "/capabilities", nil, http.StatusOK, &caps); err == nil {
		a.caps = &caps
	}
	return a, nil
}

func (a *Approver) Info() gate.ApproverInfo {
	return gate.ApproverInfo{ID: a.cfg.ID, Kind: "http", Label: a.cfg.Label, Max: a.max}
}

// Usable reports whether the service answered at construction. Who may approve is the service's business.
func (a *Approver) Usable(context.Context, string) (bool, error) { return a.caps != nil, nil }

// do sends one signed request. want is the only acceptable status; out, when not nil, receives the JSON body.
func (a *Approver) do(ctx context.Context, method, path string, body []byte, want int, out any) error {
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	comps := []string{"@method", "@authority", "@path", "@query"}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Digest", httpsig.ContentDigest(body))
		comps = append(comps, "content-digest", "content-type")
	} else {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	req.Header.Set("Accept", "application/json")
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	if err := httpsig.Sign(req, a.cfg.Key.Private, httpsig.Params{Components: comps, Created: a.cfg.Now(), KeyID: a.cfg.Key.ID,
		Nonce: b64.EncodeToString(nonce), Tag: Tag}); err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("approver service %s %s did not answer", method, path)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return errors.New("approver service: unreadable response")
	}
	if resp.StatusCode != want {
		return fmt.Errorf("approver service %s: HTTP %d", method, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("approver service: malformed response")
	}
	return nil
}

type field struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type summary struct {
	Message string  `json:"message"`
	Risk    string  `json:"risk"`
	Site    string  `json:"site,omitempty"`
	Fields  []field `json:"fields"`
}

type requester struct {
	Site string `json:"site,omitempty"`
	Host string `json:"host"`
}

// CreateRequest is the body of POST /approvals.
type CreateRequest struct {
	ID           string    `json:"id"`
	Challenge    string    `json:"challenge"`
	ActionDigest string    `json:"action_digest"`
	Subject      string    `json:"subject"`
	Summary      summary   `json:"summary"`
	RequiredTier int       `json:"required_tier"`
	ExpiresAt    int64     `json:"expires_at"`
	Requester    requester `json:"requester"`
}

type display struct {
	Message string `json:"message,omitempty"`
	Code    string `json:"code,omitempty"`
	URL     string `json:"url,omitempty"`
}

type state struct {
	ID string `json:"id"` // the service's approval ID
}

func validID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return id != "." && id != ".."
}

// Start asks the service for an approval and returns what the page should show.
func (a *Approver) Start(ctx context.Context, s *gate.Session) (any, error) {
	if a.caps == nil {
		return nil, errors.New("wetsign byo: the approver service did not answer at start-up")
	}
	sum := s.Action.Summary
	in := CreateRequest{ID: s.ApprovalID, Challenge: b64.EncodeToString(s.Challenge), ActionDigest: b64.EncodeToString(s.ActionDigest),
		Subject: s.Action.Subject, Summary: summary{Message: sum.Message, Risk: sum.Risk, Site: sum.Site, Fields: []field{}},
		RequiredTier: int(s.Required.Tier), ExpiresAt: s.ExpiresAt.Unix(), Requester: requester{Site: sum.Site, Host: s.Action.Host}}
	for _, f := range sum.Fields {
		in.Summary.Fields = append(in.Summary.Fields, field(f))
	}
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	var out struct {
		ID      string   `json:"id"`
		Display *display `json:"display"`
	}
	if err := a.do(ctx, http.MethodPost, "/approvals", body, http.StatusCreated, &out); err != nil {
		return nil, err
	}
	if !validID(out.ID) {
		return nil, errors.New("wetsign byo: the service returned an unusable approval ID")
	}
	client := map[string]any{"message": "Approve the request in " + a.cfg.Label}
	if d := out.Display; d != nil {
		if d.Message != "" {
			client["message"] = clip(d.Message, 200)
		}
		if d.Code != "" {
			if len(d.Code) > 16 {
				return nil, errors.New("wetsign byo: the display code is too long")
			}
			client["code"] = d.Code
		}
		if d.URL != "" {
			u, err := url.Parse(d.URL)
			if err != nil || u.Host == "" {
				return nil, errors.New("wetsign byo: the display URL is not an https URL")
			}
			loopbackHTTP := u.Scheme == "http" && loopback(u.Hostname())
			if u.Scheme != "https" && !loopbackHTTP {
				return nil, errors.New("wetsign byo: the display URL is not an https URL")
			}
			client["url"] = u.String()
		}
	}
	raw, err := json.Marshal(state{ID: out.ID})
	if err != nil {
		return nil, err
	}
	s.State = raw
	return client, nil
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

func (a *Approver) Complete(context.Context, *gate.Session, json.RawMessage) (gate.Outcome, error) {
	return gate.Outcome{}, gate.ErrUnsupported
}

// Evidence goes into the receipt.
type Evidence struct {
	Service         string          `json:"service"`
	ApprovalID      string          `json:"approval_id"`
	ApproverSubject string          `json:"approver_subject,omitempty"`
	Signature       string          `json:"signature,omitempty"`
	Declared        Capabilities    `json:"declared"`
	Evidence        json.RawMessage `json:"evidence,omitempty"`
}

// Poll asks the service for the status. "approved" counts only with the exact challenge (and, with VerifyKey, a
// valid signature over it); unknown statuses and malformed bodies are errors.
func (a *Approver) Poll(ctx context.Context, s *gate.Session) (gate.Outcome, error) {
	var st state
	if err := json.Unmarshal(s.State, &st); err != nil || !validID(st.ID) {
		return gate.Outcome{}, errors.New("no approval was started at the service")
	}
	var r struct {
		Status          string          `json:"status"`
		Challenge       string          `json:"challenge"`
		ApproverSubject string          `json:"approver_subject"`
		Signature       string          `json:"signature"`
		Evidence        json.RawMessage `json:"evidence"`
	}
	if err := a.do(ctx, http.MethodGet, "/approvals/"+url.PathEscape(st.ID), nil, http.StatusOK, &r); err != nil {
		return gate.Outcome{}, err
	}
	switch r.Status {
	case "pending":
		return gate.Outcome{Status: gate.StatusPending}, nil
	case "denied", "expired":
		return gate.Outcome{Status: gate.StatusDenied, Reason: "the approver service answered " + r.Status}, nil
	case "approved":
	default:
		return gate.Outcome{}, errors.New("unknown status from the approver service")
	}
	echoed, err := b64.DecodeString(r.Challenge)
	if err != nil || subtle.ConstantTimeCompare(echoed, s.Challenge) != 1 {
		return gate.Outcome{}, errors.New("the approver service approved a different challenge")
	}
	if a.cfg.VerifyKey != nil {
		sig, err := b64.DecodeString(r.Signature)
		if err != nil || len(sig) != ed25519.SignatureSize {
			return gate.Outcome{}, errors.New("the approval carries no signature over the challenge")
		}
		if !ed25519.Verify(a.cfg.VerifyKey, append([]byte(SignatureContext), echoed...), sig) {
			return gate.Outcome{}, errors.New("the signature over the challenge does not verify")
		}
	}
	if a.cfg.RequireDifferentApprover && (r.ApproverSubject == "" || r.ApproverSubject == s.Action.Subject) {
		return gate.Outcome{}, errors.New("the approval was not given by a different person")
	}
	if len(r.Evidence) > 0 && (len(r.Evidence) > 4096 || !json.Valid(r.Evidence) || r.Evidence[0] != '{') {
		return gate.Outcome{}, errors.New("the approver service's evidence is not a small JSON object")
	}
	ev := Evidence{Service: a.caps.Name, ApprovalID: st.ID, ApproverSubject: clip(r.ApproverSubject, 200), Declared: *a.caps, Evidence: r.Evidence}
	if a.cfg.VerifyKey != nil {
		ev.Signature = r.Signature
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return gate.Outcome{}, err
	}
	return gate.Outcome{Status: gate.StatusApproved, Challenge: echoed, Grade: a.declared(), Evidence: raw}, nil
}

// declared lowers the configured maximum to what the service says about itself. It never raises it.
func (a *Approver) declared() gate.Grade {
	g := a.max
	if a.caps.MaxTier != nil && *a.caps.MaxTier < int(g.Tier) {
		g.Tier = gate.Tier(max(*a.caps.MaxTier, 0))
	}
	if !a.caps.SeparateDevice {
		g.Separation = gate.AssuranceNone
		g.Tier = min(g.Tier, gate.TierFriction)
	}
	if !a.caps.ShowsAction {
		g.Display = gate.AssuranceNone
		g.Tier = min(g.Tier, gate.TierPresence)
	}
	return g
}

// Cancel tells the service, best effort.
func (a *Approver) Cancel(ctx context.Context, s *gate.Session) {
	var st state
	if json.Unmarshal(s.State, &st) != nil || !validID(st.ID) {
		return
	}
	_ = a.do(ctx, http.MethodDelete, "/approvals/"+url.PathEscape(st.ID), nil, http.StatusNoContent, nil)
}
