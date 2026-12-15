// Package gate is wetsign's core: it stores the canonical action, derives a single-use challenge from it,
// accepts an approval only for that challenge, consumes it once and releases only the stored action.
//
// Everything else (who the user is, how a human is asked, where state, keys, policy and logs live) is plugged in
// around it and can only narrow: an integration can refuse or demand more, never allow more.
package gate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/httpsig"
	"github.com/cB-Sigma/wetsign/receipt"
)

// Deployment modes, written into receipts.
const (
	ModeMiddleware = "middleware"
	ModeProxy      = "proxy"
	ModeAuthorizer = "authorizer"
)

// Header names of the wire contract.
const (
	HeaderApproval = "Wetsign-Approval" // the retry proof: an opaque single-use token
	HeaderReceipt  = "Wetsign-Receipt"  // the signed receipt, on the request the gate releases
)

var b64 = base64.RawURLEncoding

// Config configures a Gate. Only Identity is required; everything else has a safe standalone default.
type Config struct {
	// Site names the requester in every summary and is the default receipt issuer.
	Site string
	// Issuer is the receipt's "iss". Defaults to Site.
	Issuer string
	// Identity says who is signed in.
	Identity IdentityFunc
	// Approvers are the ways of asking a human. With none configured every gated action is refused.
	Approvers []Approver
	// Caps lowers an approver's maximum tier by its ID. A cap above the approver's own maximum has no effect.
	Caps map[string]Tier
	// Store holds pending approvals. Defaults to memory.
	Store Store
	// ReceiptKey signs receipts. Defaults to an Ed25519 key generated at start.
	ReceiptKey receipt.Key
	// Audit receives events. Defaults to JSON lines on standard output.
	Audit audit.Sink
	// Policy is an optional external decision point that can deny or raise the tier.
	Policy Policy
	// Prefix is the public path of the gate's own endpoints. Defaults to "/.wetsign/".
	Prefix string
	// Origins are the page origins allowed to call the gate's endpoints ("https://portal.example"). When empty,
	// the request's own host is the only origin accepted.
	Origins []string
	// ChallengeTTL is how long an approval may take. Default 3 minutes, at most 15.
	ChallengeTTL time.Duration
	// RedeemWindow is how long after approval the retry must arrive. Default 60 seconds.
	RedeemWindow time.Duration
	// MaxBody bounds a gated request's body. Larger requests are refused, never passed. Default 1 MiB.
	MaxBody int64
	// MaxPerMinute bounds challenges per subject per minute on this replica. Default 20.
	MaxPerMinute int
	// MaxAttempts bounds failed approval attempts per challenge. Default 5.
	MaxAttempts int
	// Scorer turns a request's evidence into a score for routes that ask only when a request looks automated.
	// Defaults to DefaultScorer.
	Scorer Scorer
	// RiskSources are scores from systems the adopter already runs (reCAPTCHA, Turnstile, hCaptcha). Each is
	// asked for every request on an ask-when-suspected route; the highest score stands.
	RiskSources []RiskSource
	// NoBuiltinEvidence switches the gate's own page evidence off, leaving the decision to RiskSources. With
	// neither, every request on an ask-when-suspected route is asked.
	NoBuiltinEvidence bool
	// HopKey is the gate's key for RFC 9421 signatures on its server-to-server hops. When set, its public half is
	// served at the keys endpoint with use "hop".
	HopKey *httpsig.Key
	// Mode is written into receipts. Defaults to middleware.
	Mode string
	// Now is the clock. For tests.
	Now func() time.Time
}

// Gate is the verifier. Create one with New and wrap routes with Guard.
type Gate struct {
	cfg          Config
	approvers    map[string]Approver
	order        []string
	store        Store
	key          receipt.Key
	audit        audit.Sink
	now          func() time.Time
	limiter      *limiter
	tokenLimiter *limiter
	mux          *http.ServeMux
}

// New builds a gate. It does not fail over missing optional integrations; a gate with no approver simply
// refuses every gated action.
func New(cfg Config) (*Gate, error) {
	if cfg.Identity == nil {
		return nil, errors.New("wetsign: Config.Identity is required: the gate has no users of its own")
	}
	if cfg.Prefix == "" {
		cfg.Prefix = "/.wetsign/"
	}
	if !strings.HasPrefix(cfg.Prefix, "/") || !strings.HasSuffix(cfg.Prefix, "/") {
		return nil, errors.New("wetsign: Config.Prefix must start and end with a slash")
	}
	if cfg.ChallengeTTL <= 0 {
		cfg.ChallengeTTL = 3 * time.Minute
	}
	if cfg.ChallengeTTL > 15*time.Minute {
		cfg.ChallengeTTL = 15 * time.Minute
	}
	if cfg.RedeemWindow <= 0 {
		cfg.RedeemWindow = time.Minute
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = 1 << 20
	}
	if cfg.MaxPerMinute <= 0 {
		cfg.MaxPerMinute = 20
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 5
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeMiddleware
	}
	if cfg.Issuer == "" {
		cfg.Issuer = cfg.Site
	}
	if cfg.Issuer == "" {
		cfg.Issuer = "wetsign"
	}
	g := &Gate{cfg: cfg, approvers: map[string]Approver{}, store: cfg.Store, key: cfg.ReceiptKey, audit: cfg.Audit, now: cfg.Now}
	if g.now == nil {
		g.now = time.Now
	}
	if g.store == nil {
		g.store = NewMemoryStore()
	}
	if g.key == nil {
		k, err := receipt.NewLocalKey()
		if err != nil {
			return nil, err
		}
		g.key = k
	}
	if g.audit == nil {
		g.audit = audit.JSONLines(os.Stdout)
	}
	g.limiter = newLimiter(cfg.MaxPerMinute, g.now)
	// A page takes a token for every protected action, asked or not, so tokens get a wider allowance.
	g.tokenLimiter = newLimiter(cfg.MaxPerMinute*10, g.now)
	for _, a := range cfg.Approvers {
		info := a.Info()
		if info.ID == "" || strings.ContainsAny(info.ID, "/ ?#") {
			return nil, fmt.Errorf("wetsign: approver ID %q is not usable", info.ID)
		}
		if _, dup := g.approvers[info.ID]; dup {
			return nil, fmt.Errorf("wetsign: approver %q is configured twice", info.ID)
		}
		if !info.Max.Tier.Valid() {
			return nil, fmt.Errorf("wetsign: approver %q declares no valid tier", info.ID)
		}
		g.approvers[info.ID] = a
		g.order = append(g.order, info.ID)
	}
	for id, t := range cfg.Caps {
		if _, ok := g.approvers[id]; !ok {
			return nil, fmt.Errorf("wetsign: tier cap for unknown approver %q", id)
		}
		if !t.Valid() {
			return nil, fmt.Errorf("wetsign: tier cap for %q is not a tier", id)
		}
	}
	g.routes()
	return g, nil
}

// max is the most an approver may claim here: its own maximum, lowered by a configured cap.
func (g *Gate) max(id string) Grade {
	m := g.approvers[id].Info().Max
	if c, ok := g.cfg.Caps[id]; ok && c < m.Tier {
		m = m.capTo(Grade{Tier: c, Binding: Verified, Separation: Verified, Display: Verified})
	}
	return m.capTo(m)
}

// maxStarts bounds how often approvers may be started for one approval.
const maxStarts = 6

// state of an approval. Transitions only go forward: pending -> approved -> consumed, or pending -> denied /
// cancelled. Nothing leaves a terminal state.
const (
	statePending   = "pending"
	stateApproved  = "approved"
	stateConsumed  = "consumed"
	stateDenied    = "denied"
	stateCancelled = "cancelled"
)

// approval is the stored record.
type approval struct {
	ID           string      `json:"id"`
	Rev          int         `json:"rev"`
	State        string      `json:"state"`
	Action       Action      `json:"action"`
	ActionDigest []byte      `json:"action_digest"`
	Nonce        []byte      `json:"nonce"`
	Challenge    []byte      `json:"challenge"`
	Body         []byte      `json:"body,omitempty"`
	Required     Requirement `json:"required"`
	PolicyRef    string      `json:"policy_ref,omitempty"`
	CreatedAt    time.Time   `json:"created_at"`
	ExpiresAt    time.Time   `json:"expires_at"`
	// Asked is the automation score that made an ask-when-suspected route ask. Kept for the audit stream and the
	// application; never sent to the page.
	Asked       *Verdict                   `json:"asked,omitempty"`
	Started     map[string]json.RawMessage `json:"started,omitempty"` // approver ID -> its private state
	Attempts    int                        `json:"attempts,omitempty"`
	Starts      int                        `json:"starts,omitempty"`
	Approver    string                     `json:"approver,omitempty"`
	Grade       Grade                      `json:"grade"`
	Evidence    json.RawMessage            `json:"evidence,omitempty"`
	ApprovedAt  time.Time                  `json:"approved_at"`
	RedeemBy    time.Time                  `json:"redeem_by"`
	TokenIssued bool                       `json:"token_issued,omitempty"`
	Reason      string                     `json:"reason,omitempty"`
}

func approvalKey(id string) string { return "a:" + id }
func tokenKey(token []byte) string {
	d := sha256.Sum256(token)
	return "t:" + hex.EncodeToString(d[:])
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func (g *Gate) load(ctx context.Context, id string) (*approval, []byte, error) {
	if id == "" || len(id) > 64 {
		return nil, nil, ErrNotFound
	}
	raw, err := g.store.Get(ctx, approvalKey(id))
	if err != nil {
		return nil, nil, err
	}
	var a approval
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("wetsign: stored approval is unreadable: %w", err)
	}
	if a.ID != id {
		return nil, nil, errors.New("wetsign: stored approval does not match its key")
	}
	return &a, raw, nil
}

// update applies fn to the stored approval and writes it back only if nobody changed it meanwhile, retrying a few
// times. fn must check the state it expects; an error from fn aborts without writing.
func (g *Gate) update(ctx context.Context, id string, fn func(a *approval) error) (*approval, error) {
	for range 8 {
		a, raw, err := g.load(ctx, id)
		if err != nil {
			return nil, err
		}
		if err := fn(a); err != nil {
			return a, err
		}
		a.Rev++
		next, err := json.Marshal(a)
		if err != nil {
			return nil, err
		}
		err = g.store.Swap(ctx, approvalKey(id), raw, next)
		if err == nil {
			return a, nil
		}
		if !errors.Is(err, ErrConflict) {
			return nil, err
		}
	}
	return nil, ErrConflict
}

func (g *Gate) session(a *approval, approverID string) *Session {
	return &Session{
		ApprovalID: a.ID, Challenge: a.Challenge, ActionDigest: a.ActionDigest, Action: a.Action,
		Required: a.Required, CreatedAt: a.CreatedAt, ExpiresAt: a.ExpiresAt, State: a.Started[approverID],
	}
}

func (g *Gate) event(name string, a *approval) audit.Event {
	e := audit.Event{Time: g.now().UTC(), Event: name}
	if a != nil {
		e.Approval, e.Subject = a.ID, a.Action.Subject
		e.Method, e.Host, e.Path = a.Action.Method, a.Action.Host, a.Action.Path
		e.ActionDigest, e.Message = b64.EncodeToString(a.ActionDigest), a.Action.Summary.Message
		e.Required = int(a.Required.Tier)
		e.Approver, e.Tier = a.Approver, int(a.Grade.Tier)
	}
	return e
}

// refusal is an error the gate turns into a response. Code is part of the wire contract.
type refusal struct {
	Status int
	Code   string
	Detail string
}

func (r *refusal) Error() string { return r.Code + ": " + r.Detail }

func refuse(status int, code, detail string) *refusal { return &refusal{status, code, detail} }

// Refusal lets an approver answer Start with a refusal the page can act on (not enrolled, cooling down), with a
// code of the wire contract. It can only refuse.
func Refusal(status int, code, detail string) error {
	if status < 400 {
		status = http.StatusForbidden
	}
	return refuse(status, code, detail)
}

// Route says what one gated endpoint requires and how its action reads to a human.
type Route struct {
	// Require is the baseline. Policy can raise it.
	Require Requirement
	// Summarize builds the summary from the request and its raw body. It runs on the server for every attempt; a
	// retry whose summary differs from the stored one is refused.
	Summarize func(r *http.Request, body []byte) (Summary, error)
	// When says when a person is asked: WhenAlways (the default) or WhenSuspected.
	When string
	// Threshold is the score, from 1 to 100, at or above which a WhenSuspected route asks. Default 50.
	Threshold int
	// BindHeaders names request headers that are part of the action: they are stored, hashed, compared on the
	// retry and set from the stored copy on release. Name every header the handler reads to decide what it acts on.
	BindHeaders []string
}

// validHeaderName accepts an HTTP field name the gate is willing to bind.
func validHeaderName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for _, c := range n {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
		default:
			return false
		}
	}
	return true
}

func (rt Route) valid() bool {
	if !rt.Require.Tier.Valid() || rt.Summarize == nil || len(rt.BindHeaders) > 16 {
		return false
	}
	// A misspelt setting must not turn "always" into something weaker.
	if (rt.When != "" && rt.When != WhenAlways && rt.When != WhenSuspected) || rt.Threshold < 0 || rt.Threshold > 100 {
		return false
	}
	seen := map[string]bool{}
	for _, h := range rt.BindHeaders {
		l := strings.ToLower(h)
		if !validHeaderName(h) || seen[l] || l == strings.ToLower(HeaderApproval) || l == strings.ToLower(HeaderReceipt) || l == strings.ToLower(HeaderEvidence) || l == strings.ToLower(HeaderCaptcha) {
			return false
		}
		seen[l] = true
	}
	return true
}

// Mode returns the deployment mode the gate was built for.
func (g *Gate) Mode() string { return g.cfg.Mode }

// challenge stores the action and returns the pending approval, or a refusal.
func (g *Gate) challenge(ctx context.Context, r *http.Request, route Route, id Identity, body []byte, keepBody bool, asked *Verdict) (*approval, error) {
	if !route.valid() {
		return nil, refuse(http.StatusForbidden, "misconfigured", "this route has no valid approval requirement")
	}
	sum, err := route.Summarize(r, body)
	if err != nil {
		return nil, refuse(http.StatusBadRequest, "unreadable_action", "the request cannot be described for approval")
	}
	if sum.Site == "" {
		sum.Site = g.cfg.Site
	}
	act, err := newAction(r, body, id.Subject, sum, route.BindHeaders)
	if err != nil {
		return nil, refuse(http.StatusBadRequest, "unreadable_action", "the request cannot be bound to an approval")
	}
	digest := act.Digest()
	req := route.Require
	ref := ""
	if g.cfg.Policy != nil {
		dec, err := g.cfg.Policy.Evaluate(ctx, PolicyInput{Action: act, ActionDigest: digest, Baseline: req})
		if err != nil {
			return nil, refuse(http.StatusServiceUnavailable, "policy_unavailable", "the policy engine did not answer")
		}
		if dec.Deny {
			return nil, refuse(http.StatusForbidden, "policy_denied", "policy does not allow this action")
		}
		req = req.Raise(dec.Require)
		ref = dec.Ref
	}
	if !req.Tier.Valid() {
		return nil, refuse(http.StatusForbidden, "misconfigured", "the required tier is not a tier")
	}
	// Never fall back downward: with no approver able to reach the requirement, the action is refused.
	able := false
	for _, aid := range g.order {
		if g.max(aid).Satisfies(req) {
			able = true
			break
		}
	}
	if !able {
		return nil, refuse(http.StatusForbidden, "no_approver", "no configured approver can meet the tier this action requires")
	}
	if !g.limiter.allow(id.Subject) {
		return nil, refuse(http.StatusTooManyRequests, "rate_limited", "too many approval requests; wait a minute")
	}
	rnd, err := randomBytes(16 + 32)
	if err != nil {
		return nil, refuse(http.StatusServiceUnavailable, "unavailable", "no randomness")
	}
	now := g.now()
	a := &approval{
		ID: b64.EncodeToString(rnd[:16]), State: statePending, Action: act, ActionDigest: digest,
		Nonce: rnd[16:], Challenge: deriveChallenge(rnd[16:], digest), Required: req, PolicyRef: ref,
		CreatedAt: now, ExpiresAt: now.Add(g.cfg.ChallengeTTL), Asked: asked,
	}
	if keepBody {
		a.Body = body
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, refuse(http.StatusInternalServerError, "unavailable", "cannot store the action")
	}
	// The record outlives the challenge by the redeem window, so an approval given in the last second can still be
	// redeemed.
	if err := g.store.Create(ctx, approvalKey(a.ID), raw, a.ExpiresAt.Add(g.cfg.RedeemWindow)); err != nil {
		return nil, refuse(http.StatusServiceUnavailable, "unavailable", "the approval store is not available")
	}
	ev := g.event(audit.Challenged, a)
	if asked != nil {
		ev.Score, ev.Reason = &asked.Score, joinReasons(asked.Reasons)
	}
	if err := g.audit.Emit(ctx, ev); err != nil {
		return nil, refuse(http.StatusServiceUnavailable, "unavailable", "the audit sink is not available")
	}
	return a, nil
}

// start begins an attempt with one approver.
func (g *Gate) start(ctx context.Context, a *approval, approverID string) (any, error) {
	ap, ok := g.approvers[approverID]
	if !ok {
		return nil, refuse(http.StatusBadRequest, "unknown_approver", "no such approver")
	}
	if !g.max(approverID).Satisfies(a.Required) {
		return nil, refuse(http.StatusForbidden, "tier_too_low", "this approver cannot meet the tier the action requires")
	}
	if a.State != statePending || !g.now().Before(a.ExpiresAt) {
		return nil, refuse(http.StatusGone, "not_pending", "this approval is no longer pending")
	}
	// Every start may reach a person (a push, a message, a prompt), so starts are bounded per approval and
	// reserved before the approver is asked.
	if _, err := g.update(ctx, a.ID, func(cur *approval) error {
		if cur.State != statePending {
			return refuse(http.StatusGone, "not_pending", "this approval is no longer pending")
		}
		if cur.Starts >= maxStarts {
			return refuse(http.StatusTooManyRequests, "rate_limited", "this approval has been started too many times; begin again")
		}
		cur.Starts++
		return nil
	}); err != nil {
		return nil, storeRefusal(err)
	}
	s := g.session(a, approverID)
	client, err := ap.Start(ctx, s)
	if err != nil {
		var rf *refusal
		if errors.As(err, &rf) {
			return nil, rf
		}
		return nil, refuse(http.StatusBadGateway, "approver_failed", "the approver could not be started")
	}
	st := s.State
	if st == nil {
		st = json.RawMessage("null")
	}
	_, err = g.update(ctx, a.ID, func(cur *approval) error {
		if cur.State != statePending {
			return refuse(http.StatusGone, "not_pending", "this approval is no longer pending")
		}
		if cur.Started == nil {
			cur.Started = map[string]json.RawMessage{}
		}
		cur.Started[approverID] = st
		return nil
	})
	if err != nil {
		ap.Cancel(ctx, s)
		return nil, storeRefusal(err)
	}
	ev := g.event(audit.Started, a)
	ev.Approver = approverID
	_ = g.audit.Emit(ctx, ev)
	return client, nil
}

func storeRefusal(err error) error {
	var rf *refusal
	if errors.As(err, &rf) {
		return rf
	}
	if errors.Is(err, ErrNotFound) {
		return refuse(http.StatusGone, "not_pending", "this approval has expired or does not exist")
	}
	return refuse(http.StatusServiceUnavailable, "unavailable", "the approval store is not available")
}

// settle applies an approver's outcome to the stored approval. It is the only place an approval becomes approved.
//
// counted says the response came from outside (a browser, a phone, a redirect) and not from the approver's own
// back end. Such an attempt is reserved against the approval's limit before the approver is asked, so that any
// number of concurrent guesses can never be more than the limit.
func (g *Gate) settle(ctx context.Context, id, approverID string, counted bool, get func(ap Approver, s *Session) (Outcome, error)) (Status, error) {
	ap, ok := g.approvers[approverID]
	if !ok {
		return "", refuse(http.StatusBadRequest, "unknown_approver", "no such approver")
	}
	a, _, err := g.load(ctx, id)
	if err != nil {
		return "", storeRefusal(err)
	}
	if a.State == stateApproved && a.Approver == approverID {
		return StatusApproved, nil
	}
	if a.State != statePending || !g.now().Before(a.ExpiresAt) {
		return "", refuse(http.StatusGone, "not_pending", "this approval is no longer pending")
	}
	if _, started := a.Started[approverID]; !started {
		return "", refuse(http.StatusConflict, "not_started", "this approver has not been started for this approval")
	}
	if counted {
		reserved, err := g.update(ctx, id, func(cur *approval) error {
			if cur.State != statePending {
				return refuse(http.StatusGone, "not_pending", "this approval is no longer pending")
			}
			if cur.Attempts >= g.cfg.MaxAttempts {
				cur.State, cur.Reason, cur.Body = stateDenied, "too many attempts", nil
				return nil
			}
			cur.Attempts++
			return nil
		})
		if err != nil {
			return "", storeRefusal(err)
		}
		if reserved.State != statePending {
			return StatusDenied, refuse(http.StatusForbidden, "denied", "the approval was refused")
		}
		a = reserved
	}
	s := g.session(a, approverID)
	before := string(s.State)
	out, err := get(ap, s)
	reject := func(reason string, terminal bool) (Status, error) {
		cur, _ := g.update(ctx, id, func(cur *approval) error {
			if cur.State != statePending {
				return errors.New("settled")
			}
			if !counted {
				cur.Attempts++
			}
			if terminal || cur.Attempts >= g.cfg.MaxAttempts {
				cur.State, cur.Reason, cur.Body = stateDenied, reason, nil
			}
			return nil
		})
		ev := g.event(audit.Rejected, a)
		ev.Approver, ev.Reason = approverID, reason
		_ = g.audit.Emit(ctx, ev)
		if terminal || (cur != nil && cur.State == stateDenied) {
			return StatusDenied, refuse(http.StatusForbidden, "denied", "the approval was refused")
		}
		return StatusPending, refuse(http.StatusForbidden, "attempt_rejected", "that approval attempt was not accepted")
	}
	if err != nil {
		if errors.Is(err, ErrUnsupported) {
			return "", refuse(http.StatusBadRequest, "unsupported", "this approver does not work that way")
		}
		return reject("approver error: "+short(err), false)
	}
	switch out.Status {
	case StatusPending:
		if string(s.State) != before {
			// The approver's state moves only from the state it was given. If someone else moved it meanwhile
			// (two answers racing), this attempt is void rather than merged.
			st := s.State
			if _, err := g.update(ctx, id, func(cur *approval) error {
				if cur.State != statePending || string(cur.Started[approverID]) != before {
					return refuse(http.StatusConflict, "attempt_rejected", "another attempt was in progress; try again")
				}
				cur.Started[approverID] = st
				return nil
			}); err != nil {
				return StatusPending, storeRefusal(err)
			}
		}
		return StatusPending, nil
	case StatusDenied:
		return reject("denied: "+out.Reason, true)
	case StatusApproved:
	default:
		return reject("unknown status from approver", false)
	}
	// Approved. Everything below must hold or the approval is refused.
	if !equalBytes(out.Challenge, a.Challenge) {
		return reject("the approver verified a different challenge", false)
	}
	grade := out.Grade.capTo(g.max(approverID))
	if !grade.Satisfies(a.Required) {
		return reject(fmt.Sprintf("tier %d does not meet the required tier %d", grade.Tier, a.Required.Tier), false)
	}
	now := g.now()
	if !now.Before(a.ExpiresAt) {
		return "", refuse(http.StatusGone, "not_pending", "this approval has expired")
	}
	done, err := g.update(ctx, id, func(cur *approval) error {
		if cur.State != statePending {
			return refuse(http.StatusGone, "not_pending", "this approval is no longer pending")
		}
		if string(cur.Started[approverID]) != before {
			return refuse(http.StatusConflict, "attempt_rejected", "another attempt was in progress; try again")
		}
		cur.State, cur.Approver, cur.Grade, cur.Evidence = stateApproved, approverID, grade, out.Evidence
		cur.ApprovedAt, cur.RedeemBy = now, now.Add(g.cfg.RedeemWindow)
		cur.Started = nil
		return nil
	})
	if err != nil {
		return "", storeRefusal(err)
	}
	_ = g.audit.Emit(ctx, g.event(audit.Approved, done))
	return StatusApproved, nil
}

func short(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// issueToken mints the retry token for an approved approval, once.
func (g *Gate) issueToken(ctx context.Context, id string) (string, error) {
	tok, err := randomBytes(32)
	if err != nil {
		return "", refuse(http.StatusServiceUnavailable, "unavailable", "no randomness")
	}
	a, err := g.update(ctx, id, func(cur *approval) error {
		if cur.State != stateApproved || cur.TokenIssued || !g.now().Before(cur.RedeemBy) {
			return refuse(http.StatusGone, "not_redeemable", "no retry token can be issued for this approval")
		}
		cur.TokenIssued = true
		return nil
	})
	if err != nil {
		return "", storeRefusal(err)
	}
	if err := g.store.Create(ctx, tokenKey(tok), []byte(a.ID), a.RedeemBy); err != nil {
		return "", refuse(http.StatusServiceUnavailable, "unavailable", "the approval store is not available")
	}
	return b64.EncodeToString(tok), nil
}

// released is what redeem returns: the stored action, its body and the receipt.
type released struct {
	approval *approval
	receipt  string
	claims   receipt.Receipt
}

// redeem consumes a retry token. The token and the approval are consumed first, so that any failure after that
// point voids the approval; nothing here can be tried twice.
func (g *Gate) redeem(ctx context.Context, token string, r *http.Request, route Route, id Identity, body []byte) (*released, error) {
	deny := func(a *approval, code, reason string) (*released, error) {
		ev := g.event(audit.Refused, a)
		ev.Reason = reason
		if a == nil {
			ev.Subject, ev.Method, ev.Host, ev.Path = id.Subject, r.Method, r.Host, r.URL.EscapedPath()
		}
		_ = g.audit.Emit(ctx, ev)
		return nil, refuse(http.StatusForbidden, code, "the approval is not valid for this request; start again")
	}
	raw, err := b64.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return deny(nil, "invalid_approval", "malformed retry token")
	}
	idb, err := g.store.Take(ctx, tokenKey(raw))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return deny(nil, "invalid_approval", "unknown, used or expired retry token")
		}
		return deny(nil, "unavailable", "store outage while consuming the token")
	}
	a, err := g.update(ctx, string(idb), func(cur *approval) error {
		if cur.State != stateApproved {
			return errors.New("not approved")
		}
		cur.State = stateConsumed
		return nil
	})
	if err != nil {
		return deny(a, "invalid_approval", "the approval is not in the approved state")
	}
	now := g.now()
	switch {
	case !now.Before(a.RedeemBy):
		return deny(a, "invalid_approval", "the retry came after the redeem window")
	case a.Action.Subject != id.Subject:
		return deny(a, "invalid_approval", "the retry came from a different subject")
	case !a.Grade.Satisfies(a.Required) || !a.Grade.Satisfies(route.Require):
		return deny(a, "invalid_approval", "the approval does not meet the route's tier")
	}
	if !route.valid() {
		return deny(a, "misconfigured", "the route cannot describe its action")
	}
	sum, err := route.Summarize(r, body)
	if err != nil {
		return deny(a, "action_changed", "the retried request cannot be described")
	}
	if sum.Site == "" {
		sum.Site = g.cfg.Site
	}
	act, err := newAction(r, body, id.Subject, sum, route.BindHeaders)
	if err != nil || !equalBytes(act.Digest(), a.ActionDigest) {
		return deny(a, "action_changed", "the retried request differs from the approved action")
	}
	if !equalBytes(deriveChallenge(a.Nonce, a.ActionDigest), a.Challenge) || !equalBytes(a.Action.Digest(), a.ActionDigest) {
		return deny(a, "invalid_approval", "the stored approval is inconsistent")
	}
	ref := a.PolicyRef
	if g.cfg.Policy != nil {
		ap := g.approvers[a.Approver]
		kind := ""
		if ap != nil {
			kind = ap.Info().Kind
		}
		dec, err := g.cfg.Policy.Evaluate(ctx, PolicyInput{Action: a.Action, ActionDigest: a.ActionDigest, Baseline: route.Require,
			Approval: &PolicyApproval{Approver: a.Approver, Kind: kind, Grade: a.Grade, ApprovedAt: a.ApprovedAt}})
		if err != nil {
			return deny(a, "policy_unavailable", "the policy engine did not answer before release")
		}
		if dec.Deny || !a.Grade.Satisfies(route.Require.Raise(dec.Require)) {
			return deny(a, "policy_denied", "policy refused the release")
		}
		if dec.Ref != "" {
			ref = dec.Ref
		}
	}
	claims, err := g.receiptFor(a, now, ref)
	if err != nil {
		return deny(a, "unavailable", "the receipt could not be built")
	}
	compact, err := receipt.Sign(ctx, g.key, claims)
	if err != nil {
		return deny(a, "unavailable", "the receipt could not be signed: "+short(err))
	}
	ev := g.event(audit.Released, a)
	ev.ReceiptID, ev.Receipt = claims.ID, compact
	if err := g.audit.Emit(ctx, ev); err != nil {
		return deny(a, "unavailable", "the audit sink refused the release event")
	}
	// The record has done its work. Dropping it is tidiness only: its state is already consumed.
	_ = g.store.Delete(ctx, approvalKey(a.ID))
	return &released{approval: a, receipt: compact, claims: claims}, nil
}

func (g *Gate) receiptFor(a *approval, now time.Time, policyRef string) (receipt.Receipt, error) {
	jti, err := randomBytes(16)
	if err != nil {
		return receipt.Receipt{}, err
	}
	sum, err1 := json.Marshal(a.Action.Summary)
	grade, err2 := json.Marshal(a.Grade)
	req, err3 := json.Marshal(a.Required)
	if err := errors.Join(err1, err2, err3); err != nil {
		return receipt.Receipt{}, err
	}
	kind := ""
	if ap := g.approvers[a.Approver]; ap != nil {
		kind = ap.Info().Kind
	}
	var hdrs []receipt.Header
	for _, h := range a.Action.Headers {
		hdrs = append(hdrs, receipt.Header{Name: h.Label, Value: h.Value})
	}
	return receipt.Receipt{
		ID: b64.EncodeToString(jti), Issuer: g.cfg.Issuer, IssuedAt: now.Unix(), Subject: a.Action.Subject,
		Action: receipt.Action{
			Method: a.Action.Method, Host: a.Action.Host, Path: a.Action.Path, Query: a.Action.Query,
			ContentType: a.Action.ContentType, ContentEncoding: a.Action.ContentEncoding,
			ContentDigest: "sha-256=:" + base64.StdEncoding.EncodeToString(a.Action.BodySHA256) + ":",
			ContentLength: a.Action.BodyLength, Summary: sum, Headers: hdrs,
			Digest: b64.EncodeToString(a.ActionDigest), DigestAlg: actionLabel,
		},
		Challenge: receipt.Challenge{ID: a.ID, Nonce: b64.EncodeToString(a.Nonce), Value: b64.EncodeToString(a.Challenge), Alg: challengeLabel},
		Approval:  receipt.Approval{Approver: a.Approver, Kind: kind, Grade: grade, Required: req, Evidence: a.Evidence},
		Times:     receipt.Times{Requested: a.CreatedAt.Unix(), Approved: a.ApprovedAt.Unix(), Released: now.Unix()},
		Policy:    policyRef, Mode: g.cfg.Mode,
	}, nil
}

// limiter is a fixed-window counter per subject, per replica.
type limiter struct {
	mu     sync.Mutex
	max    int
	now    func() time.Time
	window int64
	counts map[string]int
}

func newLimiter(limit int, now func() time.Time) *limiter {
	return &limiter{max: limit, now: now, counts: map[string]int{}}
}

func (l *limiter) allow(subject string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.now().Unix() / 60
	if w != l.window {
		l.window, l.counts = w, map[string]int{}
	}
	l.counts[subject]++
	return l.counts[subject] <= l.max
}
