package gate

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
)

// HeaderEvidence carries what the page observed about how it was used, on a protected request.
const HeaderEvidence = "Wetsign-Evidence"

// HeaderCaptcha carries a CAPTCHA provider's token (reCAPTCHA, Turnstile, hCaptcha) for a RiskSource to check.
// Like HeaderEvidence it is read by the gate only: it is removed from what reaches the application and a route
// cannot bind it.
const HeaderCaptcha = "Wetsign-Captcha"

// When a route asks a person.
const (
	// WhenAlways asks for every request. It is the default, and the only setting that does not depend on what
	// the page reports.
	WhenAlways = "always"
	// WhenSuspected asks only when the request looks automated. What the page reports can be forged by anything
	// that runs its own code or calls the server directly, so this is a filter against ordinary agents and
	// scripts, not a guarantee. Use WhenAlways where a miss is not acceptable.
	WhenSuspected = "suspected"
)

// DefaultThreshold is the score at or above which a WhenSuspected route asks a person.
const DefaultThreshold = 50

// Evidence is what the page sends: raw observations, never a verdict. The score is computed here, on the server.
type Evidence struct {
	V int `json:"v"`
	// Token is the one-time page token the gate issued to this session.
	Token string `json:"token"`
	// Signals are observations that are true, by name: "webdriver", "untrusted_event", "agent_marker",
	// "trap_instruction", "decoy_pressed", "self_identified", "click_without_pointer", "text_without_keys",
	// "pointer_teleport", "multi_char_key", "hold_skipped".
	Signals map[string]bool `json:"signals"`
	// Counts are how much ordinary interaction the page saw: "pointer_moves", "key_downs", "touches".
	Counts map[string]int `json:"counts"`
}

// Verdict is the server's reading of a request's evidence.
type Verdict struct {
	Score   int
	Reasons []string
	// TokenAge is how long ago the page token was issued; zero when there was no valid token.
	TokenAge time.Duration
}

// Scorer turns evidence into a score from 0 (nothing unusual) to 100 (automated). The gate has already checked
// the page token; tokenAge is how long the page had it.
type Scorer func(e Evidence, tokenAge time.Duration) (score int, reasons []string)

// Signals that settle it alone, and signals that need company. With the default threshold of 50, one of the
// first kind or two of the second make a request "suspected".
var (
	// webdriver, untrusted_event, agent_marker: the browser or the page shows automation directly.
	// trap_instruction, decoy_pressed: something followed an instruction, or pressed a control, that no person
	// is shown. self_identified: it said so.
	decisive = map[string]bool{"webdriver": true, "untrusted_event": true, "agent_marker": true,
		"trap_instruction": true, "decoy_pressed": true, "self_identified": true}
	// Shapes of input that programs produce, and that assistive technology, password managers and touch
	// devices can produce too. hold_skipped: a press-and-hold control was given a quick single press.
	partial = map[string]bool{"click_without_pointer": true, "text_without_keys": true, "pointer_teleport": true,
		"multi_char_key": true, "hold_skipped": true}
)

// DefaultScorer is the built-in scoring. Signals it does not know still count for something: an observation the
// server cannot interpret is not a reason to relax.
func DefaultScorer(e Evidence, tokenAge time.Duration) (int, []string) {
	score := 0
	var reasons []string
	add := func(n int, why string) {
		score += n
		reasons = append(reasons, why)
	}
	names := make([]string, 0, len(e.Signals))
	for name, on := range e.Signals {
		if on {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		switch {
		case decisive[name]:
			add(100, name)
		case partial[name]:
			add(40, name)
		default:
			add(20, "unknown:"+cleanText(name, 40))
		}
	}
	// Two things only the server knows.
	if tokenAge < time.Second {
		add(40, "too_fast")
	}
	if e.Counts["pointer_moves"] <= 0 && e.Counts["key_downs"] <= 0 && e.Counts["touches"] <= 0 {
		add(40, "no_interaction")
	}
	if score > 100 {
		score = 100
	}
	return score, reasons
}

// RiskSource is a score from something the adopter already runs: reCAPTCHA, Turnstile, hCaptcha, a bot
// manager. It reads what it needs from the request (its own token header), checks it with its service, and
// answers with a score from 0 (nothing unusual) to 100 (automated). An error counts as 100: a service that
// cannot be asked is not a reason to let a request through.
type RiskSource interface {
	// Name labels the source's reasons in the audit stream.
	Name() string
	Score(ctx context.Context, r *http.Request, subject string) (score int, reasons []string, err error)
}

func evidenceKey(token string) string { return "e:" + tokenKey([]byte(token))[2:] }

// pageToken is what the gate remembers about an issued page token.
type pageToken struct {
	Subject string    `json:"subject"`
	Issued  time.Time `json:"issued"`
}

const pageTokenTTL = 30 * time.Minute

// issuePageToken gives a session a one-time token to tie its observations to. Evidence without one counts as
// automated, so a request that never loaded the page, or a recorded session played again, gains nothing.
func (g *Gate) issuePageToken(ctx context.Context, subject string) (string, error) {
	raw, err := randomBytes(24)
	if err != nil {
		return "", err
	}
	tok := b64.EncodeToString(raw)
	now := g.now()
	val, _ := json.Marshal(pageToken{Subject: subject, Issued: now})
	if err := g.store.Create(ctx, evidenceKey(tok), val, now.Add(pageTokenTTL)); err != nil {
		return "", err
	}
	return tok, nil
}

// judge reads a request's evidence. Anything missing, malformed, foreign or already used is a score of 100:
// the absence of evidence is treated as the presence of automation.
func (g *Gate) judge(ctx context.Context, r *http.Request, subject string) Verdict {
	worst := func(why string) Verdict { return Verdict{Score: 100, Reasons: []string{why}} }
	vals := r.Header.Values(HeaderEvidence)
	if len(vals) != 1 || len(vals[0]) == 0 || len(vals[0]) > 8192 {
		return worst("no_evidence")
	}
	raw, err := b64.DecodeString(vals[0])
	if err != nil {
		return worst("bad_evidence")
	}
	var e Evidence
	if err := json.Unmarshal(raw, &e); err != nil || e.V != 1 || e.Token == "" || len(e.Signals) > 64 || len(e.Counts) > 64 {
		return worst("bad_evidence")
	}
	// Look before taking: a token is used up only by the subject it was issued to, so nobody can spend
	// someone else's. Then it is taken, so one page token vouches for one request.
	key := evidenceKey(e.Token)
	peek, err := g.store.Get(ctx, key)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return worst("bad_token")
		}
		return worst("unavailable")
	}
	var pt pageToken
	if json.Unmarshal(peek, &pt) != nil || pt.Subject != subject {
		return worst("bad_token")
	}
	if _, err := g.store.Take(ctx, key); err != nil {
		if errors.Is(err, ErrNotFound) {
			return worst("bad_token") // used by a concurrent request
		}
		return worst("unavailable")
	}
	age := g.now().Sub(pt.Issued)
	scorer := g.cfg.Scorer
	if scorer == nil {
		scorer = DefaultScorer
	}
	score, reasons := scorer(e, age)
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	return Verdict{Score: score, Reasons: reasons, TokenAge: age}
}

// passes reports whether a WhenSuspected route lets this request through without asking, and records it.
// A request that cannot be recorded does not pass.
func (g *Gate) passes(ctx context.Context, r *http.Request, route Route, id Identity) (Verdict, bool) {
	// Every configured source is asked, and the worst answer stands: any one of them flagging the request is
	// enough to ask a person.
	var v Verdict
	if !g.cfg.NoBuiltinEvidence {
		v = g.judge(ctx, r, id.Subject)
	} else if len(g.cfg.RiskSources) == 0 {
		v = Verdict{Score: 100, Reasons: []string{"no_score_source"}}
	}
	if declaredAgent(r) {
		v.Score = 100
		v.Reasons = append(v.Reasons, "declared_agent")
	}
	for _, src := range g.cfg.RiskSources {
		score, reasons, err := src.Score(ctx, r, id.Subject)
		if err != nil || score > 100 {
			score, reasons = 100, []string{"unavailable"}
		}
		if score < 0 {
			score = 0
		}
		for _, why := range reasons {
			v.Reasons = append(v.Reasons, src.Name()+":"+cleanText(why, 60))
		}
		if score > v.Score {
			v.Score = score
		}
	}
	threshold := route.Threshold
	if threshold <= 0 || threshold > 100 {
		threshold = DefaultThreshold
	}
	if v.Score >= threshold {
		return v, false
	}
	ev := audit.Event{Time: g.now().UTC(), Event: audit.Passed, Subject: id.Subject, Method: r.Method, Host: r.Host,
		Path: r.URL.EscapedPath(), Score: &v.Score, Reason: joinReasons(v.Reasons)}
	if err := g.audit.Emit(ctx, ev); err != nil {
		return v, false
	}
	return v, true
}

func joinReasons(rs []string) string {
	out := ""
	for i, r := range rs {
		if i > 0 {
			out += ","
		}
		out += r
	}
	return out
}

func (g *Gate) apiEvidenceToken(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" || !g.sameOrigin(r) {
		g.denial(refuse(http.StatusForbidden, "bad_origin", "this endpoint is called by the site's own pages only")).Write(w)
		return
	}
	id, err := g.cfg.Identity(r)
	if err != nil || id.Subject == "" {
		g.denial(refuse(http.StatusForbidden, "no_identity", "sign in first")).Write(w)
		return
	}
	if !g.tokenLimiter.allow(id.Subject) {
		g.denial(refuse(http.StatusTooManyRequests, "rate_limited", "too many requests; wait a minute")).Write(w)
		return
	}
	tok, err := g.issuePageToken(r.Context(), id.Subject)
	if err != nil {
		g.denial(refuse(http.StatusServiceUnavailable, "unavailable", "the approval store is not available")).Write(w)
		return
	}
	writeJSON(w, map[string]any{"token": tok})
}

// agentNames are user-agent tokens that AI services publish for their own fetchers.
var agentNames = []string{"claudebot", "claude-user", "claude-searchbot", "gptbot", "chatgpt-user", "oai-searchbot",
	"perplexitybot", "perplexity-user"}

// declaredAgent reports a request that says of itself that an AI agent sent it: a published agent name in the
// user-agent, or a Signature-Agent header (Web Bot Auth). Neither is checked, because believing them can only
// make the gate ask. Their absence says nothing: both are trivially left out.
func declaredAgent(r *http.Request) bool {
	if len(r.Header.Values("Signature-Agent")) > 0 {
		return true
	}
	ua := strings.ToLower(r.UserAgent())
	for _, name := range agentNames {
		if strings.Contains(ua, name) {
			return true
		}
	}
	return false
}
