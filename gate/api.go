package gate

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/receipt"
)

// ContractVersion is the version of the wire contract in docs/spec this gate speaks.
const ContractVersion = "1"

// Problem types of the wire contract.
const (
	ProblemApprovalRequired = "urn:wetsign:problem:approval-required"
	ProblemRefused          = "urn:wetsign:problem:refused"
)

//go:embed assets/wetsign.js
var assets embed.FS

// Denial is a response the gate wants sent in place of running the action.
type Denial struct {
	Status int
	Header http.Header
	Body   []byte
}

// Write sends the denial.
func (d *Denial) Write(w http.ResponseWriter) {
	for k, v := range d.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(d.Status)
	_, _ = w.Write(d.Body)
}

// Release is the stored action the gate lets through, with its receipt. Callers execute this and never the
// request that carried the retry token.
type Release struct {
	Method          string
	Host            string
	Path            string // escaped path
	Query           string // raw query
	ContentType     string
	ContentEncoding string
	// Headers are the bound request headers, from the stored action.
	Headers []Field
	// Body is the stored body. It is nil in authorizer mode, where the proxy forwards the bytes itself and the
	// gate has only compared digests.
	Body []byte
	// Receipt is the compact signed receipt; Claims is its payload. Both are empty when Passed is true.
	Receipt string
	Claims  receipt.Receipt
	// Passed is true when the route asks only for requests that look automated and this one did not: nobody was
	// asked, there is no receipt, and the values above are the request's own.
	Passed bool
	// Score and Reasons are the server's reading of the request's evidence, when the route looked at it.
	Score   int
	Reasons []string
}

type problem struct {
	Type    string         `json:"type"`
	Title   string         `json:"title"`
	Status  int            `json:"status"`
	Detail  string         `json:"detail,omitempty"`
	Wetsign map[string]any `json:"wetsign"`
}

func baseHeader() http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/problem+json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	return h
}

func (g *Gate) denial(err error) *Denial {
	var rf *refusal
	if !errors.As(err, &rf) {
		rf = refuse(http.StatusServiceUnavailable, "unavailable", "the gate could not decide; refused")
	}
	body, _ := json.Marshal(problem{Type: ProblemRefused, Title: "Refused", Status: rf.Status, Detail: rf.Detail,
		Wetsign: map[string]any{"version": ContractVersion, "code": rf.Code}})
	return &Denial{Status: rf.Status, Header: baseHeader(), Body: body}
}

type approverView struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	Tier   Tier   `json:"tier"`
	Usable bool   `json:"usable"`
}

type approvalView struct {
	ID           string         `json:"id"`
	State        string         `json:"state"`
	Challenge    string         `json:"challenge"`
	ActionDigest string         `json:"action_digest"`
	Required     Requirement    `json:"required"`
	Summary      Summary        `json:"summary"`
	ExpiresAt    int64          `json:"expires_at"`
	Approvers    []approverView `json:"approvers"`
	RetryToken   string         `json:"retry_token,omitempty"`
}

func (g *Gate) view(ctx context.Context, a *approval) approvalView {
	v := approvalView{
		ID: a.ID, State: a.State, Challenge: b64.EncodeToString(a.Challenge), ActionDigest: b64.EncodeToString(a.ActionDigest),
		Required: a.Required, Summary: a.Action.Summary, ExpiresAt: a.ExpiresAt.Unix(), Approvers: []approverView{},
	}
	if a.State == statePending && !g.now().Before(a.ExpiresAt) {
		v.State = "expired"
	}
	for _, id := range g.order {
		limit := g.max(id)
		if !limit.Satisfies(a.Required) {
			continue // never offered: it cannot reach the tier
		}
		info := g.approvers[id].Info()
		usable, err := g.approvers[id].Usable(ctx, a.Action.Subject)
		v.Approvers = append(v.Approvers, approverView{ID: id, Kind: info.Kind, Label: info.Label, Tier: limit.Tier, Usable: usable && err == nil})
	}
	return v
}

// challengeDenial is the 401 of the wire contract: RFC 9470's shape, with the gate's own fields as an extension
// parameter and a problem body. 401 and not 403, because some proxies pass WWW-Authenticate through only on 401.
func (g *Gate) challengeDenial(ctx context.Context, a *approval) *Denial {
	h := baseHeader()
	h.Set("WWW-Authenticate", fmt.Sprintf(
		`Bearer error="insufficient_user_authentication", error_description="A fresh human approval bound to this action is required", acr_values="urn:wetsign:tier:%d", max_age=0, wetsign_approval="%s"`,
		a.Required.Tier, a.ID))
	body, _ := json.Marshal(problem{
		Type: ProblemApprovalRequired, Title: "Approval required", Status: http.StatusUnauthorized,
		Detail: "This action needs a fresh approval by a person. Approve it, then send the same request again with the " + HeaderApproval + " header.",
		Wetsign: map[string]any{"version": ContractVersion, "code": "approval_required", "endpoint": g.cfg.Prefix,
			"retry_header": HeaderApproval, "approval": g.view(ctx, a)},
	})
	return &Denial{Status: http.StatusUnauthorized, Header: h, Body: body}
}

// Check runs the gate for one request whose body has been read in full. Exactly one of the results is non-nil:
// a Release to execute, or a Denial to send (the challenge on a first attempt, a refusal otherwise).
func (g *Gate) Check(r *http.Request, route Route, body []byte) (*Release, *Denial) {
	ctx := r.Context()
	id, err := g.cfg.Identity(r)
	if err != nil || id.Subject == "" {
		return nil, g.denial(refuse(http.StatusForbidden, "no_identity", "sign in first; the gate cannot tell who is asking"))
	}
	if int64(len(body)) > g.cfg.MaxBody {
		return nil, g.denial(refuse(http.StatusRequestEntityTooLarge, "too_large", "the request body is larger than the gate accepts"))
	}
	tokens := r.Header.Values(HeaderApproval)
	if len(tokens) == 0 {
		// On an ask-when-suspected route, the score that made the gate ask is kept with the approval, for the
		// audit stream and the application. It is never sent to the page.
		var asked *Verdict
		if route.When == WhenSuspected {
			if !route.valid() {
				return nil, g.denial(refuse(http.StatusForbidden, "misconfigured", "this route has no valid approval requirement"))
			}
			v, ok := g.passes(ctx, r, route, id)
			asked = &v
			if ok {
				return &Release{
					Method: strings.ToUpper(r.Method), Host: strings.ToLower(r.Host), Path: r.URL.EscapedPath(), Query: r.URL.RawQuery,
					ContentType: r.Header.Get("Content-Type"), ContentEncoding: r.Header.Get("Content-Encoding"), Body: body,
					Passed: true, Score: v.Score, Reasons: v.Reasons,
				}, nil
			}
		}
		a, err := g.challenge(ctx, r, route, id, body, g.cfg.Mode != ModeAuthorizer, asked)
		if err != nil {
			return nil, g.denial(err)
		}
		return nil, g.challengeDenial(ctx, a)
	}
	if len(tokens) != 1 {
		return nil, g.denial(refuse(http.StatusForbidden, "invalid_approval", "exactly one approval token is expected"))
	}
	rel, err := g.redeem(ctx, tokens[0], r, route, id, body)
	if err != nil {
		return nil, g.denial(err)
	}
	a := rel.approval
	out := &Release{
		Method: a.Action.Method, Host: a.Action.Host, Path: a.Action.Path, Query: a.Action.Query,
		ContentType: a.Action.ContentType, ContentEncoding: a.Action.ContentEncoding, Body: a.Body, Headers: a.Action.Headers,
		Receipt: rel.receipt, Claims: rel.claims,
	}
	if a.Asked != nil {
		out.Score, out.Reasons = a.Asked.Score, a.Asked.Reasons
	}
	return out, nil
}

// ReadBody reads a request body up to the gate's limit. Over the limit it returns a Denial; the request is never
// passed on ungated.
func (g *Gate) ReadBody(w http.ResponseWriter, r *http.Request) ([]byte, *Denial) {
	if r.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, g.cfg.MaxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, g.denial(refuse(http.StatusRequestEntityTooLarge, "too_large", "the request body is larger than the gate accepts"))
		}
		return nil, g.denial(refuse(http.StatusBadRequest, "unreadable_action", "the request body could not be read"))
	}
	return body, nil
}

type ctxKey int

const releaseKey ctxKey = 1

// Released returns the release a handler is running under, or nil when the handler was not reached through the
// gate. A handler that must never run ungated can check it.
func Released(ctx context.Context) *Release {
	rel, _ := ctx.Value(releaseKey).(*Release)
	return rel
}

// Guard is the Go middleware, the strongest deployment mode: the handler it wraps runs only with the stored
// action, rebuilt from the gate's own copy.
func (g *Gate) Guard(route Route) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// An authorizer-mode gate keeps no body, so it has no stored copy to hand a handler.
			if g.cfg.Mode == ModeAuthorizer {
				g.denial(refuse(http.StatusForbidden, "misconfigured", "this gate is built for authorizer mode and cannot run a handler")).Write(w)
				return
			}
			body, den := g.ReadBody(w, r)
			if den != nil {
				den.Write(w)
				return
			}
			rel, den := g.Check(r, route, body)
			if den != nil {
				den.Write(w)
				return
			}
			next.ServeHTTP(w, rel.Request(r))
		})
	}
}

// Request rebuilds the stored action as a request, taking from the retry only what the action does not cover
// (the session's cookies and other headers). The handler sees the stored method, target, content headers and body.
func (rel *Release) Request(retry *http.Request) *http.Request {
	out := retry.Clone(context.WithValue(retry.Context(), releaseKey, rel))
	out.Method = rel.Method
	out.Host = rel.Host
	u := *retry.URL
	u.RawPath = rel.Path
	if p, err := url.PathUnescape(rel.Path); err == nil {
		u.Path = p
	}
	u.RawQuery = rel.Query
	out.URL = &u
	out.RequestURI = ""
	out.Header.Del(HeaderApproval)
	StripOverrides(out.Header)
	for _, h := range rel.Headers {
		setOrDel(out.Header, h.Label, h.Value)
	}
	setOrDel(out.Header, "Content-Type", rel.ContentType)
	setOrDel(out.Header, "Content-Encoding", rel.ContentEncoding)
	out.Header.Del(HeaderReceipt)
	out.Header.Del(HeaderEvidence)
	out.Header.Del(HeaderCaptcha)
	if rel.Receipt != "" {
		out.Header.Set(HeaderReceipt, rel.Receipt)
	}
	out.Body = io.NopCloser(bytes.NewReader(rel.Body))
	out.ContentLength = int64(len(rel.Body))
	out.TransferEncoding = nil
	out.Trailer = nil
	out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(rel.Body)), nil }
	out.Form, out.PostForm, out.MultipartForm = nil, nil, nil
	return out
}

// overrides are headers with which a client asks the application to treat a request as another method or
// another URL. They are removed from everything the gate passes on, under any spelling: CGI, WSGI, Rack and PHP
// read X_HTTP_METHOD_OVERRIDE as the same header as X-HTTP-Method-Override.
var overrides = map[string]bool{
	"x-http-method-override": true, "x-http-method": true, "x-method-override": true,
	"x-original-url": true, "x-rewrite-url": true, "x-original-uri": true, "x-forwarded-uri": true, "x-forwarded-method": true,
}

// StripOverrides removes method- and URL-override headers, and any header whose name contains an underscore
// (which servers fold onto the dashed name).
func StripOverrides(h http.Header) {
	for name := range h {
		l := strings.ToLower(name)
		if strings.Contains(l, "_") || overrides[l] {
			delete(h, name)
		}
	}
}

func setOrDel(h http.Header, k, v string) {
	if v == "" {
		h.Del(k)
		return
	}
	h.Set(k, v)
}

// ---- the gate's own endpoints ----

func (g *Gate) routes() {
	p := g.cfg.Prefix
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+p+"wetsign.js", g.serveScript)
	mux.HandleFunc("GET "+p+"keys", g.serveKeys)
	mux.HandleFunc("POST "+p+"evidence/token", g.apiEvidenceToken)
	mux.HandleFunc("GET "+p+"approvals/{id}", g.apiStatus)
	mux.HandleFunc("POST "+p+"approvals/{id}/start", g.apiStart)
	mux.HandleFunc("POST "+p+"approvals/{id}/complete", g.apiComplete)
	mux.HandleFunc("DELETE "+p+"approvals/{id}", g.apiCancel)
	for _, id := range g.order {
		if ext, ok := g.approvers[id].(Extension); ok {
			name, h := ext.Mount(host{g})
			if name != "" && h != nil {
				mux.Handle(p+"x/"+name+"/", http.StripPrefix(p+"x/"+name, noStore(h)))
			}
		}
	}
	g.mux = mux
}

func noStore(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

// Handler serves the gate's own endpoints (everything under Config.Prefix).
func (g *Gate) Handler() http.Handler { return g.mux }

// Owns reports whether a request is for the gate's own endpoints.
func (g *Gate) Owns(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, g.cfg.Prefix) }

// Prefix returns the public path of the gate's endpoints.
func (g *Gate) Prefix() string { return g.cfg.Prefix }

// Keys returns the public keys receipts are signed with.
func (g *Gate) Keys(ctx context.Context) ([]receipt.JWK, error) {
	k, err := g.key.Public(ctx)
	if err != nil {
		return nil, err
	}
	keys := []receipt.JWK{k}
	if h := g.cfg.HopKey; h != nil {
		keys = append(keys, receipt.JWK{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(h.Public()), Kid: h.ID, Alg: "EdDSA", Use: "hop"})
	}
	return keys, nil
}

func (g *Gate) serveScript(w http.ResponseWriter, _ *http.Request) {
	b, err := assets.ReadFile("assets/wetsign.js")
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}

func (g *Gate) serveKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := g.Keys(r.Context())
	if err != nil {
		g.denial(refuse(http.StatusServiceUnavailable, "unavailable", "the receipt key is not available")).Write(w)
		return
	}
	writeJSON(w, map[string]any{"keys": keys})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}

// sameOrigin accepts a state-changing call only from the gate's own pages: the Origin header must be present and
// name a configured origin, or, with none configured, the host the request came to.
func (g *Gate) sameOrigin(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return false
	}
	u, err := url.Parse(o)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	if len(g.cfg.Origins) == 0 {
		return strings.EqualFold(u.Host, r.Host)
	}
	for _, allowed := range g.cfg.Origins {
		if strings.EqualFold(strings.TrimRight(allowed, "/"), u.Scheme+"://"+u.Host) {
			return true
		}
	}
	return false
}

// owned loads the approval a request names, only for the subject it belongs to. Anyone else gets the same answer
// as for an approval that does not exist.
func (g *Gate) owned(w http.ResponseWriter, r *http.Request, write bool) (*approval, bool) {
	// A cross-site read cannot see the answer, but it could use up the one issue of the retry token.
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" || (write && !g.sameOrigin(r)) {
		g.denial(refuse(http.StatusForbidden, "bad_origin", "this endpoint is called by the site's own pages only")).Write(w)
		return nil, false
	}
	id, err := g.cfg.Identity(r)
	if err != nil || id.Subject == "" {
		g.denial(refuse(http.StatusForbidden, "no_identity", "sign in first")).Write(w)
		return nil, false
	}
	a, _, err := g.load(r.Context(), r.PathValue("id"))
	if err == nil && a.Action.Subject != id.Subject {
		err = ErrNotFound
	}
	if err != nil {
		g.denial(storeRefusal(err)).Write(w)
		return nil, false
	}
	return a, true
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	return dec.Decode(v) == nil
}

func (g *Gate) apiStatus(w http.ResponseWriter, r *http.Request) {
	a, ok := g.owned(w, r, false)
	if !ok {
		return
	}
	ctx := r.Context()
	if a.State == statePending {
		for approverID := range a.Started {
			st, err := g.settle(ctx, a.ID, approverID, false, func(ap Approver, s *Session) (Outcome, error) { return ap.Poll(ctx, s) })
			if err == nil && st == StatusApproved {
				break
			}
		}
		if cur, _, err := g.load(ctx, a.ID); err == nil {
			a = cur
		}
	}
	v := g.view(ctx, a)
	if a.State == stateApproved && !a.TokenIssued {
		// The retry token goes to the session the action belongs to, once, whoever completed the approval.
		if tok, err := g.issueToken(ctx, a.ID); err == nil {
			v.RetryToken = tok
		}
	}
	writeJSON(w, v)
}

func (g *Gate) apiStart(w http.ResponseWriter, r *http.Request) {
	a, ok := g.owned(w, r, true)
	if !ok {
		return
	}
	var in struct {
		Approver string `json:"approver"`
	}
	if !readJSON(w, r, &in) {
		g.denial(refuse(http.StatusBadRequest, "bad_request", "expected a JSON body naming the approver")).Write(w)
		return
	}
	client, err := g.start(r.Context(), a, in.Approver)
	if err != nil {
		g.denial(err).Write(w)
		return
	}
	writeJSON(w, map[string]any{"approver": in.Approver, "client": client})
}

func (g *Gate) apiComplete(w http.ResponseWriter, r *http.Request) {
	a, ok := g.owned(w, r, true)
	if !ok {
		return
	}
	var in struct {
		Approver string          `json:"approver"`
		Response json.RawMessage `json:"response"`
	}
	if !readJSON(w, r, &in) {
		g.denial(refuse(http.StatusBadRequest, "bad_request", "expected a JSON body with the approver's response")).Write(w)
		return
	}
	ctx := r.Context()
	st, err := g.settle(ctx, a.ID, in.Approver, true, func(ap Approver, s *Session) (Outcome, error) { return ap.Complete(ctx, s, in.Response) })
	if err != nil {
		g.denial(err).Write(w)
		return
	}
	out := map[string]any{"state": string(st)}
	if st == StatusApproved {
		tok, err := g.issueToken(ctx, a.ID)
		if err != nil {
			g.denial(err).Write(w)
			return
		}
		out["retry_token"] = tok
	}
	writeJSON(w, out)
}

func (g *Gate) apiCancel(w http.ResponseWriter, r *http.Request) {
	a, ok := g.owned(w, r, true)
	if !ok {
		return
	}
	ctx := r.Context()
	cur, err := g.update(ctx, a.ID, func(cur *approval) error {
		if cur.State != statePending && cur.State != stateApproved {
			return refuse(http.StatusGone, "not_pending", "this approval is already finished")
		}
		cur.State, cur.Body = stateCancelled, nil
		return nil
	})
	if err != nil {
		g.denial(storeRefusal(err)).Write(w)
		return
	}
	for approverID := range a.Started {
		if ap := g.approvers[approverID]; ap != nil {
			ap.Cancel(ctx, g.session(a, approverID))
		}
	}
	_ = g.audit.Emit(ctx, g.event(audit.Cancelled, cur))
	w.WriteHeader(http.StatusNoContent)
}

// host is the Host handed to extensions.
type host struct{ g *Gate }

func (h host) Identify(r *http.Request) (Identity, error) {
	id, err := h.g.cfg.Identity(r)
	if err == nil && id.Subject == "" {
		err = errors.New("wetsign: no subject")
	}
	return id, err
}
func (h host) SameOrigin(r *http.Request) bool { return h.g.sameOrigin(r) }
func (h host) Prefix() string                  { return h.g.cfg.Prefix }
func (h host) Store() Store                    { return h.g.store }
func (h host) Now() time.Time                  { return h.g.now() }
func (h host) Audit(ctx context.Context, e audit.Event) error {
	if e.Time.IsZero() {
		e.Time = h.g.now().UTC()
	}
	return h.g.audit.Emit(ctx, e)
}

func (h host) Session(ctx context.Context, approvalID, approverID string) (*Session, error) {
	a, _, err := h.g.load(ctx, approvalID)
	if err != nil {
		return nil, err
	}
	if _, ok := a.Started[approverID]; !ok || a.State != statePending || !h.g.now().Before(a.ExpiresAt) {
		return nil, ErrNotFound
	}
	return h.g.session(a, approverID), nil
}

func (h host) Complete(ctx context.Context, approvalID, approverID string, response json.RawMessage) (Status, error) {
	return h.g.settle(ctx, approvalID, approverID, true, func(ap Approver, s *Session) (Outcome, error) { return ap.Complete(ctx, s, response) })
}

// TierURN is the acr-style name of a tier in the challenge.
func TierURN(t Tier) string { return "urn:wetsign:tier:" + strconv.Itoa(int(t)) }
