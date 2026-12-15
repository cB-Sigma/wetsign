// Package engine is the gate as a local service for libraries in other languages. A library (the Node module,
// for one) starts the wetsign binary next to the application, and its middleware asks the engine about each
// protected request over the loopback interface. The application's own code says who is signed in and how the
// action reads; the engine does everything the gate does in Go: it stores the action, issues the challenge,
// checks the approval, consumes it once and hands back the stored copy.
//
// The engine trusts its caller completely: whoever holds the secret can name any subject. It listens on the
// loopback interface, demands the secret on every call, and is never to be exposed to browsers.
package engine

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

// Headers the library sets on what it forwards to the engine. They are honoured only with the secret.
const (
	HeaderSubject  = "Wetsign-Engine-Subject"
	HeaderAuthTime = "Wetsign-Engine-Auth-Time"
)

// Identity is the gate.IdentityFunc of an engine: it believes the library's headers.
func Identity(r *http.Request) (gate.Identity, error) {
	sub := r.Header.Get(HeaderSubject)
	if sub == "" || len(r.Header.Values(HeaderSubject)) != 1 {
		return gate.Identity{}, errors.New("engine: no subject")
	}
	id := gate.Identity{Subject: sub}
	if n, err := strconv.ParseInt(r.Header.Get(HeaderAuthTime), 10, 64); err == nil && n > 0 {
		id.AuthTime = time.Unix(n, 0)
	}
	return id, nil
}

// Engine serves the local API.
type Engine struct {
	g      *gate.Gate
	secret []byte
	mux    *http.ServeMux
}

// New builds the handler. The gate must use Identity as its identity source and middleware mode, so that it
// keeps the bytes it hands back.
func New(g *gate.Gate, secret string) (*Engine, error) {
	if g == nil || g.Mode() != gate.ModeMiddleware {
		return nil, errors.New("engine: a gate in middleware mode is required")
	}
	if len(secret) < 32 {
		return nil, errors.New("engine: the secret must be at least 32 characters")
	}
	e := &Engine{g: g, secret: []byte(secret), mux: http.NewServeMux()}
	e.mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "prefix": g.Prefix()})
	})
	e.mux.HandleFunc("POST /v1/check", e.check)
	// The gate's own endpoints, which the library forwards browsers' requests to.
	e.mux.Handle(g.Prefix(), g.Handler())
	return e, nil
}

func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(tok), e.secret) != 1 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"the engine's secret is required"}`))
		return
	}
	r.Header.Del("Authorization")
	e.mux.ServeHTTP(w, r)
}

func badRequest(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// CheckRequest is what the library sends for one protected request.
type CheckRequest struct {
	Request struct {
		Method  string              `json:"method"`
		Host    string              `json:"host"`
		Path    string              `json:"path"`  // escaped path
		Query   string              `json:"query"` // raw query, without "?"
		Headers map[string][]string `json:"headers"`
		Body    string              `json:"body"` // base64
	} `json:"request"`
	Identity struct {
		Subject  string `json:"subject"`
		AuthTime int64  `json:"auth_time"`
	} `json:"identity"`
	Route struct {
		Tier               int          `json:"tier"`
		VerifiedSeparation bool         `json:"verified_separation"`
		Message            string       `json:"message"`
		Risk               string       `json:"risk"`
		Fields             []gate.Field `json:"fields"`
		BindHeaders        []string     `json:"bind_headers"`
		// When is "always" (the default) or "suspected": ask only when the request looks automated.
		When      string `json:"when"`
		Threshold int    `json:"threshold"`
	} `json:"route"`
}

// CheckResponse is the engine's answer: release the stored action, or send this response instead.
type CheckResponse struct {
	Decision string    `json:"decision"` // "release" or "deny"
	Release  *Released `json:"release,omitempty"`
	Response *Denied   `json:"response,omitempty"`
}

// Released is the stored action. The library runs the handler with these values, not with what the browser sent.
type Released struct {
	Method          string       `json:"method"`
	Host            string       `json:"host"`
	Path            string       `json:"path"`
	Query           string       `json:"query"`
	ContentType     string       `json:"content_type"`
	ContentEncoding string       `json:"content_encoding"`
	Headers         []gate.Field `json:"headers"`
	Body            string       `json:"body"` // base64
	Receipt         string       `json:"receipt"`
	ReceiptID       string       `json:"receipt_id"`
	// Passed is true when nobody was asked because the request looked ordinary; there is then no receipt.
	Passed  bool     `json:"passed"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons,omitempty"`
}

// Denied is a response to send to the browser as it is: the challenge on a first attempt, a refusal otherwise.
type Denied struct {
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"` // base64
}

func (e *Engine) check(w http.ResponseWriter, r *http.Request) {
	var in CheckRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		badRequest(w, "malformed check request")
		return
	}
	body, err := base64.StdEncoding.DecodeString(in.Request.Body)
	if err != nil {
		badRequest(w, "the body is not base64")
		return
	}
	u, err := url.ParseRequestURI(in.Request.Path)
	if err != nil || u.Host != "" || in.Request.Host == "" || in.Request.Method == "" {
		badRequest(w, "the request cannot be rebuilt")
		return
	}
	u.RawQuery = in.Request.Query
	orig := httptest.NewRequestWithContext(r.Context(), in.Request.Method, "http://"+in.Request.Host+u.RequestURI(), nil)
	orig.Host = in.Request.Host
	for name, vals := range in.Request.Headers {
		for _, v := range vals {
			orig.Header.Add(name, v)
		}
	}
	// Identity comes from the library's own fields and from nowhere in the browser's request.
	orig.Header.Del(HeaderSubject)
	orig.Header.Del(HeaderAuthTime)
	if in.Identity.Subject != "" {
		orig.Header.Set(HeaderSubject, in.Identity.Subject)
		if in.Identity.AuthTime > 0 {
			orig.Header.Set(HeaderAuthTime, strconv.FormatInt(in.Identity.AuthTime, 10))
		}
	}
	sum := gate.Summary{Message: in.Route.Message, Risk: in.Route.Risk, Fields: in.Route.Fields}
	route := gate.Route{
		Require:     gate.Requirement{Tier: gate.Tier(in.Route.Tier), VerifiedSeparation: in.Route.VerifiedSeparation},
		Summarize:   func(*http.Request, []byte) (gate.Summary, error) { return sum, nil },
		BindHeaders: in.Route.BindHeaders,
		When:        in.Route.When,
		Threshold:   in.Route.Threshold,
	}
	rel, den := e.g.Check(orig, route, body)
	if den != nil {
		writeJSON(w, CheckResponse{Decision: "deny", Response: &Denied{Status: den.Status, Headers: den.Header, Body: base64.StdEncoding.EncodeToString(den.Body)}})
		return
	}
	writeJSON(w, CheckResponse{Decision: "release", Release: &Released{
		Method: rel.Method, Host: rel.Host, Path: rel.Path, Query: rel.Query, ContentType: rel.ContentType, ContentEncoding: rel.ContentEncoding,
		Headers: rel.Headers, Body: base64.StdEncoding.EncodeToString(rel.Body), Receipt: rel.Receipt, ReceiptID: rel.Claims.ID,
		Passed: rel.Passed, Score: rel.Score, Reasons: rel.Reasons,
	}})
}
