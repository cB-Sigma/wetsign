// Package opa asks Open Policy Agent, through its REST Data API, whether a gated action may go ahead. It
// implements gate.Policy and uses only the standard library.
//
// It is optional. Like every policy in wetsign it can only raise the approval tier a route demands or deny the
// action; it can never lower a tier or allow what the gate refuses. Every failure refuses: a timeout, an HTTP
// error, a redirect, a body that is not JSON, an undefined decision document (OPA answers {} for a path no rule
// defines: that is never an allow), a missing or non-boolean allow, an out-of-range tier and a key in the result
// this package does not know.
//
// The gate asks twice, once before the challenge (input.phase "challenge") and once just before release with the
// approval evidence (input.phase "release"). The same policy normally serves both: a raise in the release phase is
// checked against the approval the person gave, and an approval below it is refused. See examples/policy for a
// policy and how to run it.
package opa

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/policy/internal/pdp"
)

// DefaultPath is the decision document queried when Config.Path is empty.
const DefaultPath = "wetsign/decision"

// Config configures a Policy.
type Config struct {
	// URL is OPA's base URL, such as "http://localhost:8181". https is required unless the host is localhost or a
	// loopback address.
	URL string
	// Path is the decision document's path under /v1/data. Default "wetsign/decision" (package wetsign, rule
	// decision).
	Path string
	// Token is an optional bearer token (OPA's --authentication=token).
	Token string
	// TokenFile names a file holding the bearer token. It is read on every call. Set Token or TokenFile, not both.
	TokenFile string
	// Timeout bounds one evaluation. Default 2 seconds.
	Timeout time.Duration
	// HTTPClient is used for the calls (a copy of it: redirects are never followed). Default: a plain client.
	HTTPClient *http.Client
}

// Policy is a gate.Policy backed by OPA.
type Policy struct {
	c *pdp.Client
}

var _ gate.Policy = (*Policy)(nil)

var validPath = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(/[A-Za-z_][A-Za-z0-9_]*)*$`)

// New checks the configuration and returns the policy. It makes no call.
func New(cfg Config) (*Policy, error) {
	path := strings.Trim(cfg.Path, "/")
	if cfg.Path == "" {
		path = DefaultPath
	}
	if !validPath.MatchString(path) {
		return nil, errors.New("policy: Path must be slash-separated rule names, such as wetsign/decision")
	}
	c, err := pdp.New(pdp.Options{Base: cfg.URL, Path: "/v1/data/" + path, Token: cfg.Token, TokenFile: cfg.TokenFile,
		Timeout: cfg.Timeout, HTTPClient: cfg.HTTPClient})
	if err != nil {
		return nil, err
	}
	return &Policy{c: c}, nil
}

type input struct {
	Phase    string        `json:"phase"`
	Subject  string        `json:"subject"`
	Action   action        `json:"action"`
	Baseline baseline      `json:"baseline"`
	Approval *pdp.Approval `json:"approval,omitempty"`
}

type action struct {
	Method      string            `json:"method"`
	Host        string            `json:"host"`
	Path        string            `json:"path"`
	Query       string            `json:"query"`
	ContentType string            `json:"content_type"`
	Risk        string            `json:"risk"`
	Message     string            `json:"message"`
	Fields      map[string]string `json:"fields"`
	Digest      string            `json:"digest"`
}

type baseline struct {
	Tier               int  `json:"tier"`
	VerifiedSeparation bool `json:"verified_separation"`
}

// result is the decision document. Unknown keys are refused.
type result struct {
	Allow              json.RawMessage `json:"allow"`
	RequiredTier       *int            `json:"required_tier"`
	VerifiedSeparation *bool           `json:"verified_separation"`
	Reason             *string         `json:"reason"`
}

// Evaluate queries the decision document. An error is a refusal.
func (p *Policy) Evaluate(ctx context.Context, in gate.PolicyInput) (gate.PolicyDecision, error) {
	a := in.Action
	fields, err := pdp.Fields(a.Summary.Fields)
	if err != nil {
		return gate.PolicyDecision{}, err
	}
	body := struct {
		Input input `json:"input"`
	}{input{
		Phase: pdp.Phase(in), Subject: a.Subject,
		Action: action{Method: a.Method, Host: a.Host, Path: a.Path, Query: a.Query, ContentType: a.ContentType,
			Risk: a.Summary.Risk, Message: a.Summary.Message, Fields: fields,
			Digest: base64.RawURLEncoding.EncodeToString(in.ActionDigest)},
		Baseline: baseline{Tier: int(in.Baseline.Tier), VerifiedSeparation: in.Baseline.VerifiedSeparation},
		Approval: pdp.ApprovalOf(in.Approval),
	}}
	rid, err := pdp.RequestID()
	if err != nil {
		return gate.PolicyDecision{}, errors.New("policy: no randomness for a request ID")
	}
	raw, _, err := p.c.Post(ctx, "provenance=false", rid, body)
	if err != nil {
		return gate.PolicyDecision{}, err
	}
	return decide(raw)
}

func decide(raw []byte) (gate.PolicyDecision, error) {
	// OPA's envelope may carry more than these (metrics, warnings); only the result is held to a strict schema.
	var env struct {
		Result     json.RawMessage `json:"result"`
		DecisionID string          `json:"decision_id"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return gate.PolicyDecision{}, errors.New("policy: OPA's answer is not a Data API response")
	}
	if len(env.Result) == 0 || string(env.Result) == "null" {
		return gate.PolicyDecision{}, errors.New("policy: the decision document is undefined")
	}
	if !pdp.IsObject(env.Result) {
		return gate.PolicyDecision{}, errors.New("policy: the decision document is not an object")
	}
	var r result
	if err := pdp.Strict(env.Result, &r); err != nil {
		return gate.PolicyDecision{}, errors.New("policy: the decision document is not understood: " + err.Error())
	}
	allow, ok := pdp.Bool(r.Allow)
	if !ok {
		return gate.PolicyDecision{}, errors.New("policy: the decision document has no boolean \"allow\"")
	}
	dec := gate.PolicyDecision{Ref: pdp.Text(env.DecisionID, 128)}
	if r.Reason != nil {
		dec.Reason = pdp.Text(*r.Reason, 200)
	}
	if r.RequiredTier != nil {
		t, err := pdp.Tier(*r.RequiredTier)
		if err != nil {
			return gate.PolicyDecision{}, err
		}
		dec.Require.Tier = t
	}
	if r.VerifiedSeparation != nil {
		dec.Require.VerifiedSeparation = *r.VerifiedSeparation
	}
	if !allow {
		return gate.PolicyDecision{Deny: true, Ref: dec.Ref, Reason: dec.Reason}, nil
	}
	return dec, nil
}
