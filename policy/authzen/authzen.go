// Package authzen asks a policy decision point that speaks the OpenID AuthZEN Authorization API 1.0 whether a
// gated action may go ahead. It implements gate.Policy.
//
// It is optional. Like every policy in wetsign it can only raise the approval tier a route demands or deny the
// action; it can never lower a tier or allow what the gate refuses. Every failure refuses: a timeout, an HTTP
// error, a redirect, a body that is not JSON, a missing or non-boolean decision, an out-of-range tier and a
// context.wetsign object with a key this package does not know.
//
// The exchange is two asks. Before the challenge the gate sends phase "challenge"; the decision point answers true
// (the route's tier stands), false (deny) or false with context.wetsign.required_tier (obtain an approval at that
// tier first). Just before release the gate asks again with phase "release" and the approval evidence; only true
// lets the action run, and false there is a deny whatever the context says. The schema is published in
// docs/policy/authzen-context.md.
//
// Experimental. Allow and deny have been tested against a real AuthZEN decision point (Cerbos 0.58.0, which
// answers with a bare boolean). The raise (false with context.wetsign.required_tier) has been tested against an
// in-process fake only: no decision point tested so far can put that object in its response by itself.
package authzen

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/policy/internal/pdp"
)

// EvaluationPath is the AuthZEN access evaluation endpoint, appended to Config.URL.
const EvaluationPath = "/access/v1/evaluation"

// ContextVersion is the version of the context.wetsign schema this package sends and reads.
const ContextVersion = "1"

// Config configures a Policy.
type Config struct {
	// URL is the decision point's base URL. The adapter posts to URL + "/access/v1/evaluation". https is required
	// unless the host is localhost or a loopback address.
	URL string
	// Token is an optional bearer token.
	Token string
	// TokenFile names a file holding the bearer token. It is read on every call, so a rotated token is picked up.
	// Set Token or TokenFile, not both.
	TokenFile string
	// Timeout bounds one evaluation. Default 2 seconds.
	Timeout time.Duration
	// HTTPClient is used for the calls (a copy of it: redirects are never followed). Default: a plain client.
	HTTPClient *http.Client
	// ResourceType is the resource's type in every request. Default "wetsign_action".
	ResourceType string
}

// Policy is a gate.Policy backed by an AuthZEN decision point.
type Policy struct {
	c            *pdp.Client
	resourceType string
}

var _ gate.Policy = (*Policy)(nil)

// New checks the configuration and returns the policy. It makes no call.
func New(cfg Config) (*Policy, error) {
	c, err := pdp.New(pdp.Options{Base: cfg.URL, Path: EvaluationPath, Token: cfg.Token, TokenFile: cfg.TokenFile,
		Timeout: cfg.Timeout, HTTPClient: cfg.HTTPClient})
	if err != nil {
		return nil, err
	}
	rt := cfg.ResourceType
	if rt == "" {
		rt = "wetsign_action"
	}
	return &Policy{c: c, resourceType: rt}, nil
}

// Request is the evaluation request body.
type request struct {
	Subject  entity         `json:"subject"`
	Action   actionEntity   `json:"action"`
	Resource entity         `json:"resource"`
	Context  requestContext `json:"context"`
}

type entity struct {
	Type       string `json:"type"`
	ID         string `json:"id"`
	Properties any    `json:"properties,omitempty"`
}

type actionEntity struct {
	Name       string           `json:"name"`
	Properties actionProperties `json:"properties"`
}

type actionProperties struct {
	Risk string `json:"risk"`
}

type resourceProperties struct {
	Host         string            `json:"host"`
	Path         string            `json:"path"`
	Query        string            `json:"query"`
	ContentType  string            `json:"content_type"`
	ActionDigest string            `json:"action_digest"`
	Message      string            `json:"message"`
	Fields       map[string]string `json:"fields"`
}

type requestContext struct {
	Wetsign wetsignRequest `json:"wetsign"`
}

type wetsignRequest struct {
	Version                    string        `json:"version"`
	Phase                      string        `json:"phase"`
	BaselineTier               int           `json:"baseline_tier"`
	BaselineVerifiedSeparation bool          `json:"baseline_verified_separation"`
	Approval                   *pdp.Approval `json:"approval,omitempty"`
}

// hint is context.wetsign in a response. Unknown keys are refused.
type hint struct {
	RequiredTier       *int    `json:"required_tier"`
	VerifiedSeparation *bool   `json:"verified_separation"`
	Reason             *string `json:"reason"`
}

func (p *Policy) body(in gate.PolicyInput) (request, error) {
	a := in.Action
	fields, err := pdp.Fields(a.Summary.Fields)
	if err != nil {
		return request{}, err
	}
	return request{
		Subject: entity{Type: "user", ID: a.Subject},
		Action:  actionEntity{Name: strings.ToLower(a.Method), Properties: actionProperties{Risk: a.Summary.Risk}},
		Resource: entity{Type: p.resourceType, ID: a.Host + a.Path, Properties: resourceProperties{
			Host: a.Host, Path: a.Path, Query: a.Query, ContentType: a.ContentType,
			ActionDigest: base64.RawURLEncoding.EncodeToString(in.ActionDigest), Message: a.Summary.Message, Fields: fields,
		}},
		Context: requestContext{Wetsign: wetsignRequest{
			Version: ContextVersion, Phase: pdp.Phase(in), BaselineTier: int(in.Baseline.Tier),
			BaselineVerifiedSeparation: in.Baseline.VerifiedSeparation, Approval: pdp.ApprovalOf(in.Approval),
		}},
	}, nil
}

// Evaluate asks the decision point. An error is a refusal.
func (p *Policy) Evaluate(ctx context.Context, in gate.PolicyInput) (gate.PolicyDecision, error) {
	body, err := p.body(in)
	if err != nil {
		return gate.PolicyDecision{}, err
	}
	rid, err := pdp.RequestID()
	if err != nil {
		return gate.PolicyDecision{}, errors.New("policy: no randomness for a request ID")
	}
	raw, hdr, err := p.c.Post(ctx, "", rid, body)
	if err != nil {
		return gate.PolicyDecision{}, err
	}
	return decide(raw, hdr, rid, in.Approval != nil)
}

func decide(raw []byte, hdr http.Header, rid string, release bool) (gate.PolicyDecision, error) {
	var resp struct {
		Decision json.RawMessage `json:"decision"`
		Context  json.RawMessage `json:"context"`
	}
	if err := pdp.Strict(raw, &resp); err != nil {
		return gate.PolicyDecision{}, errors.New("policy: the decision is not an AuthZEN evaluation response")
	}
	allow, ok := pdp.Bool(resp.Decision)
	if !ok {
		return gate.PolicyDecision{}, errors.New("policy: the decision has no boolean \"decision\"")
	}
	ref := ""
	if v := hdr.Get("X-Request-ID"); v != "" {
		ref = pdp.Text(v, 128)
	}
	var h *hint
	if len(resp.Context) > 0 && string(resp.Context) != "null" {
		if !pdp.IsObject(resp.Context) {
			return gate.PolicyDecision{}, errors.New("policy: the decision's context is not an object")
		}
		var c map[string]json.RawMessage
		if err := json.Unmarshal(resp.Context, &c); err != nil {
			return gate.PolicyDecision{}, errors.New("policy: the decision's context is unreadable")
		}
		if ref == "" {
			var id string
			if json.Unmarshal(c["id"], &id) == nil {
				ref = pdp.Text(id, 128)
			}
		}
		if w, ok := c["wetsign"]; ok {
			if !pdp.IsObject(w) {
				return gate.PolicyDecision{}, errors.New("policy: context.wetsign is not an object")
			}
			h = &hint{}
			if err := pdp.Strict(w, h); err != nil {
				return gate.PolicyDecision{}, errors.New("policy: context.wetsign is not understood: " + err.Error())
			}
		}
	}
	if ref == "" {
		ref = rid
	}
	dec := gate.PolicyDecision{Ref: ref}
	var req gate.Requirement
	raise := false
	if h != nil {
		if h.Reason != nil {
			dec.Reason = pdp.Text(*h.Reason, 200)
		}
		if h.RequiredTier != nil {
			t, err := pdp.Tier(*h.RequiredTier)
			if err != nil {
				return gate.PolicyDecision{}, err
			}
			req.Tier, raise = t, true
		}
		if h.VerifiedSeparation != nil && *h.VerifiedSeparation {
			req.VerifiedSeparation, raise = true, true
		}
	}
	switch {
	case allow && raise:
		// The published loop raises with false. A true that demands more is not part of it.
		return gate.PolicyDecision{}, errors.New("policy: a true decision carries a tier requirement; raise with false")
	case allow:
		return dec, nil
	case release || !raise:
		dec.Deny = true
		return dec, nil
	default:
		dec.Require = req
		return dec, nil
	}
}
