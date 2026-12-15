// Package recaptcha is a gate.RiskSource backed by Google reCAPTCHA v3: the page runs reCAPTCHA and sends its
// token in the Wetsign-Captcha header, and the gate asks Google's siteverify API what it made of it.
//
// Experimental: tested against an in-process fake of the siteverify API only, never against the real service.
//
// reCAPTCHA's score runs from 0.0 (very likely a bot) to 1.0 (very likely a person); the source answers
// round((1 - score) * 100), so 0.9 becomes 10 and 0.3 becomes 70. Anything else is 100 with a short reason: no
// token, success false, a hostname not in the allow-list, another action, a challenge older than MaxAge, a
// missing score, or a provider that cannot be reached or answers something unreadable. The end user's IP address
// is not sent. A score says "probably a bot"; it is not proof either way.
package recaptcha

import (
	"context"
	"errors"
	"math"
	"net/http"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/score/internal/siteverify"
)

// Endpoint is Google's siteverify API.
const Endpoint = "https://www.google.com/recaptcha/api/siteverify"

// Config configures the source.
type Config struct {
	// Secret is the site's secret key. Required. It is never logged or returned.
	Secret string
	// Hostnames are the sites the token may come from. Required.
	Hostnames []string
	// Action, when set, must equal the action the page passed to grecaptcha.execute. Recommended.
	Action string
	// MaxAge is how long ago the challenge may have been solved. Default 2 minutes.
	MaxAge time.Duration
	// Timeout bounds each call to Google. Default 5 seconds.
	Timeout time.Duration
	// Endpoint overrides the siteverify URL. For tests.
	Endpoint   string
	HTTPClient *http.Client
	// Now is the clock. For tests.
	Now func() time.Time
}

// Source is the reCAPTCHA v3 score source.
type Source struct{ v *siteverify.Verifier }

var _ gate.RiskSource = (*Source)(nil)

// New checks the configuration. It does not contact Google.
func New(cfg Config) (*Source, error) {
	if cfg.Endpoint == "" {
		cfg.Endpoint = Endpoint
	}
	v, err := siteverify.New(siteverify.Config{Endpoint: cfg.Endpoint, Secret: cfg.Secret, Hostnames: cfg.Hostnames,
		Action: cfg.Action, MaxAge: cfg.MaxAge, Timeout: cfg.Timeout, HTTPClient: cfg.HTTPClient, Now: cfg.Now})
	if err != nil {
		return nil, errors.New("wetsign recaptcha: " + err.Error())
	}
	return &Source{v: v}, nil
}

func (s *Source) Name() string { return "recaptcha" }

// Score asks Google about the request's token. It never returns an error: every failure is a score of 100 with
// its reason.
func (s *Source) Score(ctx context.Context, r *http.Request, _ string) (int, []string, error) {
	rep, why := s.v.Verify(ctx, r)
	if why != "" {
		return 100, []string{why}, nil
	}
	if rep.Score == nil {
		return 100, []string{siteverify.BadScore}, nil
	}
	return int(math.Round((1 - *rep.Score) * 100)), nil, nil
}
