// Package turnstile is a gate.RiskSource backed by Cloudflare Turnstile: the page runs the Turnstile widget and
// sends its token in the Wetsign-Captcha header, and the gate asks Cloudflare's siteverify API about it.
//
// Experimental: tested against an in-process fake of the siteverify API only, never against the real service.
//
// Turnstile gives no score, only pass or fail: a token Cloudflare accepts, solved on an allowed hostname, for the
// expected action, no older than MaxAge, is 0; everything else is 100 with a short reason. The end user's IP
// address is not sent. A pass says "probably not a bot"; it is not proof either way.
package turnstile

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/score/internal/siteverify"
)

// Endpoint is Cloudflare's siteverify API.
const Endpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

// Config configures the source.
type Config struct {
	// Secret is the widget's secret key. Required. It is never logged or returned.
	Secret string
	// Hostnames are the sites the token may come from. Required.
	Hostnames []string
	// Action, when set, must equal the widget's data-action.
	Action string
	// MaxAge is how long ago the challenge may have been solved. Default 2 minutes (Cloudflare accepts 5).
	MaxAge time.Duration
	// Timeout bounds each call to Cloudflare. Default 5 seconds.
	Timeout time.Duration
	// Endpoint overrides the siteverify URL. For tests.
	Endpoint   string
	HTTPClient *http.Client
	// Now is the clock. For tests.
	Now func() time.Time
}

// Source is the Turnstile score source.
type Source struct{ v *siteverify.Verifier }

var _ gate.RiskSource = (*Source)(nil)

// New checks the configuration. It does not contact Cloudflare.
func New(cfg Config) (*Source, error) {
	if cfg.Endpoint == "" {
		cfg.Endpoint = Endpoint
	}
	v, err := siteverify.New(siteverify.Config{Endpoint: cfg.Endpoint, Secret: cfg.Secret, Hostnames: cfg.Hostnames,
		Action: cfg.Action, MaxAge: cfg.MaxAge, Timeout: cfg.Timeout, HTTPClient: cfg.HTTPClient, Now: cfg.Now})
	if err != nil {
		return nil, errors.New("wetsign turnstile: " + err.Error())
	}
	return &Source{v: v}, nil
}

func (s *Source) Name() string { return "turnstile" }

// Score asks Cloudflare about the request's token: 0 when it passed, 100 with a reason when it did not. It never
// returns an error.
func (s *Source) Score(ctx context.Context, r *http.Request, _ string) (int, []string, error) {
	if _, why := s.v.Verify(ctx, r); why != "" {
		return 100, []string{why}, nil
	}
	return 0, nil, nil
}
