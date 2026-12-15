// Package hcaptcha is a gate.RiskSource backed by hCaptcha: the page runs the hCaptcha widget and sends its token
// in the Wetsign-Captcha header, and the gate asks hCaptcha's siteverify API about it.
//
// Experimental: tested against an in-process fake of the siteverify API only, never against the real service.
//
// On plans that return a score (Enterprise), hCaptcha's score is a risk score: 0.0 is no risk and 1.0 a
// confirmed threat, the opposite of reCAPTCHA. The source answers round(score * 100). Without a score it is pass
// or fail: 0 when the token passed every check, 100 otherwise. A token is refused (100, with a short reason) when
// it is missing, hCaptcha says success false, it was solved on a hostname not in the allow-list (hCaptcha may
// report "not-provided" under heavy load, which is refused too), it is older than MaxAge, or hCaptcha cannot be
// reached or answers something unreadable. The end user's IP address is not sent. A pass says "probably not a
// bot"; it is not proof either way.
package hcaptcha

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/score/internal/siteverify"
)

// Endpoint is hCaptcha's siteverify API.
const Endpoint = "https://api.hcaptcha.com/siteverify"

// Config configures the source.
type Config struct {
	// Secret is the account's secret key. Required. It is never logged or returned.
	Secret string
	// SiteKey, when set, is sent to hCaptcha, which then refuses a token solved for another site key.
	SiteKey string
	// Hostnames are the sites the token may come from. Required.
	Hostnames []string
	// Action, when set, must equal the action hCaptcha reports.
	Action string
	// MaxAge is how long ago the challenge may have been solved. Default 2 minutes.
	MaxAge time.Duration
	// Timeout bounds each call to hCaptcha. Default 5 seconds.
	Timeout time.Duration
	// Endpoint overrides the siteverify URL. For tests.
	Endpoint   string
	HTTPClient *http.Client
	// Now is the clock. For tests.
	Now func() time.Time
}

// Source is the hCaptcha score source.
type Source struct{ v *siteverify.Verifier }

var _ gate.RiskSource = (*Source)(nil)

// New checks the configuration. It does not contact hCaptcha.
func New(cfg Config) (*Source, error) {
	if cfg.Endpoint == "" {
		cfg.Endpoint = Endpoint
	}
	var extra url.Values
	if cfg.SiteKey != "" {
		extra = url.Values{"sitekey": {cfg.SiteKey}}
	}
	v, err := siteverify.New(siteverify.Config{Endpoint: cfg.Endpoint, Secret: cfg.Secret, Extra: extra, Hostnames: cfg.Hostnames,
		Action: cfg.Action, MaxAge: cfg.MaxAge, Timeout: cfg.Timeout, HTTPClient: cfg.HTTPClient, Now: cfg.Now})
	if err != nil {
		return nil, errors.New("wetsign hcaptcha: " + err.Error())
	}
	return &Source{v: v}, nil
}

func (s *Source) Name() string { return "hcaptcha" }

// Score asks hCaptcha about the request's token. It never returns an error: every failure is a score of 100 with
// its reason.
func (s *Source) Score(ctx context.Context, r *http.Request, _ string) (int, []string, error) {
	rep, why := s.v.Verify(ctx, r)
	if why != "" {
		return 100, []string{why}, nil
	}
	if rep.Score == nil {
		return 0, nil, nil
	}
	return int(math.Round(*rep.Score * 100)), nil, nil
}
