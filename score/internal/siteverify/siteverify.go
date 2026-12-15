// Package siteverify is what the CAPTCHA score sources share: reCAPTCHA, Turnstile and hCaptcha all answer a
// form POST of secret and response with a JSON verdict of the same shape. It reads the provider's token from the
// request, asks the provider once, and checks the answer. Everything that goes wrong is a short fixed reason
// code, never the token, the secret or the provider's own text.
package siteverify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

// Reason codes. A source answers 100 with exactly one of them when the request cannot be vouched for.
const (
	MissingToken  = "missing_token"  // no token, several, or one too long to be real
	Rejected      = "rejected"       // the provider said success: false
	WrongHostname = "wrong_hostname" // solved on a site not in the allow-list
	WrongAction   = "wrong_action"   // solved for another action
	Stale         = "stale"          // no timestamp, an unreadable one, or older than MaxAge
	Unavailable   = "unavailable"    // network error, timeout, non-200, redirect, oversized or malformed reply
	BadScore      = "bad_score"      // a score that is missing where required, or outside 0.0 to 1.0
)

const (
	// MaxToken is the longest token accepted. Longer is refused without asking the provider.
	MaxToken = 4096
	// maxReply caps how much of the provider's answer is read.
	maxReply = 64 << 10
	// DefaultMaxAge is how old a solved challenge may be. reCAPTCHA tokens are valid for two minutes.
	DefaultMaxAge = 2 * time.Minute
	// DefaultTimeout bounds each call to the provider.
	DefaultTimeout = 5 * time.Second
	// skew is how far in the future a challenge timestamp may be, for clocks that disagree a little.
	skew = 30 * time.Second
)

// Config is what every provider needs.
type Config struct {
	// Endpoint is the siteverify URL. It must be https, except on the loopback interface (for tests).
	Endpoint string
	// Secret is the provider's secret key. It is sent to the provider only, and never logged or returned.
	Secret string
	// Extra is sent in the form beside secret and response (hCaptcha's sitekey). Never the end user's IP.
	Extra url.Values
	// Hostnames are the sites the challenge may have been solved on. Required; compared without case.
	Hostnames []string
	// Action, when set, must equal the action the provider reports.
	Action string
	// MaxAge is how old the solved challenge may be. Default DefaultMaxAge.
	MaxAge time.Duration
	// Timeout bounds each call. Default DefaultTimeout.
	Timeout time.Duration
	// HTTPClient makes the call. Redirects are never followed, whatever it is set to.
	HTTPClient *http.Client
	// Now is the clock. For tests.
	Now func() time.Time
}

// Reply is the part of a siteverify answer the sources read.
type Reply struct {
	Success     bool     `json:"success"`
	Hostname    string   `json:"hostname"`
	Action      string   `json:"action"`
	ChallengeTS string   `json:"challenge_ts"`
	Score       *float64 `json:"score"`
}

// Verifier asks one provider.
type Verifier struct {
	cfg    Config
	client *http.Client
	hosts  map[string]bool
}

// New checks the configuration. It does not contact the provider.
func New(cfg Config) (*Verifier, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("the endpoint is not a URL")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return nil, errors.New("the endpoint must be https")
	}
	if cfg.Secret == "" {
		return nil, errors.New("the secret is required")
	}
	if len(cfg.Hostnames) == 0 {
		return nil, errors.New("at least one hostname is required: a token solved on another site must not count")
	}
	hosts := map[string]bool{}
	for _, h := range cfg.Hostnames {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.ContainsAny(h, "/:@ ") {
			return nil, errors.New("hostnames must be plain host names, such as portal.example")
		}
		hosts[h] = true
	}
	if cfg.MaxAge < 0 || cfg.Timeout < 0 {
		return nil, errors.New("max age and timeout cannot be negative")
	}
	if cfg.MaxAge == 0 {
		cfg.MaxAge = DefaultMaxAge
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	client := &http.Client{Timeout: cfg.Timeout}
	if cfg.HTTPClient != nil {
		c := *cfg.HTTPClient
		client = &c
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Verifier{cfg: cfg, client: client, hosts: hosts}, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Verify reads the token from the request and asks the provider. It returns the reply when every check passed,
// or a reason code when one did not. The token is spent by the provider either way: answers are not cached.
func (v *Verifier) Verify(ctx context.Context, r *http.Request) (Reply, string) {
	vals := r.Header.Values(gate.HeaderCaptcha)
	if len(vals) != 1 || vals[0] == "" || len(vals[0]) > MaxToken {
		return Reply{}, MissingToken
	}
	form := url.Values{}
	for k, vs := range v.cfg.Extra {
		form[k] = vs
	}
	form.Set("secret", v.cfg.Secret)
	form.Set("response", vals[0])

	ctx, cancel := context.WithTimeout(ctx, v.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.cfg.Endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Reply{}, Unavailable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := v.client.Do(req)
	if err != nil {
		return Reply{}, Unavailable
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return Reply{}, Unavailable
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxReply+1))
	if err != nil || len(raw) > maxReply {
		return Reply{}, Unavailable
	}
	var out Reply
	if err := json.Unmarshal(raw, &out); err != nil {
		return Reply{}, Unavailable
	}
	if !out.Success {
		return Reply{}, Rejected
	}
	if !v.hosts[strings.ToLower(out.Hostname)] {
		return Reply{}, WrongHostname
	}
	if v.cfg.Action != "" && out.Action != v.cfg.Action {
		return Reply{}, WrongAction
	}
	ts, ok := parseTime(out.ChallengeTS)
	if !ok {
		return Reply{}, Stale
	}
	now := v.cfg.Now()
	if now.Sub(ts) > v.cfg.MaxAge || ts.Sub(now) > skew {
		return Reply{}, Stale
	}
	if out.Score != nil && (*out.Score < 0 || *out.Score > 1) {
		return Reply{}, BadScore
	}
	return out, ""
}

// parseTime reads the providers' ISO 8601 timestamps: "2026-12-15T10:00:00Z", with or without fractions of a
// second, with "Z", "+00:00" or "+0000".
func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
