// Package pdp holds what the policy adapters share: one JSON POST to a decision point, with the endpoint checked,
// an optional bearer token, a deadline, no redirects, a bounded response and strict decoding. Every doubt is an
// error, and an error is a refusal.
package pdp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

// DefaultTimeout bounds one call when the configuration sets none.
const DefaultTimeout = 2 * time.Second

// maxResponse bounds a decision point's answer. A larger body is an error.
const maxResponse = 1 << 20

// Client posts JSON documents to one decision point.
type Client struct {
	endpoint  string
	token     string
	tokenFile string
	timeout   time.Duration
	hc        *http.Client
}

// Options configure a Client.
type Options struct {
	// Base is the decision point's base URL. https is required unless the host is a loopback address or
	// "localhost".
	Base string
	// Path is appended to Base. It must start with a slash.
	Path      string
	Token     string
	TokenFile string
	Timeout   time.Duration
	// HTTPClient is copied; redirects are never followed whatever it says.
	HTTPClient *http.Client
}

// New checks the options and builds a Client.
func New(o Options) (*Client, error) {
	base, err := CheckBase(o.Base)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(o.Path, "/") {
		return nil, errors.New("policy: endpoint path must start with a slash")
	}
	if o.Token != "" && o.TokenFile != "" {
		return nil, errors.New("policy: set Token or TokenFile, not both")
	}
	if strings.ContainsAny(o.Token, "\r\n") {
		return nil, errors.New("policy: Token contains a line break")
	}
	if o.Timeout < 0 {
		return nil, errors.New("policy: Timeout is negative")
	}
	if o.Timeout == 0 {
		o.Timeout = DefaultTimeout
	}
	hc := &http.Client{}
	if o.HTTPClient != nil {
		c := *o.HTTPClient
		hc = &c
	}
	// A redirect could take the request, its token and the action to another host. None is followed: the 3xx
	// answer itself is returned and refused.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{endpoint: base + o.Path, token: o.Token, tokenFile: o.TokenFile, timeout: o.Timeout, hc: hc}, nil
}

// CheckBase validates a decision point's base URL and returns it without a trailing slash.
func CheckBase(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("policy: URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("policy: URL is not a URL")
	}
	if u.User != nil {
		return "", errors.New("policy: URL must not carry credentials; use Token or TokenFile")
	}
	if u.Host == "" || u.Opaque != "" {
		return "", errors.New("policy: URL has no host")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", errors.New("policy: URL must not have a query or a fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !loopback(u.Hostname()) {
			return "", errors.New("policy: URL must use https unless the decision point is on localhost")
		}
	default:
		return "", errors.New("policy: URL must use https")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/"), nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Endpoint is the URL the client posts to.
func (c *Client) Endpoint() string { return c.endpoint }

func (c *Client) bearer() (string, error) {
	if c.tokenFile == "" {
		return c.token, nil
	}
	b, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("policy: cannot read the token file: %w", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", errors.New("policy: the token file is empty")
	}
	if strings.ContainsAny(t, "\r\n") {
		return "", errors.New("policy: the token file holds more than one line")
	}
	return t, nil
}

// RequestID returns a fresh random request identifier.
func RequestID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Post sends body as JSON with the given request ID and returns the response body and headers of a 200 answer.
// Anything else (a transport error, the deadline, another status, a body that is not JSON or is too large) is an
// error. Errors name the status, never the body or the token.
func (c *Client) Post(ctx context.Context, query string, requestID string, body any) ([]byte, http.Header, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, nil, fmt.Errorf("policy: cannot encode the request: %w", err)
	}
	tok, err := c.bearer()
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	target := c.endpoint
	if query != "" {
		target += "?" + query
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, errors.New("policy: cannot build the request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if requestID != "" {
		req.Header.Set("X-Request-ID", requestID)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("policy: decision point did not answer: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))
		return nil, nil, fmt.Errorf("policy: decision point answered HTTP %d", resp.StatusCode)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil ||
		(mt != "application/json" && !strings.HasSuffix(mt, "+json")) {
		return nil, nil, errors.New("policy: decision point answered without a JSON content type")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, nil, fmt.Errorf("policy: reading the decision failed: %w", err)
	}
	if len(b) > maxResponse {
		return nil, nil, errors.New("policy: the decision is too large")
	}
	return b, resp.Header, nil
}

// Strict decodes one JSON value into v, refusing unknown object keys and anything after the value.
func Strict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

// IsObject reports whether raw is a JSON object.
func IsObject(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && t[0] == '{'
}

// Bool reads a JSON boolean literal. A missing value, null or any other type is not a boolean.
func Bool(raw json.RawMessage) (value, ok bool) {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// Text bounds a string from a decision point before it is kept: control characters are dropped and the length is
// limited.
func Text(s string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			continue
		}
		if n >= limit {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// Fields turns a summary's labelled values into an object. Two fields with the same label cannot be told apart
// there, so they are an error.
func Fields(fs []gate.Field) (map[string]string, error) {
	out := make(map[string]string, len(fs))
	for _, f := range fs {
		if _, dup := out[f.Label]; dup {
			return nil, fmt.Errorf("policy: the action summary has two fields labelled %q", f.Label)
		}
		out[f.Label] = f.Value
	}
	return out, nil
}

// Approval is the approval evidence as both adapters send it on the release ask.
type Approval struct {
	Approver   string `json:"approver"`
	Kind       string `json:"kind"`
	Tier       int    `json:"tier"`
	Binding    string `json:"binding"`
	Separation string `json:"separation"`
	Display    string `json:"display"`
	ApprovedAt string `json:"approved_at"`
}

// ApprovalOf returns the evidence to send, or nil before approval.
func ApprovalOf(a *gate.PolicyApproval) *Approval {
	if a == nil {
		return nil
	}
	return &Approval{
		Approver: a.Approver, Kind: a.Kind, Tier: int(a.Grade.Tier),
		Binding: assurance(a.Grade.Binding), Separation: assurance(a.Grade.Separation), Display: assurance(a.Grade.Display),
		ApprovedAt: a.ApprovedAt.UTC().Format(time.RFC3339),
	}
}

func assurance(a gate.Assurance) string {
	if a == "" {
		return string(gate.AssuranceNone)
	}
	return string(a)
}

// Phase names the two asks.
func Phase(in gate.PolicyInput) string {
	if in.Approval == nil {
		return "challenge"
	}
	return "release"
}

// Tier checks a tier a decision point asked for.
func Tier(n int) (gate.Tier, error) {
	t := gate.Tier(n)
	if !t.Valid() {
		return 0, fmt.Errorf("policy: required_tier %d is not a tier (1 to 3)", n)
	}
	return t, nil
}
