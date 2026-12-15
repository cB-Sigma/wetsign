// Package oidc asks the adopter's OpenID Connect identity provider for a fresh sign-in bound to the gate's
// challenge (a "step-up"). The challenge travels as the nonce, the sign-in is forced with max_age=0 and
// prompt=login, and the returned ID token must echo the nonce, carry an auth_time later than the challenge and,
// when configured, the exact acr the request demanded. Anything missing or unexpected is a refusal.
//
// Its maximum is fixed in code. By default it is tier 1 (friction): an agent driving the desktop browser can start
// and plausibly finish a sign-in, and the token proves neither which authenticator was used nor that anyone saw
// the action. Only when the operator configures ACRValues and sets Pinned, asserting that those values mean a
// hardware key or a phone factor at the identity provider, is the maximum tier 2 with separation asserted. It is
// never tier 3: an identity provider's sign-in page does not show the action. The binding is asserted, not
// verified: the provider echoes the nonce in a token it signs, but the authenticator signed the provider's own
// challenge, not the gate's.
//
// What it cannot prove: that the person who signed in agreed to this action, which authenticator was used (unless
// the operator's promise behind Pinned is true), or that the sign-in happened off the desktop.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/cB-Sigma/wetsign/gate"
)

var b64 = base64.RawURLEncoding

// MaxClockSkew is the most clock skew the adapter tolerates between the gate and the identity provider when it
// compares auth_time and iat with the challenge's creation. A larger setting is refused: every second of skew is a
// second in which an earlier sign-in could be passed off as a fresh one.
const MaxClockSkew = 5 * time.Second

// Config configures one OIDC step-up approver.
type Config struct {
	// ID names the approver. Default "oidc". Its routes are mounted at {prefix}x/oidc-{ID}/.
	ID    string
	Label string
	// Issuer is the identity provider's issuer URL; its discovery document is read at construction.
	Issuer   string
	ClientID string
	// ClientSecret authenticates the client (client_secret_basic). Empty means a public client; PKCE S256 is used
	// either way.
	ClientSecret string
	// RedirectOrigin is the public origin of the gate ("https://portal.example"). The redirect URI registered at
	// the provider is RedirectOrigin + the gate's prefix + "x/oidc-{ID}/callback".
	RedirectOrigin string
	// Scopes requested. Default and minimum: openid.
	Scopes []string
	// ACRValues are requested as acr_values and as an essential claim, and are the exact set accepted in the
	// returned token. Empty means no acr check, and the adapter stays tier 1.
	ACRValues []string
	// ACRClaim names the claim the acr is read from: "acr" (default, a string) or "acrs" (an array, as Microsoft
	// Entra uses for authentication contexts; one configured value must be contained).
	ACRClaim string
	// AcceptAMR, when set, demands that at least one of these values is present in the token's amr.
	AcceptAMR []string
	// SubjectClaim is the claim that must equal the gate's subject. Default "sub".
	SubjectClaim string
	// SubjectMap, when set, replaces SubjectClaim: it maps the verified token's claims to the gate's subject.
	// Numbers in the map are json.Number.
	SubjectMap func(tokenClaims map[string]any) (string, error)
	// Pinned is the operator's assertion that the configured ACRValues mean a hardware key or a phone factor at the
	// identity provider. With ACRValues set, it raises the fixed maximum to tier 2 with separation asserted.
	Pinned bool
	// UsePAR: "auto" (default) uses the pushed authorization request endpoint when discovery advertises one,
	// "required" fails Start when it does not, "off" never uses it.
	UsePAR string
	// ClockSkew tolerated when comparing auth_time and iat. Default 0, at most MaxClockSkew.
	ClockSkew time.Duration
	// HTTPClient for discovery, keys, PAR and the token endpoint. Defaults to a client with Timeout.
	HTTPClient *http.Client
	// Timeout bounds each call to the provider. Default 10 seconds.
	Timeout time.Duration
}

// Approver is the OIDC step-up approver. It implements gate.Approver and gate.Extension.
type Approver struct {
	cfg      Config
	provider *gooidc.Provider
	verifier *gooidc.IDTokenVerifier
	authURL  string
	tokenURL string
	parURL   string
	client   *http.Client
	max      gate.Grade
	mount    string
	host     gate.Host
}

var (
	_ gate.Approver  = (*Approver)(nil)
	_ gate.Extension = (*Approver)(nil)
)

func localHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// checkURL demands https, except for a loopback host (tests, a provider on the same machine).
func checkURL(raw string, originOnly bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%q is not a usable URL", raw)
	}
	loopbackHTTP := u.Scheme == "http" && localHost(u.Hostname())
	if u.Scheme != "https" && !loopbackHTTP {
		return nil, fmt.Errorf("%q must use https", raw)
	}
	if originOnly && u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("%q must be an origin, without a path", raw)
	}
	return u, nil
}

// New reads the provider's discovery document and validates the configuration.
func New(ctx context.Context, cfg Config) (*Approver, error) {
	if cfg.ID == "" {
		cfg.ID = "oidc"
	}
	if strings.ContainsAny(cfg.ID, "/ ?#.") {
		return nil, fmt.Errorf("wetsign oidc: ID %q is not usable", cfg.ID)
	}
	if cfg.Label == "" {
		cfg.Label = "Sign in again"
	}
	if cfg.ClientID == "" {
		return nil, errors.New("wetsign oidc: ClientID is required")
	}
	if _, err := checkURL(cfg.Issuer, false); err != nil {
		return nil, fmt.Errorf("wetsign oidc: Issuer: %w", err)
	}
	if _, err := checkURL(cfg.RedirectOrigin, true); err != nil {
		return nil, fmt.Errorf("wetsign oidc: RedirectOrigin: %w", err)
	}
	cfg.RedirectOrigin = strings.TrimRight(cfg.RedirectOrigin, "/")
	if !slices.Contains(cfg.Scopes, "openid") {
		cfg.Scopes = append([]string{"openid"}, cfg.Scopes...)
	}
	switch cfg.ACRClaim {
	case "":
		cfg.ACRClaim = "acr"
	case "acr", "acrs":
	default:
		return nil, errors.New(`wetsign oidc: ACRClaim must be "acr" or "acrs"`)
	}
	for _, v := range cfg.ACRValues {
		if v == "" || strings.ContainsAny(v, " \t\r\n") {
			return nil, fmt.Errorf("wetsign oidc: acr value %q is not usable", v)
		}
	}
	if cfg.SubjectClaim == "" {
		cfg.SubjectClaim = "sub"
	}
	switch cfg.UsePAR {
	case "":
		cfg.UsePAR = "auto"
	case "auto", "required", "off":
	default:
		return nil, errors.New(`wetsign oidc: UsePAR must be "auto", "required" or "off"`)
	}
	if cfg.ClockSkew < 0 || cfg.ClockSkew > MaxClockSkew {
		return nil, fmt.Errorf("wetsign oidc: ClockSkew must be between 0 and %s", MaxClockSkew)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	dctx, cancel := context.WithTimeout(gooidc.ClientContext(ctx, client), cfg.Timeout)
	defer cancel()
	p, err := gooidc.NewProvider(dctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("wetsign oidc: discovery: %w", err)
	}
	var meta struct {
		PAR string `json:"pushed_authorization_request_endpoint"`
	}
	if err := p.Claims(&meta); err != nil {
		return nil, fmt.Errorf("wetsign oidc: discovery: %w", err)
	}
	ep := p.Endpoint()
	for _, u := range []string{ep.AuthURL, ep.TokenURL} {
		if _, err := url.Parse(u); err != nil || u == "" {
			return nil, errors.New("wetsign oidc: discovery lacks an authorization or token endpoint")
		}
	}
	if _, err := checkURL(ep.TokenURL, false); err != nil {
		return nil, fmt.Errorf("wetsign oidc: token endpoint: %w", err)
	}
	if meta.PAR != "" {
		if _, err := checkURL(meta.PAR, false); err != nil {
			return nil, fmt.Errorf("wetsign oidc: PAR endpoint: %w", err)
		}
	}
	a := &Approver{cfg: cfg, provider: p, authURL: ep.AuthURL, tokenURL: ep.TokenURL, parURL: meta.PAR, client: client,
		mount: "oidc-" + cfg.ID}
	a.verifier = p.Verifier(&gooidc.Config{ClientID: cfg.ClientID, Now: a.now})
	// The fixed maximum. Pinned counts only with acr values to pin: without them the token says nothing about the
	// factor, whatever the operator believes.
	a.max = gate.Grade{Tier: gate.TierFriction, Binding: gate.Asserted, Separation: gate.AssuranceNone, Display: gate.AssuranceNone}
	if cfg.Pinned && len(cfg.ACRValues) > 0 {
		a.max = gate.Grade{Tier: gate.TierPresence, Binding: gate.Asserted, Separation: gate.Asserted, Display: gate.AssuranceNone}
	}
	return a, nil
}

func (a *Approver) now() time.Time {
	if a.host != nil {
		return a.host.Now()
	}
	return time.Now()
}

func (a *Approver) Info() gate.ApproverInfo {
	return gate.ApproverInfo{ID: a.cfg.ID, Kind: "oidc", Label: a.cfg.Label, Max: a.max}
}

// Usable is always true: whether the subject can sign in is for the provider to decide.
func (a *Approver) Usable(context.Context, string) (bool, error) { return true, nil }

func (a *Approver) redirectURI() string {
	return a.cfg.RedirectOrigin + a.host.Prefix() + "x/" + a.mount + "/callback"
}

// state is what the adapter keeps per approval, server-side.
type state struct {
	StateHash string `json:"s"` // SHA-256 of the state parameter, hex
	Verifier  string `json:"v"` // PKCE code verifier
	Started   int64  `json:"t"`
	PAR       bool   `json:"p,omitempty"`
}

func sha256hex(s string) string {
	d := sha256.Sum256([]byte(s))
	return hex.EncodeToString(d[:])
}

func random(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64.EncodeToString(b), nil
}

func (a *Approver) claimsRequest() (string, error) {
	idt := map[string]any{"auth_time": map[string]any{"essential": true}}
	if len(a.cfg.ACRValues) > 0 {
		c := map[string]any{"essential": true, "values": a.cfg.ACRValues}
		if a.cfg.ACRClaim == "acrs" && len(a.cfg.ACRValues) == 1 {
			// Entra documents the single-value form for authentication contexts.
			c = map[string]any{"essential": true, "value": a.cfg.ACRValues[0]}
		}
		idt[a.cfg.ACRClaim] = c
	}
	b, err := json.Marshal(map[string]any{"id_token": idt})
	return string(b), err
}

// Start builds the authorization request and returns {"url": ...} for the page to open.
func (a *Approver) Start(ctx context.Context, s *gate.Session) (any, error) {
	if a.host == nil {
		return nil, errors.New("wetsign oidc: the approver is not mounted on a gate")
	}
	usePAR := false
	switch a.cfg.UsePAR {
	case "required":
		if a.parURL == "" {
			return nil, errors.New("wetsign oidc: pushed authorization requests are required but the provider does not advertise them")
		}
		usePAR = true
	case "auto":
		usePAR = a.parURL != ""
	}
	rnd, err := random(32)
	if err != nil {
		return nil, err
	}
	verifier := oauth2.GenerateVerifier()
	st := s.ApprovalID + "." + rnd
	claims, err := a.claimsRequest()
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", a.cfg.ClientID)
	q.Set("redirect_uri", a.redirectURI())
	q.Set("scope", strings.Join(a.cfg.Scopes, " "))
	q.Set("state", st)
	q.Set("nonce", b64.EncodeToString(s.Challenge))
	q.Set("max_age", "0")
	q.Set("prompt", "login")
	q.Set("code_challenge", oauth2.S256ChallengeFromVerifier(verifier))
	q.Set("code_challenge_method", "S256")
	q.Set("claims", claims)
	if len(a.cfg.ACRValues) > 0 {
		q.Set("acr_values", strings.Join(a.cfg.ACRValues, " "))
	}
	if usePAR {
		uri, err := a.push(ctx, q)
		if err != nil {
			return nil, err
		}
		q = url.Values{"client_id": {a.cfg.ClientID}, "request_uri": {uri}}
	}
	target, err := url.Parse(a.authURL)
	if err != nil {
		return nil, err
	}
	merged := target.Query()
	for k, v := range q {
		merged[k] = v
	}
	target.RawQuery = merged.Encode()
	raw, err := json.Marshal(state{StateHash: sha256hex(st), Verifier: verifier, Started: a.now().Unix(), PAR: usePAR})
	if err != nil {
		return nil, err
	}
	s.State = raw
	return map[string]any{"url": target.String()}, nil
}

// push sends the authorization request to the PAR endpoint (RFC 9126) with client authentication.
func (a *Approver) push(ctx context.Context, q url.Values) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	body := url.Values{}
	for k, v := range q {
		body[k] = v
	}
	if a.cfg.ClientSecret == "" {
		body.Set("client_id", a.cfg.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.parURL, strings.NewReader(body.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if a.cfg.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(a.cfg.ClientID), url.QueryEscape(a.cfg.ClientSecret))
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return "", errors.New("wetsign oidc: pushed authorization request failed")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", errors.New("wetsign oidc: pushed authorization request failed")
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("wetsign oidc: pushed authorization request refused with HTTP %d", resp.StatusCode)
	}
	var out struct {
		RequestURI string `json:"request_uri"`
		ExpiresIn  int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.RequestURI == "" || out.ExpiresIn <= 0 {
		return "", errors.New("wetsign oidc: malformed pushed authorization response")
	}
	return out.RequestURI, nil
}

// response is what the callback hands to Complete.
type response struct {
	State string `json:"state"`
	Code  string `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
}

// Evidence goes into the receipt. It never contains the token.
type Evidence struct {
	Issuer   string   `json:"issuer"`
	Subject  string   `json:"subject"`
	ACR      string   `json:"acr,omitempty"`
	AMR      []string `json:"amr,omitempty"`
	AuthTime int64    `json:"auth_time"`
	UsedPAR  bool     `json:"used_par"`
	Pinned   bool     `json:"pinned"`
}

// Complete checks the state, exchanges the code and verifies the ID token. Every failure is an error; the only
// approval it returns is for a token that passed every check below.
func (a *Approver) Complete(ctx context.Context, s *gate.Session, raw json.RawMessage) (gate.Outcome, error) {
	var st state
	if err := json.Unmarshal(s.State, &st); err != nil || len(st.StateHash) != 64 || st.Verifier == "" {
		return gate.Outcome{}, errors.New("no sign-in was started for this approval")
	}
	var r response
	if err := json.Unmarshal(raw, &r); err != nil {
		return gate.Outcome{}, errors.New("malformed response")
	}
	if r.State == "" || subtle.ConstantTimeCompare([]byte(sha256hex(r.State)), []byte(st.StateHash)) != 1 {
		return gate.Outcome{}, errors.New("the state does not belong to this approval")
	}
	if r.Error != "" {
		return gate.Outcome{Status: gate.StatusDenied, Reason: "the identity provider returned " + errorCode(r.Error)}, nil
	}
	if r.Code == "" {
		return gate.Outcome{}, errors.New("no authorization code")
	}
	now := a.now()
	if !now.Before(s.ExpiresAt) {
		return gate.Outcome{}, errors.New("the approval has expired")
	}
	ctx, cancel := context.WithTimeout(gooidc.ClientContext(ctx, a.client), a.cfg.Timeout)
	defer cancel()
	style := oauth2.AuthStyleInHeader
	if a.cfg.ClientSecret == "" {
		style = oauth2.AuthStyleInParams
	}
	oc := oauth2.Config{ClientID: a.cfg.ClientID, ClientSecret: a.cfg.ClientSecret, RedirectURL: a.redirectURI(),
		Endpoint: oauth2.Endpoint{AuthURL: a.authURL, TokenURL: a.tokenURL, AuthStyle: style}}
	tok, err := oc.Exchange(ctx, r.Code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && re.Response != nil {
			return gate.Outcome{}, fmt.Errorf("the token endpoint refused the code with HTTP %d", re.Response.StatusCode)
		}
		return gate.Outcome{}, errors.New("the token endpoint could not be reached")
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return gate.Outcome{}, errors.New("the token response has no ID token")
	}
	// Signature against the provider's keys, iss, aud and exp.
	idt, err := a.verifier.Verify(ctx, rawID)
	if err != nil {
		return gate.Outcome{}, fmt.Errorf("ID token rejected: %w", err)
	}
	var claimsRaw json.RawMessage
	if err := idt.Claims(&claimsRaw); err != nil {
		return gate.Outcome{}, errors.New("unreadable ID token claims")
	}
	dec := json.NewDecoder(strings.NewReader(string(claimsRaw)))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return gate.Outcome{}, errors.New("unreadable ID token claims")
	}
	return a.check(s, &st, idt, claims, now)
}

// check applies the step-up rules to a verified token.
func (a *Approver) check(s *gate.Session, st *state, idt *gooidc.IDToken, claims map[string]any, now time.Time) (gate.Outcome, error) {
	// Token times are whole seconds. The lower bounds compare with the second the challenge was created in; the
	// upper bounds allow the provider's clock to have ticked into the next second before ours.
	skew := int64(a.cfg.ClockSkew / time.Second)
	created := s.CreatedAt.Unix()
	latest := now.Unix() + 1 + skew
	// nonce: the gate's challenge, echoed.
	nonce, _ := claims["nonce"].(string)
	want := b64.EncodeToString(s.Challenge)
	if nonce == "" {
		return gate.Outcome{}, errors.New("the ID token has no nonce")
	}
	if subtle.ConstantTimeCompare([]byte(nonce), []byte(want)) != 1 {
		return gate.Outcome{}, errors.New("the ID token's nonce is not this approval's challenge")
	}
	echoed, err := b64.DecodeString(nonce)
	if err != nil {
		return gate.Outcome{}, errors.New("the ID token's nonce is not base64url")
	}
	// auth_time: a sign-in after the challenge was created, to the second.
	authTime, ok := numericDate(claims["auth_time"])
	if !ok {
		return gate.Outcome{}, errors.New("the ID token has no numeric auth_time")
	}
	if authTime < created-skew {
		return gate.Outcome{}, errors.New("the sign-in happened before this approval was requested")
	}
	if authTime > latest {
		return gate.Outcome{}, errors.New("the sign-in time is in the future")
	}
	// iat: a token issued for this approval, not an older one.
	if idt.IssuedAt.IsZero() {
		return gate.Outcome{}, errors.New("the ID token has no iat")
	}
	if iat := idt.IssuedAt.Unix(); iat < created-skew || iat > latest {
		return gate.Outcome{}, errors.New("the ID token was not issued for this approval")
	}
	// azp: when present it must be this client; with several audiences it must be present.
	azp, hasAZP := claims["azp"]
	if hasAZP {
		if v, _ := azp.(string); v != a.cfg.ClientID {
			return gate.Outcome{}, errors.New("the ID token was issued to another client (azp)")
		}
	} else if len(idt.Audience) > 1 {
		return gate.Outcome{}, errors.New("the ID token has several audiences and no azp")
	}
	// acr: exactly one of the configured values.
	acr := ""
	if len(a.cfg.ACRValues) > 0 {
		switch a.cfg.ACRClaim {
		case "acrs":
			list, ok := stringList(claims["acrs"])
			if !ok {
				return gate.Outcome{}, errors.New("the ID token has no acrs")
			}
			for _, v := range list {
				if slices.Contains(a.cfg.ACRValues, v) {
					acr = v
					break
				}
			}
		default:
			v, _ := claims["acr"].(string)
			if v == "" {
				return gate.Outcome{}, errors.New("the ID token has no acr")
			}
			if slices.Contains(a.cfg.ACRValues, v) {
				acr = v
			}
		}
		if acr == "" {
			return gate.Outcome{}, errors.New("the ID token's acr is not one of the configured values")
		}
	} else if v, ok := claims["acr"].(string); ok {
		acr = v
	}
	// amr: at least one accepted method, when configured.
	amr, hasAMR := stringList(claims["amr"])
	if len(a.cfg.AcceptAMR) > 0 {
		if !hasAMR || !slices.ContainsFunc(amr, func(m string) bool { return slices.Contains(a.cfg.AcceptAMR, m) }) {
			return gate.Outcome{}, errors.New("the ID token's amr has none of the accepted methods")
		}
	}
	// subject: the same person the action belongs to.
	var subject string
	if a.cfg.SubjectMap != nil {
		subject, err = a.cfg.SubjectMap(claims)
		if err != nil {
			return gate.Outcome{}, fmt.Errorf("subject mapping failed: %w", err)
		}
	} else {
		subject, _ = claims[a.cfg.SubjectClaim].(string)
	}
	if subject == "" || subject != s.Action.Subject {
		return gate.Outcome{}, errors.New("the ID token belongs to a different subject")
	}
	ev, err := json.Marshal(Evidence{Issuer: idt.Issuer, Subject: idt.Subject, ACR: acr, AMR: amr, AuthTime: authTime,
		UsedPAR: st.PAR, Pinned: a.cfg.Pinned && len(a.cfg.ACRValues) > 0})
	if err != nil {
		return gate.Outcome{}, err
	}
	return gate.Outcome{Status: gate.StatusApproved, Challenge: echoed, Grade: a.max, Evidence: ev}, nil
}

func numericDate(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	if i, err := n.Int64(); err == nil {
		return i, i > 0
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > math.MaxInt64/2 {
		return 0, false
	}
	return int64(f), true
}

// stringList reads a JSON array of strings. A single string is not accepted as a list.
func stringList(v any) ([]string, bool) {
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		s, ok := e.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// errorCode keeps an OAuth error code only if it looks like one, so no provider text reaches the audit log as is.
func errorCode(s string) string {
	if len(s) == 0 || len(s) > 40 {
		return "an error"
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && c != '_' {
			return "an error"
		}
	}
	return s
}

// Poll is not supported: the provider's answer arrives through the browser.
func (a *Approver) Poll(context.Context, *gate.Session) (gate.Outcome, error) {
	return gate.Outcome{}, gate.ErrUnsupported
}

// Cancel does nothing: the gate has voided the challenge, so a late callback is refused.
func (a *Approver) Cancel(context.Context, *gate.Session) {}

// Mount registers the redirect endpoint.
func (a *Approver) Mount(h gate.Host) (string, http.Handler) {
	a.host = h
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", a.callback)
	return a.mount, mux
}

// callback receives the provider's redirect. It is a top-level navigation from the provider, so it cannot carry
// the gate's same-origin proof; the state parameter ties it to the approval instead, and Complete checks it
// against the hash stored when the sign-in started. The retry token is never shown here: it goes to the session
// that asked, through the gate's status endpoint.
func (a *Approver) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	st := q.Get("state")
	approvalID, _, ok := strings.Cut(st, ".")
	if !ok || approvalID == "" || len(q["state"]) != 1 || len(q["code"]) > 1 {
		page(w, http.StatusBadRequest, false)
		return
	}
	ctx := r.Context()
	sess, err := a.host.Session(ctx, approvalID, a.cfg.ID)
	if err != nil {
		page(w, http.StatusGone, false)
		return
	}
	// A callback whose state is not this approval's is dropped here, before it can count as an attempt: anyone
	// can call this endpoint, and only the holder of the state may spend the approval's attempts.
	var started state
	if json.Unmarshal(sess.State, &started) != nil || subtle.ConstantTimeCompare([]byte(sha256hex(st)), []byte(started.StateHash)) != 1 {
		page(w, http.StatusForbidden, false)
		return
	}
	resp := response{State: st, Code: q.Get("code"), Error: q.Get("error")}
	raw, err := json.Marshal(resp)
	if err != nil {
		page(w, http.StatusInternalServerError, false)
		return
	}
	status, err := a.host.Complete(ctx, approvalID, a.cfg.ID, raw)
	if err != nil || status != gate.StatusApproved {
		page(w, http.StatusForbidden, false)
		return
	}
	page(w, http.StatusOK, true)
}

func page(w http.ResponseWriter, status int, approved bool) {
	msg := "Not approved. Return to the page you came from."
	if approved {
		msg = "Approved — you can close this window."
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>wetsign</title><p>"+msg+"</p></html>\n")
}
