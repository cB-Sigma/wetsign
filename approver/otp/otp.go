// Package otp is the weakest approver: a one-time code is sent to the person's phone in a message that also names
// the action ("Test portal: code 482913 to Pay Rs 5,000 to Acme Ltd. Never share it. Ref 3fa9c1"), and the person
// types the code back into the page. It is meant for people whose only device is a feature phone.
//
// Status: experimental. Tested against in-process fakes only, never against a real SMS gateway, messaging service
// or NIC service.
//
// What it proves, and what it does not. Its maximum is tier 1 (friction), with binding asserted, no separation and
// no display, fixed in code:
//
//   - The code is typed into the desktop page, which is the page an agent drives.
//   - Messages often reach the desktop too (a phone-link app, a messages web client, a synced inbox), where an
//     agent can read the code and type it.
//   - Nothing signs the challenge. The code is bound to the challenge it was issued for (see below), but the gate
//     cannot check that a human read the message, only that someone typed the code.
//
// It is better than nothing for a person with no smartphone and no security key, and it puts the action's words
// next to the code, so a person who reads the message sees what the code is for. It never satisfies a tier 2 or
// tier 3 route: the gate does not offer it there and refuses to start it.
//
// The code. Each Start draws a fresh 32-byte secret, kept only in the approval's private approver state, and the
// code is
//
//	HMAC-SHA256(secret, "wetsign-otp-v1" || 0x00 || challenge), first 8 bytes as a big-endian integer, mod 10^N
//
// written with N digits, leading zeros kept. The modulo of a 64-bit value by 10^N (N at most 8) has a bias below
// 10^8 / 2^64, about 5e-12, which is negligible. A code is therefore valid only for the challenge it was made for
// and only under the secret of the latest Start: another approval's code, or an earlier code of this approval
// after a re-send, does not match. The code itself is never stored, logged, returned to the browser or written
// into evidence or errors.
//
// Tries. Each approval allows MaxTries wrong codes (default 3), counted in the approver state; when they run out
// the approval is denied. The gate also counts every complete call against its own Config.MaxAttempts (default
// 5) before the approver is asked, and refuses a state change that raced with another answer, so concurrent
// guesses cannot exceed either limit. Keep MaxTries at or below the gate's MaxAttempts; the lower of the two
// applies. A re-send carries the remaining tries over rather than resetting them, and is refused within 30 seconds
// of the previous message.
//
// The sender. wetsign stores no phone numbers: Config.Recipient is the adopter's lookup of the subject's
// registered number, and Config.Sender delivers the text. HTTPSender is the bring-your-own contract for a message
// provider (Mobile Seva, Sandes, a commercial SMS aggregator: they all differ, so wetsign speaks one small signed
// request and the adopter bridges it):
//
//	POST {URL}
//	Content-Type: application/json
//	Content-Digest, Signature-Input, Signature     RFC 9421, Ed25519, tag "wetsign-otp", covering
//	                                               @method @authority @path content-digest content-type
//	{"to": "+919876543210", "text": "...", "ref": "3fa9c1"}
//
// Any 2xx answer means the provider accepted the message; anything else, or no answer within the timeout, is an
// error and the approval cannot start. "ref" is the short reference also printed in the message (the first six
// hex characters of the challenge); it is for matching delivery reports, not unique. The provider must verify the
// signature against the gate's hop key (served at the gate's keys endpoint with use "hop") and must not log the
// text: it contains the code.
package otp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cB-Sigma/wetsign/gate"
)

// maxGrade is the most this approver can ever prove. It is fixed here; the gate's caps can only lower it.
var maxGrade = gate.Grade{Tier: gate.TierFriction, Binding: gate.Asserted, Separation: gate.AssuranceNone, Display: gate.AssuranceNone}

// Context is the HMAC domain label of the code.
const Context = "wetsign-otp-v1\x00"

// DefaultTemplate is the message text. {code} and {message} are required; {site} and {ref} are optional.
const DefaultTemplate = "{site}: code {code} to {message}. Never share it. Ref {ref}"

const (
	maxMessage  = 160 // one GSM-7 SMS
	maxSite     = 30
	minVerbRoom = 20 // the template must leave at least this much room for the message
	resendAfter = 30 * time.Second
	ellipsis    = "..."
)

var b64 = base64.RawURLEncoding

// Recipient is where a code goes. Phone is the number as the sender expects it, usually E.164 ("+919876543210").
type Recipient struct {
	Phone string
}

// Sender delivers one message. It must not log the text: it contains the code.
type Sender interface {
	Send(ctx context.Context, to Recipient, text string) error
}

// Config configures the approver.
type Config struct {
	// ID names the approver. Default "otp".
	ID    string
	Label string
	// Channel is written into the evidence ("sms", "sandes"). Default "sms".
	Channel string
	// Sender delivers the message. Required unless HTTP is set.
	Sender Sender
	// HTTP is the bring-your-own message contract, used as the Sender when Sender is nil.
	HTTP *HTTPSender
	// Recipient looks up the subject's registered number. Required. An error means the subject cannot use this
	// approver.
	Recipient func(ctx context.Context, subject string) (Recipient, error)
	// Digits of the code: 6 to 8. Default 6.
	Digits int
	// MaxTries is how many codes may be typed for one approval: 1 to 10. Default 3. Keep it at or below the gate's
	// MaxAttempts.
	MaxTries int
	// Template of the message. Default DefaultTemplate. It must contain {code} and {message} once each, may contain
	// {site} and {ref} once each, and may otherwise use only characters of the GSM-7 basic set.
	Template string
	// SendTimeout bounds one send. Default 10 seconds.
	SendTimeout time.Duration
	// Now is the clock. For tests.
	Now func() time.Time
}

// Approver is the OTP approver.
type Approver struct {
	cfg    Config
	sender Sender
}

// New validates the configuration.
func New(cfg Config) (*Approver, error) {
	if cfg.ID == "" {
		cfg.ID = "otp"
	}
	if cfg.Label == "" {
		cfg.Label = "Code sent to your phone"
	}
	if cfg.Channel == "" {
		cfg.Channel = "sms"
	}
	if cfg.Recipient == nil {
		return nil, errors.New("wetsign otp: Recipient is required: wetsign stores no phone numbers")
	}
	sender := cfg.Sender
	if sender == nil && cfg.HTTP != nil {
		if err := cfg.HTTP.check(); err != nil {
			return nil, err
		}
		sender = cfg.HTTP
	}
	if sender == nil {
		return nil, errors.New("wetsign otp: a Sender or HTTP sender is required")
	}
	if cfg.Digits == 0 {
		cfg.Digits = 6
	}
	if cfg.Digits < 6 || cfg.Digits > 8 {
		return nil, errors.New("wetsign otp: Digits must be 6, 7 or 8")
	}
	if cfg.MaxTries == 0 {
		cfg.MaxTries = 3
	}
	if cfg.MaxTries < 1 || cfg.MaxTries > 10 {
		return nil, errors.New("wetsign otp: MaxTries must be between 1 and 10")
	}
	if cfg.Template == "" {
		cfg.Template = DefaultTemplate
	}
	if err := checkTemplate(cfg.Template, cfg.Digits); err != nil {
		return nil, err
	}
	if cfg.SendTimeout <= 0 {
		cfg.SendTimeout = 10 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Approver{cfg: cfg, sender: sender}, nil
}

func (a *Approver) Info() gate.ApproverInfo {
	return gate.ApproverInfo{ID: a.cfg.ID, Kind: "otp", Label: a.cfg.Label, Max: maxGrade}
}

// Usable reports whether the adopter knows a number for the subject.
func (a *Approver) Usable(ctx context.Context, subject string) (bool, error) {
	to, err := a.cfg.Recipient(ctx, subject)
	if err != nil {
		return false, nil
	}
	return validPhone(to.Phone), nil
}

// state is the approver's private data for one approval. The secret never leaves it.
type state struct {
	Secret    string `json:"k"` // base64url, 32 bytes
	TriesLeft int    `json:"t"`
	SentAt    int64  `json:"s"` // unix seconds
	Masked    string `json:"m"` // the number with all but the last two digits hidden
}

func (a *Approver) readState(raw json.RawMessage) (*state, []byte, error) {
	var st state
	if len(raw) == 0 || json.Unmarshal(raw, &st) != nil {
		return nil, nil, errors.New("otp: unreadable state")
	}
	secret, err := b64.DecodeString(st.Secret)
	if err != nil || len(secret) != 32 || st.TriesLeft < 0 || st.TriesLeft > a.cfg.MaxTries {
		return nil, nil, errors.New("otp: unreadable state")
	}
	return &st, secret, nil
}

// Code derives the code for a challenge under a secret. Exported for tests and for anyone re-checking the scheme.
func Code(secret, challenge []byte, digits int) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(Context))
	m.Write(challenge)
	sum := m.Sum(nil)
	mod := uint64(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, binary.BigEndian.Uint64(sum[:8])%mod)
}

// Ref is the short reference printed in the message and shown on the page: the first six hex characters of the
// challenge.
func Ref(challenge []byte) string {
	if len(challenge) < 3 {
		return ""
	}
	return hex.EncodeToString(challenge[:3])
}

func (a *Approver) Start(ctx context.Context, s *gate.Session) (any, error) {
	now := a.cfg.Now()
	tries := a.cfg.MaxTries
	if len(s.State) > 0 && string(s.State) != "null" {
		prev, _, err := a.readState(s.State)
		if err != nil {
			return nil, err
		}
		if now.Sub(time.Unix(prev.SentAt, 0)) < resendAfter {
			return nil, gate.Refusal(http.StatusTooManyRequests, "rate_limited", "a code was sent moments ago; wait half a minute before asking for another")
		}
		// A re-send replaces the code but does not give back tries already used.
		tries = prev.TriesLeft
		if tries <= 0 {
			return nil, gate.Refusal(http.StatusForbidden, "denied", "too many wrong codes")
		}
	}
	to, err := a.cfg.Recipient(ctx, s.Action.Subject)
	if err != nil || !validPhone(to.Phone) {
		return nil, gate.Refusal(http.StatusConflict, "not_enrolled", "no phone number is registered for codes")
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	ref := Ref(s.Challenge)
	text, err := render(a.cfg.Template, s.Action.Summary.Site, s.Action.Summary.Message, Code(secret, s.Challenge, a.cfg.Digits), ref)
	if err != nil {
		return nil, err
	}
	sctx, cancel := context.WithTimeout(withRef(ctx, ref), a.cfg.SendTimeout)
	defer cancel()
	if err := a.sender.Send(sctx, to, text); err != nil {
		// The sender's own error is dropped: it may quote the request, and the request contains the code.
		return nil, errors.New("otp: the message could not be sent")
	}
	masked := mask(to.Phone)
	raw, err := json.Marshal(state{Secret: b64.EncodeToString(secret), TriesLeft: tries, SentAt: now.Unix(), Masked: masked})
	if err != nil {
		return nil, err
	}
	s.State = raw
	return map[string]any{
		"message": "Enter the code sent to the phone ending " + masked,
		"input":   "code",
		"digits":  a.cfg.Digits,
		"ref":     ref,
	}, nil
}

// Evidence is what an OTP approval writes into the receipt.
type Evidence struct {
	Channel         string `json:"channel"`
	RecipientMasked string `json:"recipient_masked"`
	TriesUsed       int    `json:"tries_used"`
}

func (a *Approver) Complete(_ context.Context, s *gate.Session, response json.RawMessage) (gate.Outcome, error) {
	st, secret, err := a.readState(s.State)
	if err != nil {
		return gate.Outcome{}, err
	}
	if !a.cfg.Now().Before(s.ExpiresAt) {
		return gate.Outcome{}, errors.New("otp: expired")
	}
	if st.TriesLeft <= 0 {
		return gate.Outcome{Status: gate.StatusDenied, Reason: "too many wrong codes"}, nil
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(response, &in); err != nil {
		return gate.Outcome{}, errors.New("otp: malformed response")
	}
	want := Code(secret, s.Challenge, a.cfg.Digits)
	got := []byte(in.Code)
	// Lengths are public (Digits); the comparison of contents is constant-time.
	ok := len(got) == len(want) && subtle.ConstantTimeCompare(got, []byte(want)) == 1
	if !ok {
		st.TriesLeft--
		if st.TriesLeft <= 0 {
			return gate.Outcome{Status: gate.StatusDenied, Reason: "too many wrong codes"}, nil
		}
		raw, err := json.Marshal(st) //nolint:gosec // G117: approver state is kept server-side in the gate's store and never included in a client response
		if err != nil {
			return gate.Outcome{}, err
		}
		// The gate writes this state back only if nobody else changed it meanwhile; a racing answer is refused.
		s.State = raw
		return gate.Outcome{Status: gate.StatusPending}, nil
	}
	ev, err := json.Marshal(Evidence{Channel: a.cfg.Channel, RecipientMasked: st.Masked, TriesUsed: a.cfg.MaxTries - st.TriesLeft + 1})
	if err != nil {
		return gate.Outcome{}, err
	}
	// The challenge reported is the session's own. That is not approval by omission: the code just matched is an
	// HMAC over exactly this challenge under a secret that only this approval's state holds, so no other challenge
	// could have produced it.
	return gate.Outcome{Status: gate.StatusApproved, Challenge: s.Challenge, Grade: maxGrade, Evidence: ev}, nil
}

func (a *Approver) Poll(context.Context, *gate.Session) (gate.Outcome, error) {
	return gate.Outcome{}, gate.ErrUnsupported
}

func (a *Approver) Cancel(context.Context, *gate.Session) {}

// validPhone accepts an optional "+" and 8 to 15 digits.
func validPhone(p string) bool {
	p = strings.TrimPrefix(p, "+")
	if len(p) < 8 || len(p) > 15 {
		return false
	}
	for _, c := range p {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func mask(p string) string {
	if len(p) < 2 {
		return "••"
	}
	return "••" + p[len(p)-2:]
}

// ---- the message ----

// gsmSafe reports whether r is in the GSM 03.38 basic character set and is not one of the characters that some
// gateways mangle. Only ASCII letters, digits, space and plain punctuation are used.
func gsmSafe(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == ' ':
		return true
	}
	return strings.ContainsRune(`!"#%&'()*+,-./:;<=>?@_$`, r)
}

// sanitize turns text into GSM-7-safe characters: the rupee sign becomes "Rs ", whitespace collapses, and any
// other character becomes "?" (a non-Latin message is not readable in this message: see the package doc).
func sanitize(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case r == '₹':
			if b.Len() > 0 && !space {
				b.WriteByte(' ')
			}
			b.WriteString("Rs ")
			space = true
			continue
		case r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == 0xa0:
			if b.Len() > 0 && !space {
				b.WriteByte(' ')
				space = true
			}
			continue
		case r < 0x20 || r == 0x7f || r == utf8.RuneError:
			continue
		case gsmSafe(r):
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
		space = false
	}
	return strings.TrimRight(b.String(), " ")
}

// shorten cuts s to at most n characters, ending in "..." when it had to cut. s is ASCII.
func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= len(ellipsis) {
		return ""
	}
	return strings.TrimRight(s[:n-len(ellipsis)], " ") + ellipsis
}

func checkTemplate(t string, digits int) error {
	for _, p := range []string{"{code}", "{message}"} {
		if strings.Count(t, p) != 1 {
			return fmt.Errorf("wetsign otp: Template must contain %s exactly once", p)
		}
	}
	for _, p := range []string{"{site}", "{ref}"} {
		if strings.Count(t, p) > 1 {
			return fmt.Errorf("wetsign otp: Template may contain %s at most once", p)
		}
	}
	rest := strings.NewReplacer("{code}", "", "{message}", "", "{site}", "", "{ref}", "").Replace(t)
	for _, r := range rest {
		if !gsmSafe(r) {
			return fmt.Errorf("wetsign otp: Template character %q is not in the safe GSM-7 set", r)
		}
	}
	// With the longest site and an empty message the message must leave room for the message.
	fixed := len(rest) + digits
	if strings.Contains(t, "{site}") {
		fixed += maxSite
	}
	if strings.Contains(t, "{ref}") {
		fixed += 6
	}
	if fixed+minVerbRoom > maxMessage {
		return errors.New("wetsign otp: Template is too long to leave room for the action's words")
	}
	return nil
}

// render fills the template. The code and the reference are never cut; the site is bounded, and the message takes
// whatever room is left, shortened with "..." when it does not fit.
func render(t, site, message, code, ref string) (string, error) {
	site = shorten(sanitize(site), maxSite)
	if site == "" {
		site = "wetsign"
	}
	message = sanitize(message)
	fill := func(v string) string {
		return strings.NewReplacer("{site}", site, "{code}", code, "{ref}", ref, "{message}", v).Replace(t)
	}
	room := maxMessage - len(fill(""))
	if room < 1 {
		return "", errors.New("otp: the message does not fit")
	}
	out := fill(shorten(message, room))
	if len(out) > maxMessage || !strings.Contains(out, code) {
		return "", errors.New("otp: the message does not fit")
	}
	return out, nil
}
