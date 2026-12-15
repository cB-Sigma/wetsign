// Package httpsig signs and verifies HTTP requests with RFC 9421 HTTP Message Signatures, in the narrow profile
// wetsign uses on its server-to-server hops: Ed25519 only, a fixed set of derived components and plain header
// fields, and RFC 9530 Content-Digest (sha-256) for the body.
//
// The profile is deliberately small. Anything it does not understand (a component parameter, another algorithm,
// a second signature under the same label) is an error, never something to skip.
package httpsig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Alg is the only algorithm of the profile.
const Alg = "ed25519"

// Params are the signature parameters.
type Params struct {
	// Label names the signature in Signature-Input and Signature. Defaults to "wetsign".
	Label string
	// Components are the covered components, in order: derived ones ("@method", "@authority", "@path", "@query")
	// and lowercase header field names.
	Components []string
	Created    time.Time
	Expires    time.Time
	Nonce      string
	KeyID      string
	// Tag says what the signature is for ("wetsign-release", "wetsign-approver", "wetsign-audit"), so a signature
	// made for one hop is not accepted on another.
	Tag string
}

// ContentDigest returns the RFC 9530 Content-Digest value for a body.
func ContentDigest(body []byte) string {
	d := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(d[:]) + ":"
}

func component(r *http.Request, name string) (string, error) {
	switch name {
	case "@method":
		return strings.ToUpper(r.Method), nil
	case "@authority":
		host := r.Host
		if host == "" && r.URL != nil {
			host = r.URL.Host
		}
		if host == "" {
			return "", errors.New("httpsig: request has no authority")
		}
		return strings.ToLower(host), nil
	case "@path":
		p := r.URL.EscapedPath()
		if p == "" {
			p = "/"
		}
		return p, nil
	case "@query":
		return "?" + r.URL.RawQuery, nil
	}
	if name == "" || strings.HasPrefix(name, "@") || name != strings.ToLower(name) || strings.ContainsAny(name, " \";:,()") {
		return "", fmt.Errorf("httpsig: component %q is not in the profile", name)
	}
	vals := r.Header.Values(name)
	if len(vals) == 0 {
		return "", fmt.Errorf("httpsig: covered header %q is missing", name)
	}
	for i, v := range vals {
		v = strings.TrimSpace(v)
		if strings.ContainsAny(v, "\r\n") {
			return "", fmt.Errorf("httpsig: header %q cannot be signed", name)
		}
		vals[i] = v
	}
	return strings.Join(vals, ", "), nil
}

func quote(s string) (string, error) {
	for _, c := range []byte(s) {
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return "", fmt.Errorf("httpsig: %q cannot be a parameter value", s)
		}
	}
	return `"` + s + `"`, nil
}

// serialize returns the signature parameters as they appear after the label in Signature-Input.
func (p Params) serialize() (string, error) {
	var b strings.Builder
	b.WriteByte('(')
	for i, c := range p.Components {
		q, err := quote(c)
		if err != nil {
			return "", err
		}
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(q)
	}
	b.WriteByte(')')
	if !p.Created.IsZero() {
		b.WriteString(";created=" + strconv.FormatInt(p.Created.Unix(), 10))
	}
	if !p.Expires.IsZero() {
		b.WriteString(";expires=" + strconv.FormatInt(p.Expires.Unix(), 10))
	}
	for _, kv := range [][2]string{{"nonce", p.Nonce}, {"keyid", p.KeyID}, {"tag", p.Tag}} {
		if kv[1] == "" {
			continue
		}
		q, err := quote(kv[1])
		if err != nil {
			return "", err
		}
		b.WriteString(";" + kv[0] + "=" + q)
	}
	return b.String(), nil
}

func base(r *http.Request, components []string, params string) ([]byte, error) {
	var b strings.Builder
	seen := map[string]bool{}
	for _, c := range components {
		if seen[c] {
			return nil, fmt.Errorf("httpsig: component %q is covered twice", c)
		}
		seen[c] = true
		v, err := component(r, c)
		if err != nil {
			return nil, err
		}
		b.WriteString(`"` + c + `": ` + v + "\n")
	}
	b.WriteString(`"@signature-params": ` + params)
	return []byte(b.String()), nil
}

// Sign adds Signature-Input and Signature to r. Every covered header must already be set; to cover the body, set
// Content-Digest with ContentDigest and list "content-digest".
func Sign(r *http.Request, key ed25519.PrivateKey, p Params) error {
	if p.Label == "" {
		p.Label = "wetsign"
	}
	if len(p.Components) == 0 || p.KeyID == "" || p.Created.IsZero() {
		return errors.New("httpsig: components, a key ID and a creation time are required")
	}
	params, err := p.serialize()
	if err != nil {
		return err
	}
	msg, err := base(r, p.Components, params)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(key, msg)
	r.Header.Set("Signature-Input", p.Label+"="+params)
	r.Header.Set("Signature", p.Label+"=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return nil
}

// VerifyOptions say what a verifier demands.
type VerifyOptions struct {
	// Label of the signature to verify. Defaults to "wetsign".
	Label string
	// Key returns the public key for a key ID, or nil.
	Key func(keyID string) ed25519.PublicKey
	// Required are components the signature must cover. A signature that covers less is refused: only signed
	// components may be trusted.
	Required []string
	// Tag the signature must carry, when set.
	Tag string
	// MaxAge bounds the age of the signature. Defaults to 60 seconds.
	MaxAge time.Duration
	// Now is the clock. For tests.
	Now func() time.Time
}

// Verified is what a successful verification established.
type Verified struct {
	KeyID      string
	Components []string
	Created    time.Time
	Nonce      string
	Tag        string
}

// Verify checks the signature on r. When "content-digest" is covered, body must be the bytes that were received
// and the digest is checked against them, not against the header alone.
func Verify(r *http.Request, body []byte, o VerifyOptions) (*Verified, error) {
	if o.Label == "" {
		o.Label = "wetsign"
	}
	if o.MaxAge <= 0 {
		o.MaxAge = time.Minute
	}
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	if o.Key == nil {
		return nil, errors.New("httpsig: no key source")
	}
	params, err := member(r.Header.Values("Signature-Input"), o.Label)
	if err != nil {
		return nil, err
	}
	sigItem, err := member(r.Header.Values("Signature"), o.Label)
	if err != nil {
		return nil, err
	}
	if len(sigItem) < 2 || sigItem[0] != ':' || sigItem[len(sigItem)-1] != ':' {
		return nil, errors.New("httpsig: malformed signature")
	}
	sig, err := base64.StdEncoding.DecodeString(sigItem[1 : len(sigItem)-1])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("httpsig: malformed signature")
	}
	v, alg, expires, err := parseParams(params)
	if err != nil {
		return nil, err
	}
	if alg != "" && alg != Alg {
		return nil, errors.New("httpsig: algorithm is not in the profile")
	}
	if v.KeyID == "" || v.Created.IsZero() {
		return nil, errors.New("httpsig: keyid and created are required")
	}
	if v.Created.After(now.Add(time.Minute)) || now.Sub(v.Created) > o.MaxAge {
		return nil, errors.New("httpsig: signature is too old or from the future")
	}
	if !expires.IsZero() && !now.Before(expires) {
		return nil, errors.New("httpsig: signature has expired")
	}
	if o.Tag != "" && v.Tag != o.Tag {
		return nil, errors.New("httpsig: signature was made for another purpose")
	}
	covered := map[string]bool{}
	for _, c := range v.Components {
		covered[c] = true
	}
	for _, need := range o.Required {
		if !covered[need] {
			return nil, fmt.Errorf("httpsig: %q is not covered by the signature", need)
		}
	}
	pub := o.Key(v.KeyID)
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("httpsig: unknown key")
	}
	msg, err := base(r, v.Components, params)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return nil, errors.New("httpsig: signature does not verify")
	}
	if covered["content-digest"] {
		if err := checkDigest(r.Header.Values("Content-Digest"), body); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// checkDigest demands a sha-256 entry that matches the received bytes.
func checkDigest(headers []string, body []byte) error {
	if len(headers) != 1 {
		return errors.New("httpsig: exactly one Content-Digest is expected")
	}
	want := ContentDigest(body)
	for _, part := range strings.Split(headers[0], ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "sha-256=") {
			if subtle.ConstantTimeCompare([]byte(part), []byte(want)) == 1 {
				return nil
			}
			return errors.New("httpsig: the body does not match its signed digest")
		}
	}
	return errors.New("httpsig: no sha-256 Content-Digest")
}

// member finds label=value in a dictionary header and returns the value exactly as received. The header must
// carry the label once.
func member(headers []string, label string) (string, error) {
	found := ""
	n := 0
	for _, h := range headers {
		for _, m := range splitTop(h) {
			k, v, ok := strings.Cut(strings.TrimSpace(m), "=")
			if ok && k == label {
				found = v
				n++
			}
		}
	}
	if n != 1 {
		return "", errors.New("httpsig: expected exactly one signature labelled " + label)
	}
	return found, nil
}

// splitTop splits a dictionary on commas that are outside quotes, parentheses and byte sequences.
func splitTop(s string) []string {
	var out []string
	depth, inQuote, inBytes, start := 0, false, false, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case inQuote:
			switch c {
			case '\\':
				i++
			case '"':
				inQuote = false
			}
		case inBytes:
			inBytes = c != ':'
		case c == '"':
			inQuote = true
		case c == ':':
			inBytes = true
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// parseParams reads `("a" "b");created=1;keyid="k"`. Component parameters are refused.
func parseParams(s string) (v *Verified, alg string, expires time.Time, err error) {
	bad := errors.New("httpsig: malformed Signature-Input")
	if !strings.HasPrefix(s, "(") {
		return nil, "", expires, bad
	}
	end := strings.IndexByte(s, ')')
	if end < 0 {
		return nil, "", expires, bad
	}
	v = &Verified{}
	for _, c := range strings.Fields(s[1:end]) {
		if len(c) < 3 || c[0] != '"' || c[len(c)-1] != '"' || strings.ContainsAny(c[1:len(c)-1], `"\;`) {
			return nil, "", expires, errors.New("httpsig: a covered component is not in the profile")
		}
		v.Components = append(v.Components, c[1:len(c)-1])
	}
	if len(v.Components) == 0 {
		return nil, "", expires, errors.New("httpsig: the signature covers nothing")
	}
	rest := s[end+1:]
	seen := map[string]bool{}
	for rest != "" {
		if rest[0] != ';' {
			return nil, "", expires, bad
		}
		rest = rest[1:]
		eq := strings.IndexByte(rest, '=')
		if eq <= 0 {
			return nil, "", expires, bad
		}
		key := rest[:eq]
		rest = rest[eq+1:]
		var val string
		isString := strings.HasPrefix(rest, `"`)
		if isString {
			endQuote := strings.IndexByte(rest[1:], '"')
			if endQuote < 0 || strings.ContainsRune(rest[1:1+endQuote], '\\') {
				return nil, "", expires, bad
			}
			val, rest = rest[1:1+endQuote], rest[endQuote+2:]
		} else {
			next := strings.IndexByte(rest, ';')
			if next < 0 {
				next = len(rest)
			}
			val, rest = rest[:next], rest[next:]
		}
		if seen[key] {
			return nil, "", expires, bad
		}
		seen[key] = true
		switch key {
		case "created", "expires":
			n, perr := strconv.ParseInt(val, 10, 64)
			if perr != nil || isString || n <= 0 {
				return nil, "", expires, bad
			}
			if key == "created" {
				v.Created = time.Unix(n, 0)
			} else {
				expires = time.Unix(n, 0)
			}
		case "keyid", "nonce", "tag", "alg":
			if !isString {
				return nil, "", expires, bad
			}
			switch key {
			case "keyid":
				v.KeyID = val
			case "nonce":
				v.Nonce = val
			case "tag":
				v.Tag = val
			case "alg":
				alg = val
			}
		default:
			return nil, "", expires, errors.New("httpsig: unknown signature parameter " + key)
		}
	}
	return v, alg, expires, nil
}
