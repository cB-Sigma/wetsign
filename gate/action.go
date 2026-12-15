package gate

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Domain labels. They are part of the wire contract (docs/spec) and must never change for a given version.
const (
	actionLabel    = "wetsign-action-v1"
	challengeLabel = "wetsign-challenge-v1"
)

// Field is one labelled value of an action summary. Both are plain text; nothing renders them as HTML.
type Field struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Summary is what the human is shown. It is set by the server from the stored action, never by the page, and it
// is covered by the action digest, so the text that was approved cannot be swapped for another.
type Summary struct {
	// Message is the plain, risk-worded name of the action, used as the accessible name of the button that starts it
	// and as the heading of the approval: "Delete project Harbor permanently", "Add sam@example.com as an admin".
	Message string `json:"message"`
	// Risk classifies the action: payment, delete, sign, submit, change or other.
	Risk string `json:"risk"`
	// Site names the requester, always shown.
	Site   string  `json:"site,omitempty"`
	Fields []Field `json:"fields,omitempty"`
}

const (
	maxMessageLen = 120
	maxFieldLen   = 200
	maxFields     = 12
	maxLabelLen   = 40
	maxSiteLen    = 80
	maxPathLen    = 4096
	maxQueryLen   = 8192
	maxHeaderLen  = 512
)

var validRisk = map[string]bool{"payment": true, "delete": true, "sign": true, "submit": true, "change": true, "other": true}

// cleanText removes control and formatting characters (so no bidirectional override or zero-width trick can make
// two different summaries look alike), collapses whitespace and bounds the length in runes.
func cleanText(s string, limit int) string {
	var b strings.Builder
	space := false
	n := 0
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) || unicode.Is(unicode.Cs, r) {
			continue
		}
		if n >= limit {
			break
		}
		if space {
			b.WriteByte(' ')
			n++
			space = false
			if n >= limit {
				break
			}
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// normalize returns the summary as it will be stored, shown and hashed.
func (s Summary) normalize() (Summary, error) {
	out := Summary{
		Message: cleanText(s.Message, maxMessageLen),
		Risk:    strings.ToLower(strings.TrimSpace(s.Risk)),
		Site:    cleanText(s.Site, maxSiteLen),
	}
	if out.Message == "" {
		return Summary{}, errors.New("wetsign: an action summary needs a message")
	}
	if out.Risk == "" {
		out.Risk = "other"
	}
	if !validRisk[out.Risk] {
		return Summary{}, errors.New("wetsign: unknown risk class in the action summary")
	}
	if len(s.Fields) > maxFields {
		return Summary{}, errors.New("wetsign: too many fields in the action summary")
	}
	for _, f := range s.Fields {
		l, v := cleanText(f.Label, maxLabelLen), cleanText(f.Value, maxFieldLen)
		if l == "" {
			return Summary{}, errors.New("wetsign: a summary field needs a label")
		}
		out.Fields = append(out.Fields, Field{Label: l, Value: v})
	}
	return out, nil
}

// Action is the canonical record of one request. The gate stores it, derives the challenge from it and, after
// approval, executes it and nothing else.
type Action struct {
	Method          string  `json:"method"`
	Host            string  `json:"host"`
	Path            string  `json:"path"`             // escaped path, exactly as received
	Query           string  `json:"query"`            // raw query string, exactly as received
	ContentType     string  `json:"content_type"`     // header value, exactly as received
	ContentEncoding string  `json:"content_encoding"` // header value, exactly as received
	BodySHA256      []byte  `json:"body_sha256"`      // digest of the raw body bytes
	BodyLength      int64   `json:"body_length"`
	Subject         string  `json:"subject"` // who the session belongs to, from the adopter's identity source
	Summary         Summary `json:"summary"`
	// Headers are the request headers the route binds, in the route's order, each with its lower-case name and its
	// values joined by ", ". A header that selects what the handler acts on (an account, a tenant) belongs here:
	// headers that are not bound are taken from the retry and are not part of what was approved.
	Headers []Field `json:"headers,omitempty"`
}

// newAction builds the canonical action for a request whose body has been read in full.
func newAction(r *http.Request, body []byte, subject string, summary Summary, bind []string) (Action, error) {
	sum, err := summary.normalize()
	if err != nil {
		return Action{}, err
	}
	if subject == "" {
		return Action{}, errors.New("wetsign: no subject")
	}
	host := strings.ToLower(r.Host)
	path := r.URL.EscapedPath()
	if host == "" || path == "" || len(path) > maxPathLen || len(r.URL.RawQuery) > maxQueryLen {
		return Action{}, errors.New("wetsign: request target cannot be bound")
	}
	ct, ce := r.Header.Get("Content-Type"), r.Header.Get("Content-Encoding")
	if len(ct) > maxHeaderLen || len(ce) > maxHeaderLen || len(r.Header.Values("Content-Type")) > 1 || len(r.Header.Values("Content-Encoding")) > 1 {
		return Action{}, errors.New("wetsign: content headers cannot be bound")
	}
	var bound []Field
	for _, name := range bind {
		vals := r.Header.Values(name)
		v := strings.Join(vals, ", ")
		if len(v) > maxHeaderLen*4 || strings.ContainsAny(v, "\r\n") {
			return Action{}, errors.New("wetsign: a bound header cannot be bound")
		}
		bound = append(bound, Field{Label: strings.ToLower(name), Value: v})
	}
	d := sha256.Sum256(body)
	return Action{
		Headers:         bound,
		Method:          strings.ToUpper(r.Method),
		Host:            host,
		Path:            path,
		Query:           r.URL.RawQuery,
		ContentType:     ct,
		ContentEncoding: ce,
		BodySHA256:      d[:],
		BodyLength:      int64(len(body)),
		Subject:         subject,
		Summary:         sum,
	}, nil
}

// hasher writes length-prefixed fields, so no two different field lists share an encoding.
type hasher struct {
	h interface{ Write([]byte) (int, error) }
}

func (w hasher) bytes(b []byte) {
	var n [binary.MaxVarintLen64]byte
	_, _ = w.h.Write(n[:binary.PutUvarint(n[:], uint64(len(b)))]) // hash.Hash.Write never returns an error
	_, _ = w.h.Write(b)
}
func (w hasher) str(s string) { w.bytes([]byte(s)) }
func (w hasher) num(v uint64) {
	var n [binary.MaxVarintLen64]byte
	_, _ = w.h.Write(n[:binary.PutUvarint(n[:], v)])
}

// signed writes v as num would write its two's-complement bit pattern, uint64(v), so every value keeps a distinct
// encoding. Lengths are never negative; one could only come from a tampered record, and it must still not collide.
// The bit pattern is taken through a fixed-size encoding rather than a conversion, so no value can be misread.
func (w hasher) signed(v int64) {
	var b [8]byte
	_, _ = binary.Encode(b[:], binary.BigEndian, v) // an int64 always fits in 8 bytes
	w.num(binary.BigEndian.Uint64(b[:]))
}

// Digest is SHA-256 over the domain label and every field of the action in a fixed order, each length-prefixed.
// The raw body is covered through its own digest: the gate hashes the bytes it received and never a
// re-serialisation of them.
func (a Action) Digest() []byte {
	h := sha256.New()
	w := hasher{h}
	w.str(actionLabel)
	w.str(a.Method)
	w.str(a.Host)
	w.str(a.Path)
	w.str(a.Query)
	w.str(a.ContentType)
	w.str(a.ContentEncoding)
	w.bytes(a.BodySHA256)
	w.signed(a.BodyLength)
	w.str(a.Subject)
	w.str(a.Summary.Message)
	w.str(a.Summary.Risk)
	w.str(a.Summary.Site)
	w.num(uint64(len(a.Summary.Fields)))
	for _, f := range a.Summary.Fields {
		w.str(f.Label)
		w.str(f.Value)
	}
	w.num(uint64(len(a.Headers)))
	for _, f := range a.Headers {
		w.str(f.Label)
		w.str(f.Value)
	}
	return h.Sum(nil)
}

// deriveChallenge is SHA-256(label || 0x00 || nonce || action digest). The nonce is 32 random bytes and the digest
// is 32 bytes, so the concatenation is unambiguous.
func deriveChallenge(nonce, actionDigest []byte) []byte {
	h := sha256.New()
	h.Write([]byte(challengeLabel))
	h.Write([]byte{0})
	h.Write(nonce)
	h.Write(actionDigest)
	return h.Sum(nil)
}

func equalBytes(a, b []byte) bool {
	return len(a) > 0 && len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}
