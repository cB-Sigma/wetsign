package demo

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	cookieName = "driftwood_session"
	sessionTTL = 8 * time.Hour
)

var b64 = base64.RawURLEncoding

// usernamePattern keeps demo names short and plain.
var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// session is what the cookie carries: who signed in, and when. The cookie is signed, not encrypted: it holds
// nothing secret.
type session struct {
	Subject  string `json:"sub"`
	SignedIn int64  `json:"at"`
}

func (s *Server) mac(payload string) []byte {
	m := hmac.New(sha256.New, s.cookieKey)
	m.Write([]byte("driftwood-session-v1\x00" + payload))
	return m.Sum(nil)
}

func (s *Server) setSession(w http.ResponseWriter, subject string, now time.Time) {
	raw, _ := json.Marshal(session{Subject: subject, SignedIn: now.Unix()})
	payload := b64.EncodeToString(raw)
	//nolint:gosec // G124: HttpOnly and SameSite are set; Secure is set whenever the origin is https (s.secure), and left off only for a plain-http demo such as http://localhost
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: payload + "." + b64.EncodeToString(s.mac(payload)), Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secure, MaxAge: int(sessionTTL.Seconds()),
	})
}

func (s *Server) clearSession(w http.ResponseWriter) {
	//nolint:gosec // G124: as in setSession, Secure follows the origin's scheme (s.secure); HttpOnly and SameSite are set
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secure, MaxAge: -1})
}

var errNoSession = errors.New("demo: not signed in")

// session reads and checks the cookie. Anything wrong with it is the same as no cookie.
func (s *Server) session(r *http.Request) (session, error) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return session{}, errNoSession
	}
	payload, sig, ok := strings.Cut(c.Value, ".")
	if !ok {
		return session{}, errNoSession
	}
	got, err := b64.DecodeString(sig)
	if err != nil || !hmac.Equal(got, s.mac(payload)) {
		return session{}, errNoSession
	}
	raw, err := b64.DecodeString(payload)
	if err != nil {
		return session{}, errNoSession
	}
	var sess session
	if err := json.Unmarshal(raw, &sess); err != nil || !usernamePattern.MatchString(sess.Subject) {
		return session{}, errNoSession
	}
	at := time.Unix(sess.SignedIn, 0)
	now := s.now()
	if now.Sub(at) > sessionTTL || at.After(now.Add(time.Minute)) {
		return session{}, errNoSession
	}
	return sess, nil
}
