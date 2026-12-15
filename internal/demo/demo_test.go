package demo

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/internal/softauthn"
)

const origin = "http://localhost:8080"

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func newServer(t *testing.T, mut func(*Options)) (*Server, *syncBuffer) {
	t.Helper()
	events := &syncBuffer{}
	opts := Options{Origin: origin, Audit: audit.JSONLines(events)}
	if mut != nil {
		mut(&opts)
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return s, events
}

// browser is a cookie-carrying client of the demo's handler, on the demo's own origin.
type browser struct {
	t       *testing.T
	s       *Server
	cookies map[string]*http.Cookie
	noOrig  bool
}

func newBrowser(t *testing.T, s *Server) *browser {
	return &browser{t: t, s: s, cookies: map[string]*http.Cookie{}}
}

type reply struct {
	code   int
	header http.Header
	body   []byte
}

func (r reply) json() map[string]any {
	var out map[string]any
	_ = json.Unmarshal(r.body, &out)
	return out
}

func (r reply) wsCode() string {
	ws, _ := r.json()["wetsign"].(map[string]any)
	c, _ := ws["code"].(string)
	return c
}

func (b *browser) do(method, path, ctype string, body []byte, hdr ...string) reply {
	b.t.Helper()
	req := httptest.NewRequest(method, origin+path, bytes.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if !b.noOrig {
		req.Header.Set("Origin", origin)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	b.s.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	return reply{code: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
}

func (b *browser) postJSON(path string, v any, hdr ...string) reply {
	b.t.Helper()
	raw, _ := json.Marshal(v)
	return b.do("POST", path, "application/json", raw, hdr...)
}

func (b *browser) login(name string) {
	b.t.Helper()
	r := b.do("POST", "/login", "application/x-www-form-urlencoded", []byte("username="+name+"&next=/security"))
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/security" || b.cookies[cookieName] == nil {
		b.t.Fatalf("login: %d %v", r.code, r.header)
	}
}

func passkey() *softauthn.Device {
	return softauthn.NewDevice(origin, softauthn.FlagUP|softauthn.FlagUV|softauthn.FlagBE|softauthn.FlagBS, nil)
}

func (b *browser) enrol(mode string, dev *softauthn.Device) {
	b.t.Helper()
	begin := b.postJSON("/.wetsign/x/builtin/credentials/begin", map[string]string{"mode": mode, "label": "test " + mode})
	if begin.code != 200 {
		b.t.Fatalf("enrol begin: %d %s", begin.code, begin.body)
	}
	opts, _ := json.Marshal(begin.json()["options"])
	cred, err := dev.Create(opts)
	if err != nil {
		b.t.Fatal(err)
	}
	fin := b.postJSON("/.wetsign/x/builtin/credentials/finish", map[string]any{"session": begin.json()["session"], "credential": json.RawMessage(cred)})
	if fin.code != 200 {
		b.t.Fatalf("enrol finish: %d %s", fin.code, fin.body)
	}
}

type challenge struct {
	id       string
	approval map[string]any
}

func (b *browser) challenge(path, ctype, body string) challenge {
	b.t.Helper()
	r := b.do("POST", path, ctype, []byte(body))
	if r.code != http.StatusUnauthorized {
		b.t.Fatalf("expected a challenge from %s, got %d %s", path, r.code, r.body)
	}
	if !strings.Contains(r.header.Get("WWW-Authenticate"), "insufficient_user_authentication") {
		b.t.Fatalf("challenge header: %v", r.header)
	}
	a := r.json()["wetsign"].(map[string]any)["approval"].(map[string]any)
	return challenge{id: a["id"].(string), approval: a}
}

// approve runs a WebAuthn approver and returns the retry token.
func (b *browser) approve(c challenge, approver string, dev *softauthn.Device) string {
	b.t.Helper()
	start := b.postJSON("/.wetsign/approvals/"+c.id+"/start", map[string]string{"approver": approver})
	if start.code != 200 {
		b.t.Fatalf("start: %d %s", start.code, start.body)
	}
	opts, _ := json.Marshal(start.json()["client"])
	assertion, err := dev.Get(opts)
	if err != nil {
		b.t.Fatal(err)
	}
	done := b.postJSON("/.wetsign/approvals/"+c.id+"/complete", map[string]any{"approver": approver, "response": json.RawMessage(assertion)})
	tok, _ := done.json()["retry_token"].(string)
	if done.code != 200 || tok == "" {
		b.t.Fatalf("complete: %d %s", done.code, done.body)
	}
	return tok
}

func (b *browser) state() stateView {
	b.t.Helper()
	r := b.do("GET", "/api/state", "", nil)
	var st stateView
	if r.code != 200 || json.Unmarshal(r.body, &st) != nil {
		b.t.Fatalf("state: %d %s", r.code, r.body)
	}
	return st
}

const form = "application/x-www-form-urlencoded"

func TestSignInAndPages(t *testing.T) {
	s, _ := newServer(t, nil)
	b := newBrowser(t, s)
	if r := b.do("GET", "/", "", nil); r.code != http.StatusSeeOther || !strings.HasPrefix(r.header.Get("Location"), "/login") {
		t.Fatalf("signed out: %d %v", r.code, r.header)
	}
	r := b.do("GET", "/login", "", nil)
	if r.code != 200 || !strings.Contains(string(r.body), "no password") {
		t.Fatalf("login page: %d", r.code)
	}
	if r := b.do("POST", "/login", form, []byte("username=<b>")); r.code != http.StatusBadRequest || b.cookies[cookieName] != nil {
		t.Fatalf("bad name accepted: %d", r.code)
	}
	evil := newBrowser(t, s)
	evil.noOrig = true
	if r := evil.do("POST", "/login", form, []byte("username=alice"), "Origin", "https://evil.example"); r.code != http.StatusForbidden {
		t.Fatalf("cross-site sign-in: %d", r.code)
	}
	b.login("alice")
	c := b.cookies[cookieName]
	if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie flags: %+v", c)
	}
	for _, p := range []string{"/", "/security"} {
		r := b.do("GET", p, "", nil)
		page := string(r.body)
		if r.code != 200 || !strings.Contains(page, "Demo settings: new credentials can approve immediately. Production default: 24 hours.") {
			t.Fatalf("%s: %d", p, r.code)
		}
		if !strings.Contains(r.header.Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatalf("%s: no CSP", p)
		}
		// No inline script or style: every <script> has a src, and no element carries a style attribute.
		if regexp.MustCompile(`<script(\s[^>]*)?>`).FindAllString(page, -1) != nil {
			for _, tag := range regexp.MustCompile(`<script[^>]*>`).FindAllString(page, -1) {
				if !strings.Contains(tag, "src=") {
					t.Fatalf("%s: inline script %s", p, tag)
				}
			}
		}
		if strings.Contains(page, " style=") || strings.Contains(page, "<style") {
			t.Fatalf("%s: inline style", p)
		}
		for _, agent := range []string{"agent-proof", "Agent-proof"} {
			if strings.Contains(page, agent) {
				t.Fatalf("%s: dishonest wording", p)
			}
		}
	}
	dash := string(b.do("GET", "/", "", nil).body)
	for _, want := range []string{
		`label="Delete project Harbor permanently"`,
		`label="Add sam@example.com as an admin of Atlas"`,
		`label="Transfer ownership of alice&#39;s workspace to Ben"`,
		"No security key can be set up in this demo",
	} {
		if !strings.Contains(dash, want) {
			t.Fatalf("dashboard lacks %s", want)
		}
	}
	// Plain words only: the pages never number the levels of approval.
	for _, p := range []string{"/", "/security", "/login"} {
		if page := string(b.do("GET", p, "", nil).body); regexp.MustCompile(`(?i)\btier\b`).MatchString(page) {
			t.Fatalf("%s says tier", p)
		}
	}
	// A tampered cookie is no session.
	tampered := *b.cookies[cookieName]
	tampered.Value = strings.Replace(tampered.Value, tampered.Value[:4], "AAAA", 1)
	b.cookies[cookieName] = &tampered
	if r := b.do("GET", "/", "", nil); r.code != http.StatusSeeOther {
		t.Fatalf("tampered cookie accepted: %d", r.code)
	}
	if r := b.do("POST", "/api/projects/delete", form, []byte("project=atlas")); r.code != http.StatusForbidden || r.wsCode() != "no_identity" {
		t.Fatalf("gated route without a session: %d %s", r.code, r.body)
	}
	b.login("alice")
	if r := b.do("POST", "/logout", "", nil); r.code != http.StatusSeeOther || b.cookies[cookieName] != nil {
		t.Fatalf("logout: %d", r.code)
	}
}

// After sign-in the portal returns to "next" only when it is a path on this site; anything a browser could read as
// another site (a scheme, "//host", "/\\host", or a tab or newline that a browser strips to make "//host") goes to "/".
func TestSignInRedirectStaysOnSite(t *testing.T) {
	cases := map[string]string{
		"/security":             "/security",
		"/security?tab=keys":    "/security?tab=keys",
		"":                      "/",
		"security":              "/",
		"evil.example":          "/",
		"https://evil.example/": "/",
		"javascript:alert(1)":   "/",
		"//evil.example":        "/",
		"///evil.example":       "/",
		"/\\evil.example":       "/",
		"\\\\evil.example":      "/",
		"/a\\b":                 "/",
		"/\t/evil.example":      "/",
		"/\n/evil.example":      "/",
		"/\r/evil.example":      "/",
		"/\x00/evil.example":    "/",
		"/\x7f/evil.example":    "/",
		" //evil.example":       "/",
	}
	for next, want := range cases {
		if got := localPath(next); got != want {
			t.Errorf("localPath(%q) = %q, want %q", next, got, want)
		}
	}
	s, _ := newServer(t, nil)
	for next, want := range cases {
		b := newBrowser(t, s)
		r := b.do("POST", "/login", form, []byte(url.Values{"username": {"alice"}, "next": {next}}.Encode()))
		if r.code != http.StatusSeeOther || r.header.Get("Location") != want {
			t.Errorf("sign-in with next=%q: %d, Location %q, want %q", next, r.code, r.header.Get("Location"), want)
		}
		page := b.do("GET", "/login?"+url.Values{"next": {next}}.Encode(), "", nil)
		if want == "/" && next != "" && strings.Contains(string(page.body), "evil.example") {
			t.Errorf("login page carries next=%q into its form", next)
		}
	}
}

// The session cookie is HttpOnly and SameSite=Lax always, and Secure whenever the portal is served over https.
func TestSessionCookieFlags(t *testing.T) {
	for o, secure := range map[string]bool{"http://localhost:8080": false, "https://portal.example": true} {
		s, _ := newServer(t, func(opts *Options) { opts.Origin = o })
		for name, set := range map[string]func(http.ResponseWriter){
			"set":   func(w http.ResponseWriter) { s.setSession(w, "alice", time.Now()) },
			"clear": s.clearSession,
		} {
			rec := httptest.NewRecorder()
			set(rec)
			cs := rec.Result().Cookies()
			if len(cs) != 1 || !cs[0].HttpOnly || cs[0].SameSite != http.SameSiteLaxMode || cs[0].Secure != secure {
				t.Errorf("%s on %s: %+v", name, o, cs)
			}
		}
	}
}

func TestDeleteProjectEndToEnd(t *testing.T) {
	s, events := newServer(t, nil)
	b := newBrowser(t, s)
	b.login("alice")
	dev := passkey()
	b.enrol("passkey", dev)
	list := b.do("GET", "/.wetsign/x/builtin/credentials", "", nil).json()
	if creds := list["credentials"].([]any); len(creds) != 1 {
		t.Fatalf("credentials: %v", list)
	}

	body := "project=harbor"
	c := b.challenge("/api/projects/delete", form, body)
	sum := c.approval["summary"].(map[string]any)
	if sum["message"] != "Delete project Harbor permanently" || sum["risk"] != "delete" || sum["site"] != SiteName {
		t.Fatalf("summary: %v", sum)
	}
	fields, _ := json.Marshal(sum["fields"])
	if string(fields) != `[{"label":"Project","value":"Harbor"},{"label":"Effect","value":"The project and everything in it is removed; this cannot be undone"}]` {
		t.Fatalf("fields: %s", fields)
	}
	if req := c.approval["required"].(map[string]any); req["tier"] != float64(1) {
		t.Fatalf("required: %v", req)
	}
	// Until the approved retry, nothing is gone.
	if got := projectIDs(b.state()); got != "atlas harbor juniper" {
		t.Fatalf("projects before approval: %s", got)
	}
	tok := b.approve(c, "passkey", dev)
	r := b.do("POST", "/api/projects/delete", form, []byte(body), gate.HeaderApproval, tok)
	if r.code != 200 {
		t.Fatalf("retry: %d %s", r.code, r.body)
	}
	want := "Deleted project Harbor permanently — approved with a passkey on this computer"
	if r.json()["message"] != want {
		t.Fatalf("message: %s", r.body)
	}
	st := b.state()
	if len(st.Log) != 1 || st.Log[0].Text != want {
		t.Fatalf("log: %+v", st.Log)
	}
	if got := projectIDs(st); got != "atlas juniper" {
		t.Fatalf("projects after the delete: %s", got)
	}
	if page := string(b.do("GET", "/", "", nil).body); strings.Contains(page, `label="Delete project Harbor permanently"`) || strings.Contains(page, `value="harbor"`) {
		t.Fatal("the page still offers the deleted project")
	}
	rv := st.Receipt
	if rv == nil || rv.Tier != 1 || rv.Binding != "verified" || rv.Separation != "none" || rv.Display != "none" || rv.Message != "Delete project Harbor permanently" {
		t.Fatalf("receipt: %+v", rv)
	}
	if !strings.Contains(events.String(), `"event":"wetsign.released"`) {
		t.Fatal("no release in the audit stream")
	}
	// The token is spent: the same request again is refused and logs nothing.
	if r := b.do("POST", "/api/projects/delete", form, []byte(body), gate.HeaderApproval, tok); r.code != http.StatusForbidden || r.wsCode() != "invalid_approval" {
		t.Fatalf("replay: %d %s", r.code, r.body)
	}
	if len(b.state().Log) != 1 {
		t.Fatal("a replay was logged")
	}
	// A deleted project cannot be asked about again.
	if r := b.do("POST", "/api/projects/delete", form, []byte(body)); r.code != http.StatusBadRequest || r.wsCode() != "unreadable_action" {
		t.Fatalf("deleting a deleted project: %d %s", r.code, r.body)
	}
	// Another person sees nothing of Alice's, and still has all three projects.
	bob := newBrowser(t, s)
	bob.login("bob")
	if st := bob.state(); len(st.Log) != 0 || st.Receipt != nil || projectIDs(st) != "atlas harbor juniper" {
		t.Fatalf("bob sees alice's state: %+v", st)
	}
	// Signing in again puts the deleted project back.
	b.login("alice")
	if got := projectIDs(b.state()); got != "atlas harbor juniper" {
		t.Fatalf("projects after signing in again: %s", got)
	}
}

func projectIDs(st stateView) string {
	ids := make([]string, len(st.Projects))
	for i, p := range st.Projects {
		ids[i] = p.ID
	}
	return strings.Join(ids, " ")
}

func TestAChangedProjectOnRetryIsRefused(t *testing.T) {
	s, _ := newServer(t, nil)
	b := newBrowser(t, s)
	b.login("alice")
	dev := passkey()
	b.enrol("passkey", dev)
	c := b.challenge("/api/projects/delete", form, "project=harbor")
	tok := b.approve(c, "passkey", dev)
	r := b.do("POST", "/api/projects/delete", form, []byte("project=atlas"), gate.HeaderApproval, tok)
	if r.code != http.StatusForbidden || r.wsCode() != "action_changed" {
		t.Fatalf("changed project: %d %s", r.code, r.body)
	}
	// The approval is void now, for the original request too.
	if r := b.do("POST", "/api/projects/delete", form, []byte("project=harbor"), gate.HeaderApproval, tok); r.code != http.StatusForbidden {
		t.Fatalf("original after tampering: %d %s", r.code, r.body)
	}
	st := b.state()
	if len(st.Log) != 0 {
		t.Fatalf("something was logged: %+v", st.Log)
	}
	if got := projectIDs(st); got != "atlas harbor juniper" {
		t.Fatalf("a project was deleted: %s", got)
	}
}

func TestTransferOwnershipWithoutHardwareKeysIsRefused(t *testing.T) {
	s, _ := newServer(t, nil)
	b := newBrowser(t, s)
	b.login("alice")
	b.enrol("passkey", passkey())
	r := b.do("POST", "/api/transfer-ownership", form, []byte("member=ben"))
	if r.code != http.StatusForbidden || r.wsCode() != "no_approver" {
		t.Fatalf("transfer: %d %s", r.code, r.body)
	}
	if strings.Contains(string(b.do("GET", "/.wetsign/x/builtin/credentials", "", nil).body), `"key"`) {
		t.Fatal("security-key mode offered without roots")
	}
	if st := b.state(); len(st.Log) != 0 {
		t.Fatal("something was logged")
	}
}

func TestMalformedBodiesAreRefusedBeforeAnyApproval(t *testing.T) {
	s, _ := newServer(t, nil)
	b := newBrowser(t, s)
	b.login("alice")
	long := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 30) + ".example"
	cases := []struct{ path, ctype, body string }{
		{"/api/projects/delete", form, "project=nowhere"},
		{"/api/projects/delete", form, "project=Harbor"},
		{"/api/projects/delete", form, "project="},
		{"/api/projects/delete", form, "project=harbor&extra=1"},
		{"/api/projects/delete", form, "project=harbor&project=atlas"},
		{"/api/projects/delete", form, "project=%zz"},
		{"/api/projects/delete", "application/json", `{"project":"harbor"}`},
		{"/api/admins", "application/json", `{"email":"sam","project":"atlas"}`},
		{"/api/admins", "application/json", `{"email":"sam @example.com","project":"atlas"}`},
		{"/api/admins", "application/json", "{\"email\":\"sam@example.com\u202e\",\"project\":\"atlas\"}"},
		{"/api/admins", "application/json", `{"email":"sám@example.com","project":"atlas"}`},
		{"/api/admins", "application/json", `{"email":"` + long + `","project":"atlas"}`},
		{"/api/admins", "application/json", `{"email":"sam@example.com","project":"nowhere"}`},
		{"/api/admins", "application/json", `{"email":"sam@example.com","project":"atlas","role":"owner"}`},
		{"/api/admins", "application/json", `{"email":"sam@example.com","project":"atlas"}{}`},
		{"/api/admins", "application/json", `[{"email":"sam@example.com","project":"atlas"}]`},
		{"/api/admins", form, `email=sam%40example.com&project=atlas`},
		{"/api/transfer-ownership", form, "member=ben&now=yes"},
		{"/api/transfer-ownership", form, "member=nobody"},
		{"/api/transfer-ownership", form, ""},
		{"/api/transfer-ownership", "application/json", `{"member":"ben"}`},
	}
	for _, c := range cases {
		r := b.do("POST", c.path, c.ctype, []byte(c.body))
		if r.code != http.StatusBadRequest || r.wsCode() != "unreadable_action" {
			t.Errorf("%s %q: %d %s", c.path, c.body, r.code, r.body)
		}
	}
	if got := projectIDs(b.state()); got != "atlas harbor juniper" {
		t.Fatalf("a project was deleted: %s", got)
	}
}

func TestPhoneAddAdminEndToEnd(t *testing.T) {
	s, _ := newServer(t, nil)
	b := newBrowser(t, s)
	b.login("alice")
	// The phone is another browser: no session cookie.
	phone := newBrowser(t, s)
	phoneDev := passkey()
	begin := b.postJSON("/.wetsign/x/builtin/phone/enrol/begin", map[string]string{"label": "my phone"})
	if begin.code != 200 {
		t.Fatalf("phone enrol begin: %d %s", begin.code, begin.body)
	}
	_, frag, _ := strings.Cut(begin.json()["url"].(string), "#e.")
	opts := phone.postJSON("/.wetsign/x/builtin/phone/enrol/options", map[string]string{"token": frag})
	raw, _ := json.Marshal(opts.json()["options"])
	cred, _ := phoneDev.Create(raw)
	if r := phone.postJSON("/.wetsign/x/builtin/phone/enrol/finish", map[string]any{"token": frag, "credential": json.RawMessage(cred)}); r.code != 200 {
		t.Fatalf("phone enrol finish: %d %s", r.code, r.body)
	}

	body := `{"email":"sam@example.com","project":"atlas"}`
	c := b.challenge("/api/admins", "application/json", body)
	sum := c.approval["summary"].(map[string]any)
	if sum["message"] != "Add sam@example.com as an admin of Atlas" || sum["risk"] != "change" {
		t.Fatalf("summary: %v", sum)
	}
	if req := c.approval["required"].(map[string]any); req["tier"] != float64(3) {
		t.Fatalf("required: %v", req)
	}
	start := b.postJSON("/.wetsign/approvals/"+c.id+"/start", map[string]string{"approver": "phone"})
	link := start.json()["client"].(map[string]any)["url"].(string)
	parts := strings.Split(link[strings.Index(link, "#")+1:], ".")
	view := phone.postJSON("/.wetsign/x/builtin/phone/view", map[string]string{"approval": parts[1], "token": parts[2]})
	if view.json()["summary"].(map[string]any)["message"] != "Add sam@example.com as an admin of Atlas" {
		t.Fatalf("phone view: %s", view.body)
	}
	vo, _ := json.Marshal(view.json()["options"])
	assertion, _ := phoneDev.Get(vo)
	if r := phone.postJSON("/.wetsign/x/builtin/phone/complete", map[string]any{"approval": parts[1], "token": parts[2], "credential": json.RawMessage(assertion)}); r.code != 200 {
		t.Fatalf("phone complete: %d %s", r.code, r.body)
	}
	status := b.do("GET", "/.wetsign/approvals/"+c.id, "", nil).json()
	tok, _ := status["retry_token"].(string)
	if status["state"] != "approved" || tok == "" {
		t.Fatalf("status: %v", status)
	}
	r := b.do("POST", "/api/admins", "application/json", []byte(body), gate.HeaderApproval, tok)
	if r.code != 200 || r.json()["message"] != "Added sam@example.com as an admin of Atlas — approved with your phone" {
		t.Fatalf("retry: %d %s", r.code, r.body)
	}
	rv := b.state().Receipt
	if rv.Tier != 3 || rv.Separation != "asserted" || rv.Display != "asserted" {
		t.Fatalf("phone receipt: %+v", rv)
	}
}

func TestHardwareKeyTransfersOwnership(t *testing.T) {
	vendor := softauthn.NewVendor("Good Keys")
	key := softauthn.NewDevice(origin, softauthn.FlagUP, vendor)
	s, _ := newServer(t, func(o *Options) {
		o.KeyRoots = vendor.Pool()
		o.KeyAAGUIDs = []string{uuidOf(key.AAGUID)}
	})
	b := newBrowser(t, s)
	b.login("alice")
	if page := string(b.do("GET", "/", "", nil).body); strings.Contains(page, "No security key can be set up in this demo") {
		t.Fatal("the no-key note is shown with hardware keys")
	}
	// A passkey cannot reach this route, whatever it is.
	b.enrol("passkey", passkey())
	c := b.challenge("/api/transfer-ownership", form, "member=ben")
	for _, ap := range c.approval["approvers"].([]any) {
		if ap.(map[string]any)["id"] == "passkey" {
			t.Fatal("a passkey was offered for the verified tier")
		}
	}
	b.enrol("key", key)
	c = b.challenge("/api/transfer-ownership", form, "member=ben")
	sum := c.approval["summary"].(map[string]any)
	if sum["message"] != "Transfer ownership of alice's workspace to Ben" || sum["risk"] != "change" {
		t.Fatalf("summary: %v", sum)
	}
	tok := b.approve(c, "security-key", key)
	r := b.do("POST", "/api/transfer-ownership", form, []byte("member=ben"), gate.HeaderApproval, tok)
	if r.code != 200 {
		t.Fatalf("transfer: %d %s", r.code, r.body)
	}
	rv := b.state().Receipt
	if rv.Tier != 2 || rv.Separation != "verified" || rv.Message != "Transfer ownership of alice's workspace to Ben" {
		t.Fatalf("key receipt: %+v", rv)
	}
	// An unattested key is not a hardware key.
	plain := softauthn.NewDevice(origin, softauthn.FlagUP, nil)
	begin := b.postJSON("/.wetsign/x/builtin/credentials/begin", map[string]string{"mode": "key"})
	opts, _ := json.Marshal(begin.json()["options"])
	cred, _ := plain.Create(opts)
	if r := b.postJSON("/.wetsign/x/builtin/credentials/finish", map[string]any{"session": begin.json()["session"], "credential": json.RawMessage(cred)}); r.code == 200 {
		t.Fatal("an unattested key was enrolled as a hardware key")
	}
}

func TestEnrolmentNeedsAFreshSignIn(t *testing.T) {
	s, _ := newServer(t, nil)
	b := newBrowser(t, s)
	b.login("alice")
	// Forge an old sign-in time with the server's own key: the cookie is otherwise valid.
	raw, _ := json.Marshal(session{Subject: "alice", SignedIn: s.now().Add(-10 * 60e9).Unix()})
	payload := b64.EncodeToString(raw)
	b.cookies[cookieName] = &http.Cookie{Name: cookieName, Value: payload + "." + b64.EncodeToString(s.mac(payload))}
	r := b.postJSON("/.wetsign/x/builtin/credentials/begin", map[string]string{"mode": "passkey"})
	if r.code != http.StatusForbidden || r.wsCode() != "fresh_sign_in_required" {
		t.Fatalf("stale sign-in: %d %s", r.code, r.body)
	}
}

func TestCoolDownSetting(t *testing.T) {
	s, _ := newServer(t, func(o *Options) { o.CoolDown = 24 * 60 * 60e9 })
	b := newBrowser(t, s)
	b.login("alice")
	if strings.Contains(string(b.do("GET", "/", "", nil).body), "Demo settings") {
		t.Fatal("banner shown with a real cool-down")
	}
	dev := passkey()
	b.enrol("passkey", dev)
	c := b.challenge("/api/projects/delete", form, "project=atlas")
	r := b.postJSON("/.wetsign/approvals/"+c.id+"/start", map[string]string{"approver": "passkey"})
	if r.wsCode() != "cooling_down" {
		t.Fatalf("approved inside the cool-down: %d %s", r.code, r.body)
	}
}

func TestRunFlags(t *testing.T) {
	dir := t.TempDir()
	pem := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(pem, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"roots without models":   {"-key-roots", pem},
		"models without roots":   {"-key-aaguids", "2fc0579f-8113-47ea-b116-bb5a8db9202a"},
		"roots that are not PEM": {"-key-roots", pem, "-key-aaguids", "2fc0579f-8113-47ea-b116-bb5a8db9202a"},
		"bad origin":             {"-origin", "localhost:8080"},
		"negative cool-down":     {"-cool-down", "-1h"},
		"stray argument":         {"extra"},
		"unknown flag":           {"-nope"},
	} {
		if err := Run(append(args, "-addr", "127.0.0.1:0")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := Run([]string{"-h"}); err != nil {
		t.Errorf("-h: %v", err)
	}
}

func TestEmailShape(t *testing.T) {
	for e, ok := range map[string]bool{
		"sam@example.com": true, "sam.lee+ops@mail.example.co": true, "a@b.c": true,
		"sam": false, "@example.com": false, "sam@": false, "sam@example": false, "sam@@example.com": false,
		"sam lee@example.com": false, "sam@exa mple.com": false, "sám@example.com": false, "sam@example.com\n": false,
		"<sam>@example.com": false, "sam@example..com": false,
	} {
		if got := emailShape.MatchString(e); got != ok {
			t.Errorf("%q: %v, want %v", e, got, ok)
		}
	}
}

func TestStaticAssets(t *testing.T) {
	s, _ := newServer(t, nil)
	b := newBrowser(t, s)
	for _, p := range []string{"/static/app.js", "/static/site.css", "/.wetsign/wetsign.js"} {
		r := b.do("GET", p, "", nil)
		if r.code != 200 || len(r.body) == 0 {
			t.Fatalf("%s: %d", p, r.code)
		}
	}
	js := string(b.do("GET", "/static/app.js", "", nil).body)
	if strings.Contains(js, "innerHTML") {
		t.Fatal("page code parses markup")
	}
}

func uuidOf(a [16]byte) string {
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i, c := range a {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			b.WriteByte('-')
		}
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}
