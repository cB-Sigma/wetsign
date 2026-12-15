package demo

import (
	"crypto/rand"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cB-Sigma/wetsign/approver/builtin"
	"github.com/cB-Sigma/wetsign/gate"
)

//go:embed templates/*.html static/*
var files embed.FS

// SiteName is the requester shown in every approval: Driftwood, a pretend project-settings product, the same one
// the Node and React example uses.
const SiteName = "Driftwood"

// csp keeps every page free of inline script and style: page code lives in static files.
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

// Server is the demo site.
type Server struct {
	origin    string
	secure    bool
	coolDown  time.Duration
	hardware  bool
	gate      *gate.Gate
	builtin   *builtin.Builtin
	cookieKey []byte
	pages     map[string]*template.Template
	static    http.Handler
	mux       *http.ServeMux
	now       func() time.Time

	mu       sync.Mutex
	accounts map[string]*account
}

// account is what the demo remembers about one person, in memory only.
type account struct {
	log      []logEntry
	last     *receiptView
	projects []string // the IDs of the projects still there, in the order of the fixed list
}

type logEntry struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// New builds the demo site and its gate.
func New(opts Options) (*Server, error) {
	origin, rpID, err := parseOrigin(opts.Origin)
	if err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	s := &Server{origin: origin, secure: strings.HasPrefix(origin, "https://"), coolDown: opts.CoolDown, cookieKey: key,
		accounts: map[string]*account{}, now: time.Now}
	bcfg := builtin.Config{RPID: rpID, RPName: SiteName, Origins: []string{origin}, CoolDown: opts.CoolDown, NoCoolDown: opts.CoolDown == 0}
	if opts.KeyRoots != nil || len(opts.KeyAAGUIDs) > 0 {
		bcfg.HardwareKeys = &builtin.HardwareKeys{Roots: opts.KeyRoots, AAGUIDs: opts.KeyAAGUIDs}
		s.hardware = true
	}
	b, err := builtin.New(bcfg)
	if err != nil {
		return nil, err
	}
	s.builtin = b
	g, err := gate.New(gate.Config{
		Site: SiteName, Identity: s.identity, Approvers: b.Approvers(), Origins: []string{origin}, Audit: opts.Audit,
	})
	if err != nil {
		return nil, err
	}
	s.gate = g
	s.pages = map[string]*template.Template{}
	for _, name := range []string{"login", "dashboard", "security"} {
		t, err := template.New(name).Funcs(template.FuncMap{"clock": clock}).ParseFS(files, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("demo: template %s: %w", name, err)
		}
		s.pages[name] = t
	}
	static, err := fs.Sub(files, "static")
	if err != nil {
		return nil, err
	}
	s.static = http.StripPrefix("/static/", http.FileServerFS(static))
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page("dashboard", "Dashboard"))
	mux.HandleFunc("GET /security", s.page("security", "Security"))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /api/state", s.state)
	mux.Handle("GET /static/", s.static)
	mux.Handle("POST /api/projects/delete", s.gate.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierFriction}, Summarize: s.summarizeDeleteProject})(http.HandlerFunc(s.deleteProject)))
	mux.Handle("POST /api/admins", s.gate.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierPresenceDisplay}, Summarize: s.summarizeAddAdmin})(http.HandlerFunc(s.addAdmin)))
	mux.Handle("POST /api/transfer-ownership", s.gate.Guard(gate.Route{Require: gate.Requirement{Tier: gate.TierPresence, VerifiedSeparation: true}, Summarize: s.summarizeTransfer})(http.HandlerFunc(s.transferOwnership)))
	s.mux = mux
}

// ServeHTTP sends the gate's own endpoints to the gate and everything else, with the page security headers, to
// the demo site.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.gate.Owns(r) {
		s.gate.Handler().ServeHTTP(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	s.mux.ServeHTTP(w, r)
}

// identity tells the gate who is signed in, from the demo's own session cookie.
func (s *Server) identity(r *http.Request) (gate.Identity, error) {
	sess, err := s.session(r)
	if err != nil {
		return gate.Identity{}, err
	}
	return gate.Identity{Subject: sess.Subject, DisplayName: sess.Subject, AuthTime: time.Unix(sess.SignedIn, 0)}, nil
}

func (s *Server) account(subject string) *account {
	a := s.accounts[subject]
	if a == nil {
		a = &account{projects: allProjects()}
		s.accounts[subject] = a
	}
	return a
}

func allProjects() []string {
	ids := make([]string, len(projects))
	for i, p := range projects {
		ids[i] = p.ID
	}
	return ids
}

// resetProjects puts every deleted project back. Each sign-in does it, so the demo can be tried again.
func (s *Server) resetProjects(subject string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.account(subject).projects = allProjects()
}

// hasProject reports whether a person's list still holds a project.
func (s *Server) hasProject(subject, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.account(subject).projects {
		if p == id {
			return true
		}
	}
	return false
}

// removeProject deletes a project from a person's list. It reports false when it was not there.
func (s *Server) removeProject(subject, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.account(subject)
	for i, p := range a.projects {
		if p == id {
			a.projects = append(a.projects[:i:i], a.projects[i+1:]...)
			return true
		}
	}
	return false
}

// record appends a line to a person's results log and keeps the receipt that explains it.
func (s *Server) record(subject, text string, rv *receiptView) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.account(subject)
	a.log = append(a.log, logEntry{Time: s.now(), Text: text})
	if rv != nil {
		a.last = rv
	}
}

type stateView struct {
	Log      []logEntry   `json:"log"`
	Receipt  *receiptView `json:"receipt"`
	Projects []project    `json:"projects"`
}

func (s *Server) snapshot(subject string) stateView {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.account(subject)
	out := stateView{Log: make([]logEntry, 0, len(a.log)), Receipt: a.last, Projects: make([]project, 0, len(a.projects))}
	for _, id := range a.projects {
		if p, ok := projectByID(id); ok {
			out.Projects = append(out.Projects, p)
		}
	}
	// Newest first.
	for i := len(a.log) - 1; i >= 0; i-- {
		out.Log = append(out.Log, a.log[i])
	}
	return out
}

func (s *Server) state(w http.ResponseWriter, r *http.Request) {
	sess, err := s.session(r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in first"})
		return
	}
	writeJSON(w, http.StatusOK, s.snapshot(sess.Subject))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ---- pages ----

type pageData struct {
	Title        string
	Active       string
	User         string
	Prefix       string
	DemoCoolDown bool
	CoolDown     string
	Hardware     bool
	Next         string
	Again        bool
	Error        string
	State        stateView
	Workspace    string
	Members      []member
}

func (s *Server) base(title, active string) pageData {
	return pageData{Title: title, Active: active, Prefix: s.gate.Prefix(), DemoCoolDown: s.coolDown == 0, CoolDown: s.coolDown.String(), Hardware: s.hardware}
}

func (s *Server) render(w http.ResponseWriter, name string, status int, d pageData) {
	var b strings.Builder
	if err := s.pages[name].ExecuteTemplate(&b, "layout", d); err != nil {
		http.Error(w, "the page could not be shown", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) page(name, title string) http.HandlerFunc {
	active := name
	return func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.session(r)
		if err != nil {
			http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
			return
		}
		d := s.base(title, active)
		d.User = sess.Subject
		d.State = s.snapshot(sess.Subject)
		d.Workspace = workspaceName(sess.Subject)
		d.Members = members
		s.render(w, name, http.StatusOK, d)
	}
}

// localPath accepts only a path on this site as a place to return to after sign-in. It must start with a single
// "/", so it has no scheme and no host; it must not start with "//" or "/\", which browsers read as another host;
// and it may hold no backslash and no control character at all: browsers drop tabs and newlines from a URL, so
// "/\t/evil.example" would arrive as "//evil.example".
func localPath(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsRune(p, '\\') {
		return "/"
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	return p
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	d := s.base("Sign in", "login")
	d.Next = localPath(r.URL.Query().Get("next"))
	if sess, err := s.session(r); err == nil {
		d.User = sess.Subject
		d.Again = true
	}
	s.render(w, "login", http.StatusOK, d)
}

// sameOrigin refuses a state-changing form post from another site.
func (s *Server) sameOrigin(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	o := r.Header.Get("Origin")
	return o == "" || o == s.origin
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		http.Error(w, "cross-site sign-in refused", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "unreadable form", http.StatusBadRequest)
		return
	}
	name := strings.ToLower(strings.TrimSpace(r.PostForm.Get("username")))
	next := localPath(r.PostForm.Get("next"))
	if !usernamePattern.MatchString(name) {
		d := s.base("Sign in", "login")
		d.Next = next
		d.Error = "Use 1 to 32 lower-case letters, digits, dots, dashes or underscores, starting with a letter or digit."
		s.render(w, "login", http.StatusBadRequest, d)
		return
	}
	s.setSession(w, name, s.now())
	s.resetProjects(name)
	http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // G710: next went through localPath, which admits only a same-site relative path
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		http.Error(w, "cross-site sign-out refused", http.StatusForbidden)
		return
	}
	s.clearSession(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// clock formats a time for the pages.
func clock(t time.Time) string { return t.Local().Format("15:04:05") }
