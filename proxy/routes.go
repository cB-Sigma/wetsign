// Package proxy is the in-path deployment mode: the gate sits in front of the application as a small reverse
// proxy. It is the only proxy mode in which the bytes the gate hashed are the bytes the application receives,
// because after approval the gate forwards its own stored copy and never what the browser re-sent.
package proxy

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/summary"
)

// Route gates one method and path.
type Route struct {
	// Pattern is a net/http pattern with a method: "POST /api/admins", "DELETE /api/projects/{id}".
	Pattern string
	Require gate.Requirement
	Summary summary.Template
	// BindHeaders names request headers that are part of the action (see gate.Route).
	BindHeaders []string
	// When and Threshold: see gate.Route. Empty means always ask.
	When      string
	Threshold int
}

// methods are the request methods a route may name. A misspelt method would otherwise leave its route ungated.
var methods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}

// BadMethod reports a request method that is not upper case. Go's router matches methods exactly, while some
// applications do not, so "post" must not pass a route gated for POST. Such a request is refused.
func BadMethod(r *http.Request) bool { return r.Method != strings.ToUpper(r.Method) || r.Method == "" }

// Table matches requests against the gated routes. It is shared by the proxy and the authorizer.
type Table struct {
	mux   *http.ServeMux
	paths *http.ServeMux
	loose *http.ServeMux
	byPat map[string]gate.Route
}

var wildcard = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)(\.\.\.)?\}`)

// NewTable compiles the routes. A route that cannot be compiled is an error at start-up, never a route that
// silently passes.
func NewTable(routes []Route) (*Table, error) {
	t := &Table{mux: http.NewServeMux(), paths: http.NewServeMux(), loose: http.NewServeMux(), byPat: map[string]gate.Route{}}
	for _, r := range routes {
		method, path, ok := strings.Cut(strings.TrimSpace(r.Pattern), " ")
		path = strings.TrimSpace(path)
		if !ok || !methods[method] || !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("proxy: route %q must be \"METHOD /path\" with a known HTTP method in upper case", r.Pattern)
		}
		if !r.Require.Tier.Valid() {
			return nil, fmt.Errorf("proxy: route %q needs a tier from 1 to 3", r.Pattern)
		}
		var names []string
		for _, m := range wildcard.FindAllStringSubmatch(path, -1) {
			names = append(names, m[1])
		}
		c, err := summary.Compile(r.Summary, names...)
		if err != nil {
			return nil, fmt.Errorf("proxy: route %q: %w", r.Pattern, err)
		}
		pat := method + " " + path
		if _, dup := t.byPat[pat]; dup {
			return nil, fmt.Errorf("proxy: route %q is listed twice", pat)
		}
		t.byPat[pat] = gate.Route{Require: r.Require, Summarize: c.Summarize, BindHeaders: r.BindHeaders, When: r.When, Threshold: r.Threshold}
		if (r.When != "" && r.When != gate.WhenAlways && r.When != gate.WhenSuspected) || r.Threshold < 0 || r.Threshold > 100 {
			return nil, fmt.Errorf("proxy: route %q: when must be \"always\" or \"suspected\", and threshold from 1 to 100", r.Pattern)
		}
		if err := safeHandle(t.mux, pat); err != nil {
			return nil, fmt.Errorf("proxy: route %q: %w", r.Pattern, err)
		}
		_ = safeHandle(t.paths, path)
		// The loose table knows every gated path in lower case, for any method, so that a near miss
		// (/API/Pay, /api/pay/) is refused and not passed through as an ungated request.
		lp := strings.TrimSuffix(strings.ToLower(wildcard.ReplaceAllString(path, "{w$1$2}")), "/")
		if lp == "" {
			lp = "/"
		}
		_ = safeHandle(t.loose, lp)
	}
	return t, nil
}

func safeHandle(mux *http.ServeMux, pattern string) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = errors.New(fmt.Sprint(p))
		}
	}()
	mux.Handle(pattern, http.NotFoundHandler())
	return nil
}

// Match returns the gated route for a request, with the route's wildcards set on the request. near reports a
// request that is not gated as written but whose path is a variant of a gated path; callers refuse those.
func (t *Table) Match(r *http.Request) (route gate.Route, gated bool, near bool) {
	_, pat := t.mux.Handler(r)
	if rt, ok := t.byPat[pat]; ok {
		// Handler does not set path values; match again through a throwaway mux call to fill them.
		_, path, _ := strings.Cut(pat, " ")
		setPathValues(r, path)
		return rt, true, false
	}
	// The same path under a method that is not gated is an ordinary request.
	anyMethod := r.Clone(r.Context())
	anyMethod.Method = http.MethodGet
	if _, pp := t.paths.Handler(anyMethod); pp != "" {
		return gate.Route{}, false, false
	}
	lr := r.Clone(r.Context())
	lr.Method = http.MethodGet
	u := *r.URL
	u.Path = strings.TrimSuffix(strings.ToLower(r.URL.Path), "/")
	if u.Path == "" {
		u.Path = "/"
	}
	u.RawPath = ""
	lr.URL = &u
	if _, lp := t.loose.Handler(lr); lp != "" {
		return gate.Route{}, false, true
	}
	// A format suffix on the last segment (/api/pay.json) reaches the same handler in several frameworks.
	if i := strings.LastIndexByte(u.Path, '/'); i >= 0 {
		if dot := strings.IndexByte(u.Path[i:], '.'); dot > 0 {
			sr := lr.Clone(lr.Context())
			su := u
			su.Path = u.Path[:i+dot]
			sr.URL = &su
			if _, lp := t.loose.Handler(sr); lp != "" {
				return gate.Route{}, false, true
			}
		}
	}
	return gate.Route{}, false, false
}

// setPathValues fills r's path values from a matched pattern path.
func setPathValues(r *http.Request, pattern string) {
	ps, as := strings.Split(strings.Trim(pattern, "/"), "/"), strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	for i, p := range ps {
		m := wildcard.FindStringSubmatch(p)
		if m == nil || m[0] != p || i >= len(as) {
			continue
		}
		if m[2] == "..." {
			r.SetPathValue(m[1], strings.Join(as[i:], "/"))
			return
		}
		r.SetPathValue(m[1], as[i])
	}
}

// Unclean reports a request path that proxies and applications are known to read differently: encoded slashes,
// backslashes and dots, dot segments, empty segments, and path parameters. Such a request is refused outright;
// passing it on could reach a gated handler under a name the gate did not match.
func Unclean(r *http.Request) bool {
	p := r.URL.EscapedPath()
	lp := strings.ToLower(p)
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || strings.ContainsAny(p, `\;`) {
		return true
	}
	for _, bad := range []string{"%2f", "%5c", "%2e", "%3b", "%00", "%25", "%20", "%09", "%0a", "%0d", "%3f", "%23"} {
		if strings.Contains(lp, bad) {
			return true
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// reserved are headers only the gate may set on what reaches the application.
var reserved = []string{gate.HeaderReceipt, gate.HeaderApproval, gate.HeaderEvidence, gate.HeaderCaptcha, "Signature", "Signature-Input", "Content-Digest"}
