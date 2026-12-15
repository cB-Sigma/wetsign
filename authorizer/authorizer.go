// Package authorizer is the external-authorizer deployment mode, for proxies whose authorization hook can show
// the gate the request body: Envoy ext_authz (HTTP service, with_request_body) and Traefik ForwardAuth
// (forwardBody, Traefik 3.3 or later).
//
// The proxy, not the gate, forwards the request, so the proxy must be set to remove a client-supplied
// Wetsign-Receipt and the spent Wetsign-Approval header; neither Envoy nor Traefik does so by default. The
// examples directory has the settings that were tested.
//
// It is the weakest of the three modes and says so in every receipt. The hook is a synchronous allow or deny, so
// the gate cannot forward its stored copy: on the retry it compares the digest of what the proxy shows it with
// the approved action, and the proxy then forwards the bytes itself. The guarantee rests on the proxy sending the
// authorizer the same bytes it forwards. Caddy's forward_auth never sends the body and nginx's auth_request is
// not documented to, so those use the in-path proxy mode.
package authorizer

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/proxy"
)

// Dialects.
const (
	Envoy   = "envoy"
	Traefik = "traefik"
)

// Config configures the authorizer endpoint.
type Config struct {
	// Gate must be built with Mode gate.ModeAuthorizer.
	Gate   *gate.Gate
	Routes []proxy.Route
	// Dialect is "envoy" or "traefik".
	Dialect string
	// PathPrefix is Envoy's path_prefix: the check request's path is this prefix followed by the original path.
	PathPrefix string
}

// Authorizer answers the proxy's check requests. It must be reachable by the proxy only: it believes what the
// check request says about the original request.
type Authorizer struct {
	cfg   Config
	table *proxy.Table
}

// New builds the handler.
func New(cfg Config) (*Authorizer, error) {
	if cfg.Gate == nil {
		return nil, errors.New("authorizer: a gate is required")
	}
	if cfg.Gate.Mode() != gate.ModeAuthorizer {
		return nil, errors.New("authorizer: the gate must be built with Mode gate.ModeAuthorizer")
	}
	if cfg.Dialect != Envoy && cfg.Dialect != Traefik {
		return nil, errors.New("authorizer: dialect must be envoy or traefik")
	}
	if cfg.PathPrefix != "" && (!strings.HasPrefix(cfg.PathPrefix, "/") || strings.HasSuffix(cfg.PathPrefix, "/")) {
		return nil, errors.New("authorizer: the path prefix starts with a slash and does not end with one")
	}
	table, err := proxy.NewTable(cfg.Routes)
	if err != nil {
		return nil, err
	}
	return &Authorizer{cfg: cfg, table: table}, nil
}

func refuse(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": gate.ProblemRefused, "title": "Refused", "status": status, "detail": detail,
		"wetsign": map[string]any{"version": gate.ContractVersion, "code": code}})
}

// original rebuilds the request the proxy is asking about.
func (a *Authorizer) original(r *http.Request) (*http.Request, error) {
	out := r.Clone(r.Context())
	switch a.cfg.Dialect {
	case Envoy:
		if strings.EqualFold(r.Header.Get("X-Envoy-Auth-Partial-Body"), "true") {
			return nil, errors.New("the proxy sent only part of the body")
		}
		raw := r.URL.EscapedPath()
		if a.cfg.PathPrefix != "" {
			rest, ok := strings.CutPrefix(raw, a.cfg.PathPrefix)
			if !ok || !strings.HasPrefix(rest, "/") {
				return nil, errors.New("the check request is not under the configured prefix")
			}
			raw = rest
		}
		u, err := url.ParseRequestURI(raw)
		if err != nil {
			return nil, errors.New("unreadable original path")
		}
		u.RawQuery = r.URL.RawQuery
		out.URL = u
	case Traefik:
		method, host, uri := r.Header.Get("X-Forwarded-Method"), r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Forwarded-Uri")
		if method == "" || host == "" || uri == "" ||
			len(r.Header.Values("X-Forwarded-Method")) != 1 || len(r.Header.Values("X-Forwarded-Host")) != 1 || len(r.Header.Values("X-Forwarded-Uri")) != 1 {
			return nil, errors.New("the check request does not describe the original request")
		}
		u, err := url.ParseRequestURI(uri)
		if err != nil || u.Host != "" {
			return nil, errors.New("unreadable original URI")
		}
		out.Method, out.Host, out.URL = strings.ToUpper(method), host, u
	}
	out.RequestURI = ""
	return out, nil
}

func (a *Authorizer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	orig, err := a.original(r)
	if err != nil {
		refuse(w, http.StatusForbidden, "unreadable_action", err.Error())
		return
	}
	if proxy.BadMethod(orig) || (a.cfg.Dialect == Traefik && r.Header.Get("X-Forwarded-Method") != orig.Method) {
		refuse(w, http.StatusBadRequest, "ambiguous_path", "the request method must be in upper case")
		return
	}
	if proxy.Unclean(orig) {
		refuse(w, http.StatusBadRequest, "ambiguous_path", "this request path can be read in more than one way")
		return
	}
	route, gated, near := a.table.Match(orig)
	if near {
		refuse(w, http.StatusBadRequest, "ambiguous_path", "this path is a variant of a gated path")
		return
	}
	if !gated {
		w.WriteHeader(http.StatusOK)
		return
	}
	body, den := a.cfg.Gate.ReadBody(w, r)
	if den != nil {
		den.Write(w)
		return
	}
	rel, den := a.cfg.Gate.Check(orig, route, body)
	if den != nil {
		den.Write(w)
		return
	}
	// Allowed. The proxy copies this header onto the request it forwards, so the application can check the
	// receipt, including the body digest, against what it received.
	if rel.Receipt != "" {
		w.Header().Set(gate.HeaderReceipt, rel.Receipt)
	}
	w.WriteHeader(http.StatusOK)
}
