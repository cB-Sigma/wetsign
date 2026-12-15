package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/httpsig"
)

// TagRelease is the RFC 9421 tag on what the gate forwards after approval.
const TagRelease = "wetsign-release"

// Config configures the in-path proxy.
type Config struct {
	// Gate must be built with Mode gate.ModeProxy.
	Gate *gate.Gate
	// Upstream is the application.
	Upstream *url.URL
	Routes   []Route
	// Key signs every released request (RFC 9421, with Content-Digest), so the application can refuse anything
	// that did not pass the gate. Without a key the application must be unreachable except through the gate.
	Key *httpsig.Key
	// PreserveHost sends the original Host to the application. Default: the upstream's host.
	PreserveHost bool
	// Transport reaches the upstream. Defaults to http.DefaultTransport.
	Transport http.RoundTripper
	Now       func() time.Time
}

// Proxy is the handler.
type Proxy struct {
	cfg   Config
	table *Table
	pass  *httputil.ReverseProxy
	now   func() time.Time
}

// New builds the proxy.
func New(cfg Config) (*Proxy, error) {
	if cfg.Gate == nil || cfg.Upstream == nil || cfg.Upstream.Host == "" {
		return nil, errors.New("proxy: a gate and an upstream are required")
	}
	if cfg.Gate.Mode() != gate.ModeProxy {
		return nil, errors.New("proxy: the gate must be built with Mode gate.ModeProxy, so that it keeps the bytes it forwards")
	}
	table, err := NewTable(cfg.Routes)
	if err != nil {
		return nil, err
	}
	if cfg.Transport == nil {
		cfg.Transport = http.DefaultTransport
	}
	p := &Proxy{cfg: cfg, table: table, now: cfg.Now}
	if p.now == nil {
		p.now = time.Now
	}
	p.pass = &httputil.ReverseProxy{
		Transport: cfg.Transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(cfg.Upstream)
			pr.SetXForwarded()
			if cfg.PreserveHost {
				pr.Out.Host = pr.In.Host
			}
			strip(pr.Out.Header)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			refuse(w, http.StatusBadGateway, "upstream_unavailable", "the application did not answer")
		},
	}
	return p, nil
}

func strip(h http.Header) {
	for _, k := range reserved {
		h.Del(k)
	}
	gate.StripOverrides(h)
}

func refuse(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": gate.ProblemRefused, "title": "Refused", "status": status, "detail": detail,
		"wetsign": map[string]any{"version": gate.ContractVersion, "code": code}})
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.cfg.Gate.Owns(r) {
		p.cfg.Gate.Handler().ServeHTTP(w, r)
		return
	}
	if BadMethod(r) {
		refuse(w, http.StatusBadRequest, "ambiguous_path", "the request method must be in upper case")
		return
	}
	if Unclean(r) {
		refuse(w, http.StatusBadRequest, "ambiguous_path", "this request path can be read in more than one way")
		return
	}
	route, gated, near := p.table.Match(r)
	if near {
		refuse(w, http.StatusBadRequest, "ambiguous_path", "this path is a variant of a gated path")
		return
	}
	if !gated {
		p.pass.ServeHTTP(w, r)
		return
	}
	body, den := p.cfg.Gate.ReadBody(w, r)
	if den != nil {
		den.Write(w)
		return
	}
	rel, den := p.cfg.Gate.Check(r, route, body)
	if den != nil {
		den.Write(w)
		return
	}
	p.forward(w, r, rel)
}

var hopByHop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// forward sends the stored action to the application. Method, target, content headers and body all come from the
// gate's own copy; from the retry it takes only the headers the action does not cover, such as the session cookie.
func (p *Proxy) forward(w http.ResponseWriter, retry *http.Request, rel *gate.Release) {
	target := *p.cfg.Upstream
	base := strings.TrimSuffix(target.EscapedPath(), "/")
	u, err := url.Parse(target.Scheme + "://" + target.Host + base + rel.Path)
	if err != nil {
		refuse(w, http.StatusBadGateway, "unavailable", "the stored action cannot be addressed")
		return
	}
	u.RawQuery = rel.Query
	out, err := http.NewRequestWithContext(retry.Context(), rel.Method, u.String(), bytes.NewReader(rel.Body))
	if err != nil {
		refuse(w, http.StatusBadGateway, "unavailable", "the stored action cannot be sent")
		return
	}
	for k, vs := range retry.Header {
		out.Header[k] = append([]string(nil), vs...)
	}
	for _, k := range hopByHop {
		out.Header.Del(k)
	}
	for _, k := range []string{"Content-Type", "Content-Encoding", "Content-Length", "Expect"} {
		out.Header.Del(k)
	}
	strip(out.Header)
	for _, h := range rel.Headers {
		if h.Value == "" {
			out.Header.Del(h.Label)
		} else {
			out.Header.Set(h.Label, h.Value)
		}
	}
	if rel.ContentType != "" {
		out.Header.Set("Content-Type", rel.ContentType)
	}
	if rel.ContentEncoding != "" {
		out.Header.Set("Content-Encoding", rel.ContentEncoding)
	}
	out.ContentLength = int64(len(rel.Body))
	if p.cfg.PreserveHost {
		out.Host = rel.Host
	}
	if ip, _, err := net.SplitHostPort(retry.RemoteAddr); err == nil {
		out.Header.Set("X-Forwarded-For", ip)
	}
	out.Header.Set("X-Forwarded-Host", rel.Host)
	proto := "http"
	if retry.TLS != nil {
		proto = "https"
	}
	out.Header.Set("X-Forwarded-Proto", proto)
	if rel.Receipt != "" {
		out.Header.Set(gate.HeaderReceipt, rel.Receipt)
	}
	// A request that passed without anyone being asked has no receipt, and is not signed as a release: the
	// application must not mistake it for an approved action.
	if p.cfg.Key != nil && !rel.Passed {
		out.Header.Set("Content-Digest", httpsig.ContentDigest(rel.Body))
		comps := []string{"@method", "@authority", "@path", "@query", "content-digest", "wetsign-receipt"}
		if rel.ContentType != "" {
			comps = append(comps, "content-type")
		}
		if rel.ContentEncoding != "" {
			comps = append(comps, "content-encoding")
		}
		for _, h := range rel.Headers {
			if h.Value != "" {
				comps = append(comps, h.Label)
			}
		}
		if err := httpsig.Sign(out, p.cfg.Key.Private, httpsig.Params{Components: comps, Created: p.now(), Expires: p.now().Add(time.Minute),
			KeyID: p.cfg.Key.ID, Tag: TagRelease, Nonce: rel.Claims.ID}); err != nil {
			refuse(w, http.StatusBadGateway, "unavailable", "the released request could not be signed")
			return
		}
	}
	res, err := p.cfg.Transport.RoundTrip(out)
	if err != nil {
		// The approval is consumed and the application's state is unknown. Say so; never retry on our own.
		refuse(w, http.StatusBadGateway, "upstream_unavailable", "the application did not answer; check whether the action was carried out before approving it again")
		return
	}
	defer res.Body.Close()
	for k, vs := range res.Header {
		w.Header()[k] = vs
	}
	for _, k := range hopByHop {
		w.Header().Del(k)
	}
	if rel.Claims.ID != "" {
		w.Header().Set("Wetsign-Receipt-Id", rel.Claims.ID)
	}
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
}
