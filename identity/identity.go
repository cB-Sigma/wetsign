// Package identity holds the ready-made identity sources for the deployment modes where the gate is not inside
// the application. wetsign has no users: it asks what the adopter already runs.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

// Header trusts a header set by the authenticating proxy in front of the gate (oauth2-proxy, an ingress with
// OIDC, a service mesh). It is only safe when that proxy removes the header from client requests and nothing
// else can reach the gate. authTime names an optional header with the sign-in time as Unix seconds; without it
// enrolment in the built-in approver is refused.
func Header(subject, authTime string) (gate.IdentityFunc, error) {
	if subject == "" {
		return nil, errors.New("identity: a subject header is required")
	}
	return func(r *http.Request) (gate.Identity, error) {
		vals := r.Header.Values(subject)
		if len(vals) != 1 || strings.TrimSpace(vals[0]) == "" {
			return gate.Identity{}, errors.New("identity: no single subject header")
		}
		id := gate.Identity{Subject: strings.TrimSpace(vals[0])}
		if authTime != "" {
			if n, err := strconv.ParseInt(strings.TrimSpace(r.Header.Get(authTime)), 10, 64); err == nil && n > 0 {
				id.AuthTime = time.Unix(n, 0)
			}
		}
		return id, nil
	}, nil
}

// EndpointConfig configures Endpoint.
type EndpointConfig struct {
	// URL is asked with GET for every gated request. It answers 200 with JSON for a signed-in user and anything
	// else otherwise.
	URL string
	// Forward lists the request headers passed on. Default: Cookie and Authorization.
	Forward []string
	// SubjectField and AuthTimeField name the JSON members. Defaults: "sub" and "auth_time" (Unix seconds).
	SubjectField  string
	AuthTimeField string
	Timeout       time.Duration
	Client        *http.Client
}

// Endpoint asks the application (or its identity service) who a request belongs to, by forwarding the session's
// cookies to a "who am I" URL. This is the bring-your-own identity contract: one GET, one small JSON object.
// Any error, a non-200 answer or a missing subject refuses.
func Endpoint(cfg EndpointConfig) (gate.IdentityFunc, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("identity: %q is not a URL", cfg.URL)
	}
	if len(cfg.Forward) == 0 {
		cfg.Forward = []string{"Cookie", "Authorization"}
	}
	if cfg.SubjectField == "" {
		cfg.SubjectField = "sub"
	}
	if cfg.AuthTimeField == "" {
		cfg.AuthTimeField = "auth_time"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return func(r *http.Request) (gate.Identity, error) {
		ctx, cancel := context.WithTimeout(r.Context(), cfg.Timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL, nil)
		if err != nil {
			return gate.Identity{}, err
		}
		for _, h := range cfg.Forward {
			for _, v := range r.Header.Values(h) {
				req.Header.Add(h, v)
			}
		}
		req.Header.Set("Accept", "application/json")
		res, err := client.Do(req)
		if err != nil {
			return gate.Identity{}, errors.New("identity: the identity endpoint did not answer")
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return gate.Identity{}, errors.New("identity: not signed in")
		}
		var doc map[string]any
		if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&doc); err != nil {
			return gate.Identity{}, errors.New("identity: malformed answer")
		}
		sub, _ := doc[cfg.SubjectField].(string)
		if sub == "" {
			return gate.Identity{}, errors.New("identity: no subject in the answer")
		}
		id := gate.Identity{Subject: sub}
		if n, ok := doc[cfg.AuthTimeField].(float64); ok && n > 0 {
			id.AuthTime = time.Unix(int64(n), 0)
		}
		if name, ok := doc["name"].(string); ok {
			id.DisplayName = name
		}
		return id, nil
	}, nil
}
