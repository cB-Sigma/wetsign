package config

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cB-Sigma/wetsign/approver/builtin"
	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/authorizer"
	"github.com/cB-Sigma/wetsign/engine"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/httpsig"
	"github.com/cB-Sigma/wetsign/identity"
	"github.com/cB-Sigma/wetsign/policy/authzen"
	"github.com/cB-Sigma/wetsign/policy/opa"
	"github.com/cB-Sigma/wetsign/proxy"
	"github.com/cB-Sigma/wetsign/receipt"
	"github.com/cB-Sigma/wetsign/receipt/transit"
	pgstore "github.com/cB-Sigma/wetsign/store/postgres"
	redisstore "github.com/cB-Sigma/wetsign/store/redis"
)

// Server is what a configuration builds.
type Server struct {
	// Public serves the site-facing side: in proxy mode everything, in authorizer mode the gate's own endpoints.
	Public       http.Handler
	PublicListen string
	// Check is the authorizer's check endpoint, on its own address. Nil in proxy mode.
	Check       http.Handler
	CheckListen string
	Gate        *gate.Gate
	closers     []func()
}

// Close releases what Build opened.
func (s *Server) Close() {
	for i := len(s.closers) - 1; i >= 0; i-- {
		s.closers[i]()
	}
}

func secret(path string) (string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: path is an operator-configured secret file (*_file setting), not request input
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func dur(d Duration) time.Duration { return time.Duration(d) }

// Build turns a checked configuration into handlers. Redis, Vault, the policy engine and a bring-your-own
// approver are not contacted here: their outage refuses the requests that need them. Two things are done at
// start and fail it: the Postgres tables are created, and an OIDC provider's discovery document is read.
func Build(ctx context.Context, f *File, log *slog.Logger) (*Server, error) {
	srv := &Server{PublicListen: f.Listen}
	if srv.PublicListen == "" {
		srv.PublicListen = ":8080"
	}
	ok := false
	defer func() {
		if !ok {
			srv.Close()
		}
	}()

	var id gate.IdentityFunc
	var err error
	if f.Mode == "engine" {
		id = engine.Identity
	} else if h := f.Identity.Header; h != nil {
		id, err = identity.Header(h.Subject, h.AuthTime)
	} else {
		e := f.Identity.Endpoint
		id, err = identity.Endpoint(identity.EndpointConfig{URL: e.URL, Forward: e.Forward, SubjectField: e.SubjectField, AuthTimeField: e.AuthTimeField, Timeout: dur(e.Timeout)})
	}
	if err != nil {
		return nil, err
	}

	hop, err := hopKey(f.HopKeyFile)
	if err != nil {
		return nil, err
	}

	cfg := gate.Config{
		Site: f.Site, Identity: id, Prefix: f.Prefix, Origins: f.Origins, HopKey: hop,
		ChallengeTTL: dur(f.ChallengeTTL), RedeemWindow: dur(f.RedeemWindow), MaxBody: f.MaxBody, MaxPerMinute: f.MaxPerMinute,
		Mode: map[string]string{"proxy": gate.ModeProxy, "authorizer": gate.ModeAuthorizer, "engine": gate.ModeMiddleware}[f.Mode],
		Caps: map[string]gate.Tier{},
	}
	for k, v := range f.Caps {
		cfg.Caps[k] = gate.Tier(v)
	}

	// State.
	var pool *pgxpool.Pool
	if s := f.State; s != nil {
		if p := s.Postgres; p != nil {
			dsn := p.DSN
			if p.DSNFile != "" {
				if dsn, err = secret(p.DSNFile); err != nil {
					return nil, fmt.Errorf("state.postgres: %w", err)
				}
			}
			if pool, err = pgxpool.New(ctx, dsn); err != nil {
				return nil, errors.New("state.postgres: the connection string is not usable")
			}
			srv.closers = append(srv.closers, pool.Close)
			if s.Redis == nil {
				st, err := pgstore.New(ctx, pool, pgstore.Options{TablePrefix: p.Prefix})
				if err != nil {
					return nil, fmt.Errorf("state.postgres: %w", err)
				}
				if err := st.Migrate(ctx); err != nil {
					return nil, fmt.Errorf("state.postgres: %w", err)
				}
				cfg.Store = st
				// Expired rows are invisible but stay in the table until swept.
				sweepCtx, stop := context.WithCancel(context.Background())
				srv.closers = append(srv.closers, stop)
				go func() {
					t := time.NewTicker(10 * time.Minute)
					defer t.Stop()
					for {
						select {
						case <-sweepCtx.Done():
							return
						case <-t.C:
							if _, err := st.Sweep(sweepCtx); err != nil && sweepCtx.Err() == nil {
								log.Warn("sweeping expired approvals failed", "error", err.Error())
							}
						}
					}
				}()
			}
		}
		if r := s.Redis; r != nil {
			o := redisstore.Options{Addrs: []string{r.Address}, Username: r.Username, DB: r.DB, KeyPrefix: r.KeyPrefix}
			if r.PasswordFile != "" {
				if o.Password, err = secret(r.PasswordFile); err != nil {
					return nil, fmt.Errorf("state.redis: %w", err)
				}
			}
			if r.TLS {
				o.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			st, err := redisstore.New(o)
			if err != nil {
				return nil, fmt.Errorf("state.redis: %w", err)
			}
			srv.closers = append(srv.closers, func() { _ = st.Close() })
			cfg.Store = st
		}
	}

	// Receipts.
	if r := f.Receipts; r != nil {
		cfg.Issuer = r.Issuer
		switch {
		case r.Transit != nil:
			t := r.Transit
			k, err := transit.New(transit.Options{Address: t.Address, Mount: t.Mount, KeyName: t.Key, TokenFile: t.TokenFile, Namespace: t.Namespace, Timeout: dur(t.Timeout)})
			if err != nil {
				return nil, fmt.Errorf("receipts.transit: %w", err)
			}
			cfg.ReceiptKey = k
		case r.KeyFile != "":
			k, err := receipt.LoadLocalKey(r.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("receipts.key_file: %w", err)
			}
			cfg.ReceiptKey = k
		}
	}

	// Audit.
	sinks := []audit.Sink{}
	if a := f.Audit; a == nil || a.Stdout == nil || *a.Stdout {
		sinks = append(sinks, audit.JSONLines(os.Stdout))
	}
	if a := f.Audit; a != nil && a.Webhook != nil {
		sink, closer, err := webhookSink(a.Webhook.URL, dur(a.Webhook.Timeout), hop)
		if err != nil {
			return nil, fmt.Errorf("audit.webhook: %w", err)
		}
		srv.closers = append(srv.closers, closer)
		sinks = append(sinks, sink)
	}
	if len(sinks) == 0 {
		return nil, errors.New("audit: at least one sink is required; nothing runs unrecorded")
	}
	cfg.Audit = audit.Multi(sinks...)

	// Policy.
	if p := f.Policy; p != nil {
		if p.AuthZEN != nil {
			cfg.Policy, err = authzen.New(authzen.Config{URL: p.AuthZEN.URL, TokenFile: p.AuthZEN.TokenFile, Timeout: dur(p.AuthZEN.Timeout)})
		} else {
			cfg.Policy, err = opa.New(opa.Config{URL: p.OPA.URL, Path: p.OPA.Path, TokenFile: p.OPA.TokenFile, Timeout: dur(p.OPA.Timeout)})
		}
		if err != nil {
			return nil, fmt.Errorf("policy: %w", err)
		}
	}

	// Approvers.
	if b := f.Approvers.Builtin; b != nil {
		bc := builtin.Config{RPID: b.RPID, RPName: b.RPName, Origins: f.Origins, PhoneOrigin: b.PhoneOrigin,
			CoolDown: dur(b.CoolDown), NoCoolDown: b.NoCoolDown, FreshSignIn: dur(b.FreshSignIn), RefusePhoneInSignedInBrowser: b.RefusePhoneInSignedInBrowser,
			DisablePasskey: b.Passkey != nil && !*b.Passkey, DisablePhone: b.Phone != nil && !*b.Phone}
		if bc.RPName == "" {
			bc.RPName = f.Site
		}
		if hk := b.HardwareKeys; hk != nil {
			pem, err := os.ReadFile(hk.RootsFile)
			if err != nil {
				return nil, fmt.Errorf("approvers.builtin.hardware_keys.roots_file: %w", err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(pem) {
				return nil, errors.New("approvers.builtin.hardware_keys.roots_file holds no certificate")
			}
			bc.HardwareKeys = &builtin.HardwareKeys{Roots: roots, AAGUIDs: hk.AAGUIDs, RequireUserVerification: hk.RequireUserVerification}
		}
		switch b.Credentials {
		case "file":
			if bc.Credentials, err = builtin.OpenFileCredentials(b.CredentialsFile); err != nil {
				return nil, fmt.Errorf("approvers.builtin.credentials_file: %w", err)
			}
		case "postgres":
			cs, err := pgstore.NewCredentials(ctx, pool, pgstore.Options{TablePrefix: f.State.Postgres.Prefix})
			if err != nil {
				return nil, fmt.Errorf("approvers.builtin.credentials: %w", err)
			}
			if err := cs.Migrate(ctx); err != nil {
				return nil, fmt.Errorf("approvers.builtin.credentials: %w", err)
			}
			bc.Credentials = cs
		default:
			log.Warn("the built-in approver keeps credentials in memory: they are lost on restart and people must enrol again")
		}
		if b.NoCoolDown {
			log.Warn("no_cool_down is set: a newly added credential can approve at once. Do not use this in production")
		}
		bi, err := builtin.New(bc)
		if err != nil {
			return nil, err
		}
		cfg.Approvers = append(cfg.Approvers, bi.Approvers()...)
	}
	more, err := externalApprovers(ctx, f, hop)
	if err != nil {
		return nil, err
	}
	cfg.Approvers = append(cfg.Approvers, more...)
	if len(cfg.Approvers) == 0 {
		log.Warn("no approver is configured: every gated action will be refused")
	}
	for id := range cfg.Caps {
		found := false
		for _, a := range cfg.Approvers {
			found = found || a.Info().ID == id
		}
		if !found {
			return nil, fmt.Errorf("caps: no approver is called %q", id)
		}
	}

	// Scores for when: suspected.
	if cfg.RiskSources, err = scoreSources(f); err != nil {
		return nil, err
	}
	cfg.NoBuiltinEvidence = f.Score != nil && f.Score.Builtin != nil && !*f.Score.Builtin

	g, err := gate.New(cfg)
	if err != nil {
		return nil, err
	}
	srv.Gate = g

	routes := make([]proxy.Route, 0, len(f.Routes))
	for _, r := range f.Routes {
		routes = append(routes, proxy.Route{Pattern: r.Match, Summary: r.Template, BindHeaders: r.BindHeaders, When: r.When, Threshold: r.Threshold,
			Require: gate.Requirement{Tier: gate.Tier(r.Tier), VerifiedSeparation: r.VerifiedSeparation}})
	}
	if f.Mode == "engine" {
		e, err := engine.New(g, f.EngineSecret)
		if err != nil {
			return nil, err
		}
		srv.Public = e
		if f.Listen == "" {
			srv.PublicListen = "127.0.0.1:0"
		}
		ok = true
		return srv, nil
	}
	if len(routes) == 0 {
		log.Warn("no route is gated: the gate passes everything through")
	}
	if f.Mode == "proxy" {
		up, err := url.Parse(f.Upstream)
		if err != nil || up.Host == "" || (up.Scheme != "http" && up.Scheme != "https") {
			return nil, fmt.Errorf("upstream %q is not a URL", f.Upstream)
		}
		p, err := proxy.New(proxy.Config{Gate: g, Upstream: up, Routes: routes, Key: hop, PreserveHost: f.PreserveHost})
		if err != nil {
			return nil, err
		}
		srv.Public = p
	} else {
		a, err := authorizer.New(authorizer.Config{Gate: g, Routes: routes, Dialect: f.Authorizer.Dialect, PathPrefix: f.Authorizer.PathPrefix})
		if err != nil {
			return nil, err
		}
		srv.Public, srv.Check, srv.CheckListen = g.Handler(), a, f.Authorizer.Listen
	}
	ok = true
	return srv, nil
}

func hopKey(path string) (*httpsig.Key, error) {
	if path == "" {
		return httpsig.NewKey()
	}
	k, err := httpsig.LoadKey(path)
	if err != nil {
		return nil, fmt.Errorf("hop_key_file: %w", err)
	}
	return k, nil
}
