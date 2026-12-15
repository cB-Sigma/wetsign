package config

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/approver/byo"
	"github.com/cB-Sigma/wetsign/approver/duo"
	"github.com/cB-Sigma/wetsign/approver/oidc"
	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/audit/webhook"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/httpsig"
	"github.com/cB-Sigma/wetsign/score/hcaptcha"
	"github.com/cB-Sigma/wetsign/score/recaptcha"
	"github.com/cB-Sigma/wetsign/score/turnstile"
)

// externalApprovers builds the adapters for systems the adopter already runs. The OIDC adapter reads the
// provider's discovery document here, so a provider that is down at start is an error at start: the alternative
// would be an approver that is listed but can never work.
func externalApprovers(ctx context.Context, f *File, hop *httpsig.Key) ([]gate.Approver, error) {
	var out []gate.Approver
	for i, o := range f.Approvers.OIDC {
		c := oidc.Config{ID: o.ID, Label: o.Label, Issuer: o.Issuer, ClientID: o.ClientID, RedirectOrigin: f.Origins[0],
			Scopes: o.Scopes, ACRValues: o.ACRValues, ACRClaim: o.ACRClaim, AcceptAMR: o.AcceptAMR, SubjectClaim: o.SubjectClaim,
			Pinned: o.Pinned, UsePAR: o.PAR, Timeout: dur(o.Timeout)}
		if o.ClientSecretFile != "" {
			s, err := secret(o.ClientSecretFile)
			if err != nil {
				return nil, fmt.Errorf("approvers.oidc[%d].client_secret_file: %w", i, err)
			}
			c.ClientSecret = s
		}
		a, err := oidc.New(ctx, c)
		if err != nil {
			return nil, fmt.Errorf("approvers.oidc[%d]: %w", i, err)
		}
		out = append(out, a)
	}
	if d := f.Approvers.Duo; d != nil {
		if d.SecretKeyFile == "" {
			return nil, errors.New("approvers.duo.secret_key_file is required")
		}
		sk, err := secret(d.SecretKeyFile)
		if err != nil {
			return nil, fmt.Errorf("approvers.duo.secret_key_file: %w", err)
		}
		a, err := duo.New(duo.Config{ID: d.ID, APIHost: d.APIHost, IntegrationKey: d.IntegrationKey, SecretKey: sk, Timeout: dur(d.Timeout)})
		if err != nil {
			return nil, fmt.Errorf("approvers.duo: %w", err)
		}
		out = append(out, a)
	}
	for i, b := range f.Approvers.BYO {
		c := byo.Config{ID: b.ID, Label: b.Label, BaseURL: b.URL, Tier: gate.Tier(b.Tier), Key: hop,
			RequireDifferentApprover: b.RequireDifferentApprover, Timeout: dur(b.Timeout)}
		if b.VerifyKey != "" {
			k, err := base64.RawURLEncoding.DecodeString(b.VerifyKey)
			if err != nil || len(k) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("approvers.byo[%d].verify_key is not a base64url Ed25519 public key", i)
			}
			c.VerifyKey = ed25519.PublicKey(k)
		}
		a, err := byo.New(ctx, c)
		if err != nil {
			return nil, fmt.Errorf("approvers.byo[%d]: %w", i, err)
		}
		out = append(out, a)
	}
	return out, nil
}

// scoreHTTPClient is nil (each source makes its own client) except in tests, which point it at a fake.
var scoreHTTPClient *http.Client

// scoreSources builds the CAPTCHA score sources. None of them is contacted here: a service that is down refuses
// (scores 100) the requests that need it.
func scoreSources(f *File) ([]gate.RiskSource, error) {
	if f.Score == nil {
		return nil, nil
	}
	var out []gate.RiskSource
	for i, s := range f.Score.Sources {
		at := fmt.Sprintf("score.sources[%d]", i)
		var key string
		if s.SecretFile != "" {
			k, err := secret(s.SecretFile)
			if err != nil {
				return nil, fmt.Errorf("%s.secret_file: %w", at, err)
			}
			key = k
		} else {
			key = strings.TrimSpace(os.Getenv(s.SecretEnv))
		}
		if key == "" {
			return nil, fmt.Errorf("%s: the secret is empty", at)
		}
		var src gate.RiskSource
		var err error
		switch s.Type {
		case "recaptcha":
			src, err = recaptcha.New(recaptcha.Config{HTTPClient: scoreHTTPClient, Endpoint: s.Endpoint, Secret: key, Hostnames: s.Hostnames, Action: s.Action, MaxAge: dur(s.MaxAge), Timeout: dur(s.Timeout)})
		case "turnstile":
			src, err = turnstile.New(turnstile.Config{HTTPClient: scoreHTTPClient, Endpoint: s.Endpoint, Secret: key, Hostnames: s.Hostnames, Action: s.Action, MaxAge: dur(s.MaxAge), Timeout: dur(s.Timeout)})
		case "hcaptcha":
			src, err = hcaptcha.New(hcaptcha.Config{HTTPClient: scoreHTTPClient, Endpoint: s.Endpoint, Secret: key, SiteKey: s.SiteKey, Hostnames: s.Hostnames, Action: s.Action, MaxAge: dur(s.MaxAge), Timeout: dur(s.Timeout)})
		default:
			err = errors.New("unknown type")
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		out = append(out, src)
	}
	return out, nil
}

func webhookSink(url string, timeout time.Duration, hop *httpsig.Key) (audit.Sink, func(), error) {
	s, err := webhook.New(webhook.Config{URL: url, Key: hop, Timeout: timeout})
	if err != nil {
		return nil, nil, err
	}
	return s, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Close(ctx)
	}, nil
}
