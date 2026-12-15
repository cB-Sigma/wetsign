package config

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/cB-Sigma/wetsign/approver/byo"
	"github.com/cB-Sigma/wetsign/approver/duo"
	"github.com/cB-Sigma/wetsign/approver/oidc"
	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/audit/webhook"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/httpsig"
)

// externalApprovers builds the adapters for systems the adopter already runs. The OIDC adapter reads the
// provider's discovery document here, so a provider that is down at start is an error at start: the alternative
// would be an approver that is listed but can never work.
func externalApprovers(ctx context.Context, f *File, hop *httpsig.Key) ([]gate.Approver, []func(), error) {
	var out []gate.Approver
	for i, o := range f.Approvers.OIDC {
		c := oidc.Config{ID: o.ID, Label: o.Label, Issuer: o.Issuer, ClientID: o.ClientID, RedirectOrigin: f.Origins[0],
			Scopes: o.Scopes, ACRValues: o.ACRValues, ACRClaim: o.ACRClaim, AcceptAMR: o.AcceptAMR, SubjectClaim: o.SubjectClaim,
			Pinned: o.Pinned, UsePAR: o.PAR, Timeout: dur(o.Timeout)}
		if o.ClientSecretFile != "" {
			s, err := secret(o.ClientSecretFile)
			if err != nil {
				return nil, nil, fmt.Errorf("approvers.oidc[%d].client_secret_file: %w", i, err)
			}
			c.ClientSecret = s
		}
		a, err := oidc.New(ctx, c)
		if err != nil {
			return nil, nil, fmt.Errorf("approvers.oidc[%d]: %w", i, err)
		}
		out = append(out, a)
	}
	if d := f.Approvers.Duo; d != nil {
		if d.SecretKeyFile == "" {
			return nil, nil, errors.New("approvers.duo.secret_key_file is required")
		}
		sk, err := secret(d.SecretKeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("approvers.duo.secret_key_file: %w", err)
		}
		a, err := duo.New(duo.Config{ID: d.ID, APIHost: d.APIHost, IntegrationKey: d.IntegrationKey, SecretKey: sk, Timeout: dur(d.Timeout)})
		if err != nil {
			return nil, nil, fmt.Errorf("approvers.duo: %w", err)
		}
		out = append(out, a)
	}
	for i, b := range f.Approvers.BYO {
		c := byo.Config{ID: b.ID, Label: b.Label, BaseURL: b.URL, Tier: gate.Tier(b.Tier), Key: hop,
			RequireDifferentApprover: b.RequireDifferentApprover, Timeout: dur(b.Timeout)}
		if b.VerifyKey != "" {
			k, err := base64.RawURLEncoding.DecodeString(b.VerifyKey)
			if err != nil || len(k) != ed25519.PublicKeySize {
				return nil, nil, fmt.Errorf("approvers.byo[%d].verify_key is not a base64url Ed25519 public key", i)
			}
			c.VerifyKey = ed25519.PublicKey(k)
		}
		a, err := byo.New(ctx, c)
		if err != nil {
			return nil, nil, fmt.Errorf("approvers.byo[%d]: %w", i, err)
		}
		out = append(out, a)
	}
	return out, nil, nil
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
