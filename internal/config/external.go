package config

import (
	"context"
	"errors"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/httpsig"
)

// externalApprovers builds the adapters for systems the adopter already runs.
func externalApprovers(_ context.Context, f *File, _ *httpsig.Key) ([]gate.Approver, []func(), error) {
	if len(f.Approvers.OIDC) > 0 || f.Approvers.Duo != nil || len(f.Approvers.BYO) > 0 {
		return nil, nil, errors.New("approvers: oidc, duo and byo are not wired yet")
	}
	return nil, nil, nil
}

func webhookSink(string, time.Duration, *httpsig.Key) (audit.Sink, func(), error) {
	return nil, nil, errors.New("not wired yet")
}
