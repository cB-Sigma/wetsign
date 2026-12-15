package gate

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
)

// ErrUnsupported is returned by an approver for an operation it does not have (Complete on a server-polled
// approver, Poll on a browser-completed one).
var ErrUnsupported = errors.New("wetsign: operation not supported by this approver")

// ApproverInfo describes an approver to the gate and to the page.
type ApproverInfo struct {
	// ID names the approver in configuration, receipts and the wire contract.
	ID string `json:"id"`
	// Kind is the family: webauthn, webauthn-key, phone, oidc, duo, http.
	Kind  string `json:"kind"`
	Label string `json:"label"`
	// Max is the most this approver can ever prove. It is fixed in the adapter's code; configuration can lower it
	// (Config.Caps) and nothing can raise it.
	Max Grade `json:"max"`
}

// Session is what an approver is given about one approval. It never contains the request body and it cannot
// change the action: an approver answers one question only, whether a human approved this challenge.
type Session struct {
	ApprovalID   string
	Challenge    []byte
	ActionDigest []byte
	Action       Action
	Required     Requirement
	CreatedAt    time.Time
	ExpiresAt    time.Time
	// State is the approver's own data for this approval (a transaction ID, a PKCE verifier, the hash of a phone
	// token). The gate stores whatever the approver leaves here and shows it to no one else.
	State json.RawMessage
}

// Status of one approval attempt.
type Status string

const (
	StatusPending  Status = "pending"
	StatusApproved Status = "approved"
	StatusDenied   Status = "denied"
)

// Outcome is an approver's answer.
type Outcome struct {
	Status Status
	// Challenge is the challenge the approver actually verified (the bytes a signature covered, the nonce a token
	// echoed). The gate compares it with its own stored challenge and refuses on any difference, so an adapter
	// cannot approve by omission.
	Challenge []byte
	// Grade is what this approval proved. The gate lowers it to the approver's maximum and its configured cap.
	Grade Grade
	// Evidence goes into the receipt as it is. It must not contain secrets.
	Evidence json.RawMessage
	// Reason says why an attempt was denied.
	Reason string
}

// Approver is one way of asking a human. Implementations must fail closed: any doubt is an error or a denial,
// never an approval.
type Approver interface {
	Info() ApproverInfo
	// Usable reports whether this subject can use the approver now (has an eligible credential, is known to the
	// identity provider). It only shapes what the page offers.
	Usable(ctx context.Context, subject string) (bool, error)
	// Start begins an attempt and returns what the page needs to continue (WebAuthn request options, a URL to
	// open, a code to show). It may be called again to restart.
	Start(ctx context.Context, s *Session) (client any, err error)
	// Complete verifies a response relayed by a browser. Everything in response is untrusted: the signed-in page,
	// or whatever drives it, can post any JSON here through the gate's complete endpoint. An approver whose answer
	// arrives server to server (a webhook, a redirect) must make Complete able to tell that answer from a forgery,
	// for example by a secret only its own handler holds.
	Complete(ctx context.Context, s *Session, response json.RawMessage) (Outcome, error)
	// Poll asks the approver's own back end for the result.
	Poll(ctx context.Context, s *Session) (Outcome, error)
	// Cancel is best effort; the gate has already voided the challenge.
	Cancel(ctx context.Context, s *Session)
}

// Extension is implemented by approvers that need HTTP routes of their own under the gate's prefix (enrolment,
// a phone page, an identity provider's redirect). The handler is mounted at {prefix}x/{name}/ with that prefix
// stripped.
type Extension interface {
	Mount(h Host) (name string, handler http.Handler)
}

// Host is what the gate offers an extension.
type Host interface {
	// Identify runs the adopter's identity source.
	Identify(r *http.Request) (Identity, error)
	// SameOrigin reports whether a state-changing request comes from the gate's own pages.
	SameOrigin(r *http.Request) bool
	// Prefix is the public path the gate's endpoints are served under, ending in a slash.
	Prefix() string
	// Session returns the session of an approver that has been started for an approval.
	Session(ctx context.Context, approvalID, approverID string) (*Session, error)
	// Complete hands a response to the approver exactly as the gate's own complete endpoint does, for a caller
	// the approver itself authenticates (a phone that holds the approval's phone token, an identity provider's
	// redirect carrying the state). The approval's retry token still goes only to the session that asked.
	Complete(ctx context.Context, approvalID, approverID string, response json.RawMessage) (Status, error)
	// Store is the gate's store, for an extension's own short-lived state. Keys must start with "x:".
	Store() Store
	// Audit writes an event to the gate's audit sink.
	Audit(ctx context.Context, e audit.Event) error
	Now() time.Time
}

// Identity is who a request belongs to, as told by what the adopter already runs. wetsign has no users.
type Identity struct {
	// Subject is the stable identifier of the signed-in user.
	Subject     string
	DisplayName string
	// AuthTime is when the user last signed in interactively. Enrolling a credential demands a recent one; a zero
	// value means unknown and refuses enrolment.
	AuthTime time.Time
}

// IdentityFunc tells the gate who is signed in. An error or an empty subject refuses the request.
type IdentityFunc func(r *http.Request) (Identity, error)

// PolicyInput is what a policy engine is asked about.
type PolicyInput struct {
	Action       Action
	ActionDigest []byte
	// Baseline is the route's own requirement.
	Baseline Requirement
	// Approval is nil before approval and set on the second ask, just before release.
	Approval *PolicyApproval
}

type PolicyApproval struct {
	Approver   string
	Kind       string
	Grade      Grade
	ApprovedAt time.Time
}

// PolicyDecision can deny or raise. There is no field with which it could lower a requirement or allow what the
// route table refuses.
type PolicyDecision struct {
	Deny    bool
	Require Requirement
	// Ref identifies the decision in the engine's own logs; it is written into the receipt.
	Ref    string
	Reason string
}

// Policy is an optional external decision point. An error is a refusal.
type Policy interface {
	Evaluate(ctx context.Context, in PolicyInput) (PolicyDecision, error)
}
