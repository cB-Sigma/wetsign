// Package audit carries the gate's events to wherever the adopter already keeps logs. The default is one JSON
// object per line on standard output; wetsign keeps no audit store of its own.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

// Event names.
const (
	Challenged = "wetsign.challenged" // a gated request was refused with a challenge; the action is stored
	Started    = "wetsign.started"    // an approver was started for a challenge
	Approved   = "wetsign.approved"   // an approver reported an approval that met the requirement
	Rejected   = "wetsign.rejected"   // an approval attempt was refused (wrong signature, weak tier, denied by the human)
	Released   = "wetsign.released"   // the stored action was released for execution; carries the signed receipt
	Passed     = "wetsign.passed"     // a request on an ask-when-suspected route looked ordinary and ran without asking; carries the score
	Refused    = "wetsign.refused"    // a retry was refused (unknown, used or expired token, changed action, outage)
	Cancelled  = "wetsign.cancelled"
	Enrolled   = "wetsign.enrolled" // a credential was added to the built-in approver
	Removed    = "wetsign.removed"  // a credential was removed
)

// Event is one line of the audit stream.
type Event struct {
	Time     time.Time `json:"time"`
	Event    string    `json:"event"`
	Approval string    `json:"approval,omitempty"`
	Subject  string    `json:"subject,omitempty"`
	Method   string    `json:"method,omitempty"`
	Host     string    `json:"host,omitempty"`
	Path     string    `json:"path,omitempty"`
	// ActionDigest is the base64url action digest: it joins every event of one action.
	ActionDigest string `json:"action_digest,omitempty"`
	Message      string `json:"message,omitempty"`
	Approver     string `json:"approver,omitempty"`
	Tier         int    `json:"tier,omitempty"`
	Required     int    `json:"required_tier,omitempty"`
	Reason       string `json:"reason,omitempty"`
	// Score is the automation score of a request on an ask-when-suspected route, from 0 to 100.
	Score     *int   `json:"score,omitempty"`
	ReceiptID string `json:"receipt_id,omitempty"`
	// Receipt is the compact signed receipt, on a Released event.
	Receipt string `json:"receipt,omitempty"`
	// Credential names the built-in approver's credential on enrolment events (its ID, never key material).
	Credential string `json:"credential,omitempty"`
}

// Sink receives events. An error from Emit on a Released event refuses the action: nothing runs unrecorded.
type Sink interface {
	Emit(ctx context.Context, e Event) error
}

type jsonLines struct {
	mu sync.Mutex
	w  io.Writer
}

// JSONLines writes one JSON object per line to w.
func JSONLines(w io.Writer) Sink { return &jsonLines{w: w} }

func (s *jsonLines) Emit(_ context.Context, e Event) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.w.Write(b)
	return err
}

type multi []Sink

// Multi sends every event to every sink and reports all failures.
func Multi(sinks ...Sink) Sink { return multi(sinks) }

func (m multi) Emit(ctx context.Context, e Event) error {
	var errs []error
	for _, s := range m {
		if err := s.Emit(ctx, e); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Discard drops events. For tests.
var Discard Sink = discard{}

type discard struct{}

func (discard) Emit(context.Context, Event) error { return nil }
