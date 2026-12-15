package gate

import "fmt"

// Tier grades what an approval proves. Higher tiers prove strictly more; a weaker approval never satisfies a
// higher tier.
type Tier int

const (
	// TierNone is the zero value: nothing is proven. No approval is ever accepted at this tier.
	TierNone Tier = 0
	// TierFriction: the approval is fresh and bound to the action, but an agent driving the same desktop can
	// plausibly finish it (same-device passkey, unpinned identity provider step-up, a typed code).
	TierFriction Tier = 1
	// TierPresence: a physical act the desktop cannot perform (a touch on a security key, a biometric on a phone),
	// with no trusted display of the action.
	TierPresence Tier = 2
	// TierPresenceDisplay: the act happens on hardware that also shows the action.
	TierPresenceDisplay Tier = 3
)

func (t Tier) Valid() bool { return t >= TierFriction && t <= TierPresenceDisplay }

func (t Tier) String() string {
	switch t {
	case TierFriction:
		return "friction"
	case TierPresence:
		return "presence"
	case TierPresenceDisplay:
		return "presence-display"
	default:
		return fmt.Sprintf("invalid(%d)", int(t))
	}
}

// Assurance says how the gate knows a property of an approval.
type Assurance string

const (
	// AssuranceNone: the property is not claimed.
	AssuranceNone Assurance = "none"
	// Asserted: the property rests on configuration or on what another system says (an administrator's promise that
	// an identity provider policy means a security key, a phone page that any synced passkey could complete).
	Asserted Assurance = "asserted"
	// Verified: the gate checked the property cryptographically itself (an authenticator whose attestation chain it
	// verified at enrolment, a signature over the challenge it checked against a configured key).
	Verified Assurance = "verified"
)

func (a Assurance) rank() int {
	switch a {
	case Verified:
		return 2
	case Asserted:
		return 1
	default:
		return 0
	}
}

func minAssurance(a, b Assurance) Assurance {
	if a.rank() <= b.rank() {
		if a == "" {
			return AssuranceNone
		}
		return a
	}
	return b
}

// Grade is what one approval proved. It is written into the receipt as it is, so that an approval through an
// identity provider or a phone page carries an honest label.
type Grade struct {
	Tier Tier `json:"tier"`
	// Binding: how the approval is tied to this challenge. Verified when a signature over the challenge was checked
	// by the gate; asserted when another system echoed the challenge on an authenticated channel.
	Binding Assurance `json:"binding"`
	// Separation: how the gate knows the approving act happened on hardware the desktop cannot operate.
	Separation Assurance `json:"separation"`
	// Display: how the gate knows the human was shown the action off the desktop. Never verified: the web gives a
	// site no way to prove what a screen showed.
	Display Assurance `json:"display"`
}

// Requirement is what a route (possibly raised by policy) demands of an approval.
type Requirement struct {
	Tier Tier `json:"tier"`
	// VerifiedSeparation demands that device separation was verified by the gate itself. Today only an attested
	// hardware security key can meet it.
	VerifiedSeparation bool `json:"verified_separation,omitempty"`
}

// Satisfies reports whether g meets r. A grade with an invalid tier, or without any binding, satisfies nothing.
func (g Grade) Satisfies(r Requirement) bool {
	if !g.Tier.Valid() || !r.Tier.Valid() {
		return false
	}
	if g.Binding.rank() == 0 {
		return false
	}
	if g.Tier < r.Tier {
		return false
	}
	if r.VerifiedSeparation && g.Separation != Verified {
		return false
	}
	return true
}

// capTo lowers g so that it claims no more than limit. It never raises anything.
func (g Grade) capTo(limit Grade) Grade {
	out := g
	if out.Tier > limit.Tier {
		out.Tier = limit.Tier
	}
	out.Binding = minAssurance(g.Binding, limit.Binding)
	out.Separation = minAssurance(g.Separation, limit.Separation)
	out.Display = minAssurance(g.Display, limit.Display)
	// A tier is only as good as the properties under it.
	if out.Tier >= TierPresence && out.Separation.rank() == 0 {
		out.Tier = TierFriction
	}
	if out.Tier >= TierPresenceDisplay && out.Display.rank() == 0 {
		out.Tier = TierPresence
	}
	return out
}

// Raise returns the stricter of two requirements. Policy uses it: it can raise, never lower.
func (r Requirement) Raise(o Requirement) Requirement {
	out := r
	if o.Tier > out.Tier {
		out.Tier = o.Tier
	}
	out.VerifiedSeparation = r.VerifiedSeparation || o.VerifiedSeparation
	return out
}
