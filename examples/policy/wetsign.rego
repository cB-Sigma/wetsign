# An example wetsign policy for Open Policy Agent.
#
# wetsign queries the document data.wetsign.decision (POST /v1/data/wetsign/decision) twice for every gated
# action: once before the challenge (input.phase == "challenge") and once just before release, with the approval
# the person gave (input.phase == "release", input.approval). The answer can only deny or raise the tier the
# route already demands; it can never lower it. An undefined document, a missing "allow" or an unknown key is a
# refusal.
#
# The result document:
#   allow                boolean, required. false denies the action.
#   required_tier        1, 2 or 3, optional. Raises the tier the approval must reach.
#   verified_separation  boolean, optional. true demands an approval on hardware the gate verified itself.
#   reason               string, optional. Kept with the decision.
package wetsign

# Subjects who may never run a gated action, whatever approval they bring.
blocked_subjects := {"mallory@example.com"}

# Payments above this amount need tier 3 (an approval on hardware that also shows the action). The route's
# summary must carry the amount as a plain number in a field labelled "amount".
payment_threshold := 10000

# Nothing to add: the route's own tier stands.
default decision := {"allow": true}

decision := {"allow": false, "reason": "this subject may not run gated actions"} if {
	input.subject in blocked_subjects
} else := {"allow": true, "required_tier": 3, "reason": "large payment"} if {
	large_payment
} else := {"allow": true, "required_tier": 2, "verified_separation": true, "reason": "delete"} if {
	input.action.risk == "delete"
}

# A payment whose amount is missing or not a plain number counts as large: a policy that cannot read the
# amount asks for more, not less.
large_payment if {
	input.action.risk == "payment"
	not amount_within_threshold
}

amount_within_threshold if {
	to_number(input.action.fields.amount) <= payment_threshold
}
