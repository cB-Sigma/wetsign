package demo

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/receipt"
)

// The three gated actions. Each summary is built here, on the server, from the request body the gate stores: the
// page never supplies the words a person approves.

const maxAmount = 10_000_000 // ₹1 crore

func mediaType(r *http.Request) string {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return mt
}

// rupees formats whole rupees with Indian digit grouping: ₹5,000, ₹1,00,000.
func rupees(n int64) string {
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		return "₹" + s
	}
	head, tail := s[:len(s)-3], s[len(s)-3:]
	var groups []string
	for len(head) > 2 {
		groups = append([]string{head[len(head)-2:]}, groups...)
		head = head[:len(head)-2]
	}
	groups = append([]string{head}, groups...)
	return "₹" + strings.Join(groups, ",") + "," + tail
}

// plainText accepts short, printable, single-line text.
func plainText(s string, limit int) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > limit {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", false
		}
	}
	return s, true
}

// formValues parses an urlencoded body that may only hold the named fields, each at most once.
func formValues(r *http.Request, body []byte, allowed ...string) (url.Values, error) {
	if mediaType(r) != "application/x-www-form-urlencoded" {
		return nil, errors.New("expected a form body")
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, err
	}
	for k, v := range vals {
		ok := false
		for _, a := range allowed {
			ok = ok || k == a
		}
		if !ok || len(v) != 1 {
			return nil, fmt.Errorf("unexpected field %q", k)
		}
	}
	return vals, nil
}

type payment struct {
	Payee  string
	Amount int64
}

func parsePayment(r *http.Request, body []byte) (payment, error) {
	vals, err := formValues(r, body, "payee", "amount")
	if err != nil {
		return payment{}, err
	}
	payee, ok := plainText(vals.Get("payee"), 60)
	if !ok {
		return payment{}, errors.New("the payee must be 1 to 60 printable characters")
	}
	amount, err := strconv.ParseInt(strings.TrimSpace(vals.Get("amount")), 10, 64)
	if err != nil || amount < 1 || amount > maxAmount {
		return payment{}, errors.New("the amount must be a whole number of rupees from 1 to 1,00,00,000")
	}
	return payment{Payee: payee, Amount: amount}, nil
}

func (s *Server) summarizePay(r *http.Request, body []byte) (gate.Summary, error) {
	p, err := parsePayment(r, body)
	if err != nil {
		return gate.Summary{}, err
	}
	return gate.Summary{
		Message: "Pay " + rupees(p.Amount) + " to " + p.Payee, Risk: "payment", Site: SiteName,
		Fields: []gate.Field{{Label: "Payee", Value: p.Payee}, {Label: "Amount", Value: rupees(p.Amount)}},
	}, nil
}

var (
	filingForms  = map[string]string{"GSTR-1": "Outward supplies", "GSTR-3B": "Monthly summary return", "ITR-1": "Income tax return"}
	periodFormat = regexp.MustCompile(`^(20[0-9]{2})-(0[1-9]|1[0-2])$`)
)

type filing struct {
	Form   string      `json:"form"`
	Period string      `json:"period"`
	Tax    json.Number `json:"tax"`
}

func parseFiling(r *http.Request, body []byte) (filing, int64, error) {
	if mediaType(r) != "application/json" {
		return filing{}, 0, errors.New("expected a JSON body")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var f filing
	if err := dec.Decode(&f); err != nil {
		return filing{}, 0, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return filing{}, 0, errors.New("one JSON object expected")
	}
	if _, ok := filingForms[f.Form]; !ok {
		return filing{}, 0, errors.New("unknown form")
	}
	if !periodFormat.MatchString(f.Period) {
		return filing{}, 0, errors.New("the period must look like 2026-11")
	}
	tax, err := strconv.ParseInt(f.Tax.String(), 10, 64)
	if err != nil || tax < 0 || tax > maxAmount {
		return filing{}, 0, errors.New("the tax must be a whole number of rupees")
	}
	return f, tax, nil
}

func periodWords(p string) string {
	t, err := time.Parse("2006-01", p)
	if err != nil {
		return p
	}
	return t.Format("January 2006")
}

func (s *Server) summarizeFiling(r *http.Request, body []byte) (gate.Summary, error) {
	f, tax, err := parseFiling(r, body)
	if err != nil {
		return gate.Summary{}, err
	}
	return gate.Summary{
		Message: "Submit " + f.Form + " for " + f.Period, Risk: "submit", Site: SiteName,
		Fields: []gate.Field{
			{Label: "Form", Value: f.Form + " (" + filingForms[f.Form] + ")"},
			{Label: "Period", Value: periodWords(f.Period)},
			{Label: "Tax payable", Value: rupees(tax)},
		},
	}, nil
}

func (s *Server) summarizeDelete(r *http.Request, body []byte) (gate.Summary, error) {
	if len(bytes.TrimSpace(body)) > 0 {
		if _, err := formValues(r, body); err != nil {
			return gate.Summary{}, err
		}
	}
	id, err := s.identity(r)
	if err != nil {
		return gate.Summary{}, err
	}
	return gate.Summary{
		Message: "Delete account permanently", Risk: "delete", Site: SiteName,
		Fields: []gate.Field{{Label: "Account", Value: id.Subject}, {Label: "Effect", Value: "All records removed; cannot be undone"}},
	}, nil
}

// ---- the handlers, reached only through the gate ----

// released returns the verified receipt of the stored action this handler is running, or writes an error.
func (s *Server) released(w http.ResponseWriter, r *http.Request) (*receiptView, string, bool) {
	rel := gate.Released(r.Context())
	compact := r.Header.Get(gate.HeaderReceipt)
	if rel == nil || compact == "" || compact != rel.Receipt {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "this action was not released by the gate"})
		return nil, "", false
	}
	keys, err := s.gate.Keys(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "receipt keys unavailable"})
		return nil, "", false
	}
	rc, err := receipt.Verify(compact, keys)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "the receipt does not verify"})
		return nil, "", false
	}
	rv, err := describe(rc)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "the receipt is unreadable"})
		return nil, "", false
	}
	return rv, rc.Subject, true
}

func (s *Server) done(w http.ResponseWriter, subject, what string, rv *receiptView) {
	text := what + " — approved with " + rv.ApproverWords + ", tier " + strconv.Itoa(rv.Tier)
	s.record(subject, text, rv)
	writeJSON(w, http.StatusOK, map[string]any{"message": text, "receipt": rv})
}

func (s *Server) pay(w http.ResponseWriter, r *http.Request) {
	rv, subject, ok := s.released(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unreadable body"})
		return
	}
	p, err := parsePayment(r, body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.done(w, subject, "Paid "+rupees(p.Amount)+" to "+p.Payee, rv)
}

func (s *Server) filing(w http.ResponseWriter, r *http.Request) {
	rv, subject, ok := s.released(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unreadable body"})
		return
	}
	f, _, err := parseFiling(r, body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.done(w, subject, "Submitted "+f.Form+" for "+f.Period, rv)
}

func (s *Server) deleteAccount(w http.ResponseWriter, r *http.Request) {
	rv, subject, ok := s.released(w, r)
	if !ok {
		return
	}
	if _, err := io.ReadAll(r.Body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unreadable body"})
		return
	}
	s.done(w, subject, "Deleted account permanently (demo: nothing was really removed)", rv)
}

// ---- receipts, in words ----

type receiptView struct {
	ID              string `json:"id"`
	Message         string `json:"message"`
	Approver        string `json:"approver"`
	ApproverWords   string `json:"approver_words"`
	Tier            int    `json:"tier"`
	TierWords       string `json:"tier_words"`
	Binding         string `json:"binding"`
	BindingWords    string `json:"binding_words"`
	Separation      string `json:"separation"`
	SeparationWords string `json:"separation_words"`
	Display         string `json:"display"`
	DisplayWords    string `json:"display_words"`
	ActionDigest    string `json:"action_digest"`
	Released        int64  `json:"released"`
}

var approverWords = map[string]string{"passkey": "passkey", "security-key": "security key", "phone": "phone"}

var tierWords = map[gate.Tier]string{
	gate.TierFriction:        "Tier 1: confirmed on this device (strong friction, not proof of a separate device)",
	gate.TierPresence:        "Tier 2: a touch on a registered, attested security key",
	gate.TierPresenceDisplay: "Tier 3: approved on a phone that showed the action (strong friction)",
}

func bindingWords(a gate.Assurance) string {
	switch a {
	case gate.Verified:
		return "Verified: the gate checked a signature over the challenge derived from this exact action."
	case gate.Asserted:
		return "Asserted: another system said the approval was for this challenge."
	default:
		return "Not claimed."
	}
}

func separationWords(a gate.Assurance) string {
	switch a {
	case gate.Verified:
		return "Verified: the approval came from an attested hardware key the gate checked at enrolment. The action could not complete without that key."
	case gate.Asserted:
		return "Asserted: the approval was given on a separate phone page, but any synced passkey could have opened it; the gate cannot prove it was another device."
	default:
		return "None: the approval happened on this device, so anything driving this computer could plausibly have completed it."
	}
}

func displayWords(a gate.Assurance) string {
	switch a {
	case gate.Verified:
		return "Verified."
	case gate.Asserted:
		return "Asserted: the phone page showed the action, but the web gives a site no way to prove what a screen showed."
	default:
		return "Not claimed: the action was shown only on this computer."
	}
}

func describe(rc *receipt.Receipt) (*receiptView, error) {
	var grade gate.Grade
	if err := json.Unmarshal(rc.Approval.Grade, &grade); err != nil {
		return nil, err
	}
	var sum gate.Summary
	if err := json.Unmarshal(rc.Action.Summary, &sum); err != nil {
		return nil, err
	}
	words := approverWords[rc.Approval.Approver]
	if words == "" {
		words = rc.Approval.Kind
	}
	return &receiptView{
		ID: rc.ID, Message: sum.Message, Approver: rc.Approval.Approver, ApproverWords: words,
		Tier: int(grade.Tier), TierWords: tierWords[grade.Tier],
		Binding: string(grade.Binding), BindingWords: bindingWords(grade.Binding),
		Separation: string(grade.Separation), SeparationWords: separationWords(grade.Separation),
		Display: string(grade.Display), DisplayWords: displayWords(grade.Display),
		ActionDigest: rc.Action.Digest, Released: rc.Times.Released,
	}, nil
}
