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
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/receipt"
)

// The three gated actions. Each summary is built here, on the server, from the request body the gate stores: the
// page never supplies the words a person approves.

// project is one of the pretend projects every person starts with.
type project struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Updated string `json:"updated"`
}

// projects is the fixed list every person starts with, and gets back on each sign-in.
var projects = []project{
	{ID: "atlas", Name: "Atlas", Updated: "2 hours ago"},
	{ID: "harbor", Name: "Harbor", Updated: "yesterday"},
	{ID: "juniper", Name: "Juniper", Updated: "last week"},
}

func projectByID(id string) (project, bool) {
	for _, p := range projects {
		if p.ID == id {
			return p, true
		}
	}
	return project{}, false
}

// member is another person in the signed-in person's workspace.
type member struct {
	ID    string
	Name  string
	Email string
}

var members = []member{
	{ID: "ben", Name: "Ben", Email: "ben@driftwood.example"},
	{ID: "carmen", Name: "Carmen", Email: "carmen@driftwood.example"},
}

func memberByID(id string) (member, bool) {
	for _, m := range members {
		if m.ID == id {
			return m, true
		}
	}
	return member{}, false
}

// workspaceName is the name of the workspace the signed-in person owns.
func workspaceName(subject string) string { return subject + "'s workspace" }

func mediaType(r *http.Request) string {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return mt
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

// emailShape accepts a plain address: printable ASCII only, one "@", a dotted domain. It is a shape check for the
// demo, not a full address grammar.
var emailShape = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$`)

const maxEmail = 100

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

// parseDeleteProject reads a form body naming one project of the signed-in person's list.
func (s *Server) parseDeleteProject(r *http.Request, body []byte) (project, error) {
	vals, err := formValues(r, body, "project")
	if err != nil {
		return project{}, err
	}
	id, ok := plainText(vals.Get("project"), 40)
	if !ok {
		return project{}, errors.New("name a project")
	}
	p, ok := projectByID(id)
	if !ok {
		return project{}, errors.New("there is no such project")
	}
	who, err := s.identity(r)
	if err != nil {
		return project{}, err
	}
	if !s.hasProject(who.Subject, p.ID) {
		return project{}, errors.New("that project was already deleted")
	}
	return p, nil
}

func (s *Server) summarizeDeleteProject(r *http.Request, body []byte) (gate.Summary, error) {
	p, err := s.parseDeleteProject(r, body)
	if err != nil {
		return gate.Summary{}, err
	}
	return gate.Summary{
		Message: "Delete project " + p.Name + " permanently", Risk: "delete", Site: SiteName,
		Fields: []gate.Field{{Label: "Project", Value: p.Name}, {Label: "Effect", Value: "The project and everything in it is removed; this cannot be undone"}},
	}, nil
}

type newAdmin struct {
	Email   string `json:"email"`
	Project string `json:"project"`
}

// parseAddAdmin reads a JSON body: exactly one object with an email address and a project of the signed-in person's
// list, and nothing else.
func (s *Server) parseAddAdmin(r *http.Request, body []byte) (newAdmin, project, error) {
	if mediaType(r) != "application/json" {
		return newAdmin{}, project{}, errors.New("expected a JSON body")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var a newAdmin
	if err := dec.Decode(&a); err != nil {
		return newAdmin{}, project{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return newAdmin{}, project{}, errors.New("one JSON object expected")
	}
	if len(a.Email) > maxEmail || !emailShape.MatchString(a.Email) {
		return newAdmin{}, project{}, errors.New("enter an email address such as sam@example.com")
	}
	p, ok := projectByID(a.Project)
	if !ok {
		return newAdmin{}, project{}, errors.New("there is no such project")
	}
	who, err := s.identity(r)
	if err != nil {
		return newAdmin{}, project{}, err
	}
	if !s.hasProject(who.Subject, p.ID) {
		return newAdmin{}, project{}, errors.New("that project was deleted")
	}
	return a, p, nil
}

func (s *Server) summarizeAddAdmin(r *http.Request, body []byte) (gate.Summary, error) {
	a, p, err := s.parseAddAdmin(r, body)
	if err != nil {
		return gate.Summary{}, err
	}
	return gate.Summary{
		Message: "Add " + a.Email + " as an admin of " + p.Name, Risk: "change", Site: SiteName,
		Fields: []gate.Field{
			{Label: "Email", Value: a.Email},
			{Label: "Project", Value: p.Name},
			{Label: "Role", Value: "Admin: can change settings, add people and delete the project"},
		},
	}, nil
}

// parseTransfer reads a form body naming one member of the workspace.
func (s *Server) parseTransfer(r *http.Request, body []byte) (member, string, error) {
	vals, err := formValues(r, body, "member")
	if err != nil {
		return member{}, "", err
	}
	id, ok := plainText(vals.Get("member"), 40)
	if !ok {
		return member{}, "", errors.New("name a member")
	}
	m, ok := memberByID(id)
	if !ok {
		return member{}, "", errors.New("there is no such member")
	}
	who, err := s.identity(r)
	if err != nil {
		return member{}, "", err
	}
	return m, who.Subject, nil
}

func (s *Server) summarizeTransfer(r *http.Request, body []byte) (gate.Summary, error) {
	m, subject, err := s.parseTransfer(r, body)
	if err != nil {
		return gate.Summary{}, err
	}
	return gate.Summary{
		Message: "Transfer ownership of " + workspaceName(subject) + " to " + m.Name, Risk: "change", Site: SiteName,
		Fields: []gate.Field{
			{Label: "Workspace", Value: workspaceName(subject)},
			{Label: "New owner", Value: m.Name + " (" + m.Email + ")"},
			{Label: "Effect", Value: m.Name + " controls the workspace, including who else can use it"},
		},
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
	text := what + " — approved with " + rv.ApproverWords
	s.record(subject, text, rv)
	writeJSON(w, http.StatusOK, map[string]any{"message": text, "receipt": rv})
}

// readReleased reads the body of a released request, or writes an error.
func readReleased(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unreadable body"})
		return nil, false
	}
	return body, true
}

func (s *Server) deleteProject(w http.ResponseWriter, r *http.Request) {
	rv, subject, ok := s.released(w, r)
	if !ok {
		return
	}
	body, ok := readReleased(w, r)
	if !ok {
		return
	}
	p, err := s.parseDeleteProject(r, body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !s.removeProject(subject, p.ID) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "that project was already deleted"})
		return
	}
	s.done(w, subject, "Deleted project "+p.Name+" permanently", rv)
}

func (s *Server) addAdmin(w http.ResponseWriter, r *http.Request) {
	rv, subject, ok := s.released(w, r)
	if !ok {
		return
	}
	body, ok := readReleased(w, r)
	if !ok {
		return
	}
	a, p, err := s.parseAddAdmin(r, body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.done(w, subject, "Added "+a.Email+" as an admin of "+p.Name, rv)
}

func (s *Server) transferOwnership(w http.ResponseWriter, r *http.Request) {
	rv, subject, ok := s.released(w, r)
	if !ok {
		return
	}
	body, ok := readReleased(w, r)
	if !ok {
		return
	}
	m, _, err := s.parseTransfer(r, body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.done(w, subject, "Transferred ownership of "+workspaceName(subject)+" to "+m.Name+" (demo: nothing really changed hands)", rv)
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

var approverWords = map[string]string{"passkey": "a passkey on this computer", "security-key": "a security key", "phone": "your phone"}

// tierWords say how strong an approval was, in plain words. The pages never number them.
var tierWords = map[gate.Tier]string{
	gate.TierFriction:        "Confirmed on this computer: strong friction, not proof of a separate device",
	gate.TierPresence:        "A touch on a registered, attested security key",
	gate.TierPresenceDisplay: "Approved on your phone, which showed the action: strong friction",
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
