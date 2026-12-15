// Package summary builds an action's human-readable summary from configuration, for the deployment modes where
// the gate is not inside the application (in-path proxy, authorizer).
//
// The gate binds the raw bytes of a request, but a summary is built from a parse of them. If the gate and the
// application could read the same bytes differently, the human would approve one thing and the application would
// do another. So this parser is strict: a body with duplicate keys, a value of the wrong shape, or a field the
// template names but the request lacks, is refused, never guessed at.
package summary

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
	"text/template"

	"github.com/cB-Sigma/wetsign/gate"
)

// Field is one labelled line; both parts are templates.
type Field struct {
	Label string `yaml:"label" json:"label"`
	Value string `yaml:"value" json:"value"`
}

// Template describes one route's summary. Message and field values are Go text templates over:
//
//	.form   the fields of an application/x-www-form-urlencoded body
//	.json   the members of a JSON object body (nested objects by dotted access; numbers as written)
//	.query  the query parameters
//	.path   the wildcards of the route pattern
//
// A name that is missing, repeated, or not a plain value is an error, and an error refuses the request.
type Template struct {
	Message string  `yaml:"message" json:"message"`
	Risk    string  `yaml:"risk" json:"risk"`
	Fields  []Field `yaml:"fields" json:"fields"`
	// AllowUnshownBody lets a route whose summary reads nothing from the body accept a body all the same. Without
	// it such a request is refused: a body the summary cannot show is a parameter the human never sees.
	AllowUnshownBody bool `yaml:"allow_unshown_body" json:"allow_unshown_body"`
}

// Compiled is a parsed Template.
type Compiled struct {
	message *template.Template
	risk    string
	fields  []compiledField
	form    bool
	json    bool
	wild    []string
	anyBody bool
}

// unshowable marks a value that cannot be shown as one plain value. Printing it leaves a marker render refuses.
type unshowable struct{}

const marker = "\x00wetsign-unshowable\x00"

func (unshowable) String() string { return marker }

var plainNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)

// paramName is the only shape of parameter name every parser reads alike. Brackets, dots and spaces are folded
// or nested by some frameworks and kept by others.
var paramName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// fold maps a name to the form under which a case-insensitive reader would see it.
func fold(s string) string { return strings.ToLower(strings.ToUpper(s)) }

// mediaType accepts the bare type, or the type with charset=utf-8 and nothing else. Any other parameter may
// change how the application decodes the bytes the gate hashed.
func mediaType(header string) (string, error) {
	mt, params, err := mime.ParseMediaType(header)
	if err != nil {
		return "", errors.New("summary: unreadable Content-Type")
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return "", errors.New("summary: only charset=utf-8 is accepted on a gated request")
		}
	}
	return mt, nil
}

type compiledField struct {
	label string
	value *template.Template
}

// A template reads the body through .form or .json at the start of a field chain.
var (
	usesForm = regexp.MustCompile(`(^|[^.\w])\.form\b`)
	usesJSON = regexp.MustCompile(`(^|[^.\w])\.json\b`)
)

func parse(name, text string) (*template.Template, error) {
	return template.New(name).Option("missingkey=error").Funcs(template.FuncMap{}).Parse(text)
}

// Compile checks a template at start-up. wildcards are the names of the route pattern's wildcards, read from the
// request with PathValue.
func Compile(t Template, wildcards ...string) (*Compiled, error) {
	if strings.TrimSpace(t.Message) == "" {
		return nil, errors.New("summary: a message is required, in the action's own words (\"Pay {{.form.amount}} to {{.form.payee}}\")")
	}
	c := &Compiled{risk: t.Risk, wild: wildcards, anyBody: t.AllowUnshownBody}
	var err error
	if c.message, err = parse("message", t.Message); err != nil {
		return nil, fmt.Errorf("summary message: %w", err)
	}
	all := t.Message
	for _, f := range t.Fields {
		if strings.TrimSpace(f.Label) == "" || strings.Contains(f.Label, "{{") {
			return nil, errors.New("summary: a field needs a fixed label")
		}
		v, err := parse("field", f.Value)
		if err != nil {
			return nil, fmt.Errorf("summary field %q: %w", f.Label, err)
		}
		c.fields = append(c.fields, compiledField{label: f.Label, value: v})
		all += f.Value
	}
	c.form, c.json = usesForm.MatchString(all), usesJSON.MatchString(all)
	if c.form && c.json {
		return nil, errors.New("summary: a route reads its body as a form or as JSON, not both")
	}
	return c, nil
}

// Summarize returns the gate.Route function for this template.
func (c *Compiled) Summarize(r *http.Request, body []byte) (gate.Summary, error) {
	data := map[string]any{"form": map[string]any{}, "json": map[string]any{}, "query": map[string]any{}}
	path := map[string]any{}
	for _, w := range c.wild {
		path[w] = r.PathValue(w)
	}
	data["path"] = path
	q, err := single(r.URL.RawQuery)
	if err != nil {
		return gate.Summary{}, fmt.Errorf("query: %w", err)
	}
	data["query"] = q
	mt := ""
	if ct := r.Header.Get("Content-Type"); ct != "" {
		if mt, err = mediaType(ct); err != nil {
			return gate.Summary{}, err
		}
	}
	if r.Header.Get("Content-Encoding") != "" && (c.form || c.json) {
		return gate.Summary{}, errors.New("summary: an encoded body cannot be read for a summary")
	}
	top := map[string]bool{} // names the body carries at its top level, folded
	switch {
	case c.form:
		if mt != "application/x-www-form-urlencoded" {
			return gate.Summary{}, errors.New("summary: this route expects a form body")
		}
		f, err := single(string(body))
		if err != nil {
			return gate.Summary{}, fmt.Errorf("form: %w", err)
		}
		data["form"] = f
		for k := range f {
			top[fold(k)] = true
		}
	case c.json:
		if mt != "application/json" {
			return gate.Summary{}, errors.New("summary: this route expects a JSON body")
		}
		obj, err := StrictJSON(body)
		if err != nil {
			return gate.Summary{}, err
		}
		data["json"] = obj
		for k := range obj {
			top[fold(k)] = true
		}
	default:
		if len(body) > 0 && !c.anyBody {
			return gate.Summary{}, errors.New("summary: this route's summary shows nothing from the body, so a body is refused")
		}
	}
	// A name in both the query and the body is read from one by some frameworks and from the other by others.
	for k := range q {
		if top[fold(k)] {
			return gate.Summary{}, fmt.Errorf("summary: %q is in both the query and the body", k)
		}
	}
	out := gate.Summary{Risk: c.risk}
	if out.Message, err = render(c.message, data); err != nil {
		return gate.Summary{}, err
	}
	for _, f := range c.fields {
		v, err := render(f.value, data)
		if err != nil {
			return gate.Summary{}, err
		}
		out.Fields = append(out.Fields, gate.Field{Label: f.label, Value: v})
	}
	return out, nil
}

func render(t *template.Template, data any) (string, error) {
	var b bytes.Buffer
	if err := t.Execute(&b, data); err != nil {
		return "", fmt.Errorf("summary: %w", err)
	}
	s := b.String()
	// text/template prints a missing map member of a nested lookup as "<no value>" in some shapes; never show it.
	if strings.Contains(s, marker) || strings.Contains(s, "<no value>") || strings.Contains(s, "<nil>") || strings.Contains(s, "map[") {
		return "", errors.New("summary: a value the template needs is missing or is not a plain value")
	}
	return s, nil
}

// single parses urlencoded pairs and refuses a key that appears twice: two parsers may pick different ones.
func single(raw string) (map[string]any, error) {
	out := map[string]any{}
	if raw == "" {
		return out, nil
	}
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		if strings.Contains(pair, ";") {
			return nil, errors.New("a semicolon in a parameter is read differently by different parsers")
		}
		k, v, _ := strings.Cut(pair, "=")
		key, err1 := url.QueryUnescape(k)
		val, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			return nil, errors.New("malformed encoding")
		}
		if !paramName.MatchString(key) {
			return nil, fmt.Errorf("parameter name %q is read differently by different parsers", key)
		}
		for have := range out {
			if fold(have) == fold(key) {
				return nil, fmt.Errorf("parameter %q appears twice", key)
			}
		}
		out[key] = val
	}
	return out, nil
}

// StrictJSON decodes a JSON object, refusing duplicate member names at any depth, trailing data, and invalid
// UTF-8. Numbers are kept exactly as written.
func StrictJSON(body []byte) (map[string]any, error) {
	if !json.Valid(body) {
		return nil, errors.New("summary: the body is not valid JSON")
	}
	if !bytes.Equal(bytes.ToValidUTF8(body, nil), body) {
		return nil, errors.New("summary: the body is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	v, err := strictValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("summary: data after the JSON value")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("summary: the body is not a JSON object")
	}
	return obj, nil
}

func strictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, errors.New("summary: JSON nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("summary: malformed JSON")
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, errors.New("summary: malformed JSON")
				}
				key, _ := kt.(string)
				for have := range obj {
					// Go's own decoder, among others, matches member names without regard to case.
					if fold(have) == fold(key) {
						return nil, fmt.Errorf("summary: JSON member %q appears twice", key)
					}
				}
				val, err := strictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			_, err := dec.Token()
			return obj, err
		case '[':
			for dec.More() {
				if _, err := strictValue(dec, depth+1); err != nil {
					return nil, err
				}
			}
			_, err := dec.Token()
			// An array is valid JSON but is not one plain value: a template that prints it is refused.
			return unshowable{}, err
		}
		return nil, errors.New("summary: malformed JSON")
	case json.Number:
		// Only plain decimals are shown. 5e3 and 5000 are the same number and do not look it.
		if !plainNumber.MatchString(t.String()) {
			return unshowable{}, nil
		}
		return t.String(), nil
	case string:
		return t, nil
	default:
		// true, false and null.
		return unshowable{}, nil
	}
}
