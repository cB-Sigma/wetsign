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

// Template describes one route's summary. Verb and field values are Go text templates over:
//
//	.form   the fields of an application/x-www-form-urlencoded body
//	.json   the members of a JSON object body (nested objects by dotted access; numbers as written)
//	.query  the query parameters
//	.path   the wildcards of the route pattern
//
// A name that is missing, repeated, or not a plain value is an error, and an error refuses the request.
type Template struct {
	Verb   string  `yaml:"verb" json:"verb"`
	Risk   string  `yaml:"risk" json:"risk"`
	Fields []Field `yaml:"fields" json:"fields"`
}

// Compiled is a parsed Template.
type Compiled struct {
	verb   *template.Template
	risk   string
	fields []compiledField
	form   bool
	json   bool
	wild   []string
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
	if strings.TrimSpace(t.Verb) == "" {
		return nil, errors.New("summary: a verb is required, in the action's own words (\"Pay {{.form.amount}} to {{.form.payee}}\")")
	}
	c := &Compiled{risk: t.Risk, wild: wildcards}
	var err error
	if c.verb, err = parse("verb", t.Verb); err != nil {
		return nil, fmt.Errorf("summary verb: %w", err)
	}
	all := t.Verb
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
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Header.Get("Content-Encoding") != "" && (c.form || c.json) {
		return gate.Summary{}, errors.New("summary: an encoded body cannot be read for a summary")
	}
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
	case c.json:
		if mt != "application/json" {
			return gate.Summary{}, errors.New("summary: this route expects a JSON body")
		}
		obj, err := StrictJSON(body)
		if err != nil {
			return gate.Summary{}, err
		}
		data["json"] = obj
	}
	out := gate.Summary{Risk: c.risk}
	if out.Verb, err = render(c.verb, data); err != nil {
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
	if strings.Contains(s, "<no value>") || strings.Contains(s, "<nil>") || strings.Contains(s, "map[") {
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
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("parameter %q appears twice", key)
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
				if _, dup := obj[key]; dup {
					return nil, fmt.Errorf("summary: JSON member %q appears twice", key)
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
			arr := []any{}
			for dec.More() {
				val, err := strictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			_, err := dec.Token()
			return arr, err
		}
		return nil, errors.New("summary: malformed JSON")
	case json.Number:
		return t.String(), nil
	default:
		return tok, nil
	}
}
