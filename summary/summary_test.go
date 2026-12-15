package summary

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func req(method, target, ct, body string) (*http.Request, []byte) {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	return r, []byte(body)
}

func TestFormSummary(t *testing.T) {
	c, err := Compile(Template{Verb: "Pay ₹{{.form.amount}} to {{.form.payee}}", Risk: "payment",
		Fields: []Field{{Label: "Payee", Value: "{{.form.payee}}"}, {Label: "Ref", Value: "{{.query.ref}}"}}})
	if err != nil {
		t.Fatal(err)
	}
	r, b := req("POST", "/pay?ref=A1", "application/x-www-form-urlencoded; charset=utf-8", "amount=5000&payee=Acme+Ltd")
	s, err := c.Summarize(r, b)
	if err != nil || s.Verb != "Pay ₹5000 to Acme Ltd" || s.Fields[1].Value != "A1" || s.Risk != "payment" {
		t.Fatalf("%+v %v", s, err)
	}
	bad := map[string][2]string{
		"repeated field":  {"application/x-www-form-urlencoded", "amount=5000&payee=Acme&amount=1"},
		"missing field":   {"application/x-www-form-urlencoded", "amount=5000"},
		"wrong type":      {"application/json", `{"amount":5000,"payee":"Acme"}`},
		"semicolon":       {"application/x-www-form-urlencoded", "amount=5000;amount=1&payee=Acme"},
		"bad escape":      {"application/x-www-form-urlencoded", "amount=%zz&payee=Acme"},
		"no content type": {"", "amount=5000&payee=Acme"},
	}
	for name, c2 := range bad {
		r, b := req("POST", "/pay?ref=A1", c2[0], c2[1])
		if s, err := c.Summarize(r, b); err == nil {
			t.Errorf("%s: summarised as %+v", name, s)
		}
	}
	r, b = req("POST", "/pay?ref=A1&ref=B2", "application/x-www-form-urlencoded", "amount=5000&payee=Acme")
	if _, err := c.Summarize(r, b); err == nil {
		t.Error("a repeated query parameter was accepted")
	}
	r, b = req("POST", "/pay?ref=A1", "application/x-www-form-urlencoded", "amount=5000&payee=Acme")
	r.Header.Set("Content-Encoding", "gzip")
	if _, err := c.Summarize(r, b); err == nil {
		t.Error("an encoded body was summarised")
	}
}

func TestJSONSummaryIsStrict(t *testing.T) {
	c, err := Compile(Template{Verb: "Submit {{.json.form}} for {{.json.period}}", Risk: "submit",
		Fields: []Field{{Label: "Tax", Value: "{{.json.tax.amount}}"}, {Label: "Filing", Value: "{{.path.id}}"}}}, "id")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	var got string
	var gotErr error
	mux.HandleFunc("POST /filings/{id}/submit", func(w http.ResponseWriter, r *http.Request) {
		body := r.Header.Get("X-Body")
		s, err := c.Summarize(r, []byte(body))
		got, gotErr = s.Verb+"|"+strings.Join([]string{s.Fields[0].Value, s.Fields[1].Value}, "|"), err
		if err != nil {
			got = ""
		}
	})
	try := func(body string) (string, error) {
		r := httptest.NewRequest("POST", "/filings/F-17/submit", nil)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Body", body)
		got, gotErr = "", nil
		func() {
			defer func() { _ = recover() }()
			mux.ServeHTTP(httptest.NewRecorder(), r)
		}()
		return got, gotErr
	}
	if s, err := try(`{"form":"GSTR-3B","period":"Nov 2026","tax":{"amount":124000.50}}`); err != nil || s != "Submit GSTR-3B for Nov 2026|124000.50|F-17" {
		t.Fatalf("%q %v", s, err)
	}
	for name, body := range map[string]string{
		"duplicate member":                 `{"form":"GSTR-3B","period":"Nov","tax":{"amount":1},"form":"GSTR-1"}`,
		"duplicate nested member":          `{"form":"GSTR-3B","period":"Nov","tax":{"amount":1,"amount":2}}`,
		"missing member":                   `{"form":"GSTR-3B","tax":{"amount":1}}`,
		"object where a value is expected": `{"form":{"x":1},"period":"Nov","tax":{"amount":1}}`,
		"null":                             `{"form":null,"period":"Nov","tax":{"amount":1}}`,
		"trailing data":                    `{"form":"a","period":"Nov","tax":{"amount":1}} {"form":"b"}`,
		"not an object":                    `["a"]`,
		"not json":                         `form=a`,
	} {
		if s, err := try(body); err == nil && s != "" {
			t.Errorf("%s: summarised as %q", name, s)
		}
	}
}

func TestCompileRejectsBadTemplates(t *testing.T) {
	for _, tpl := range []Template{
		{},
		{Verb: "{{.form.a"},
		{Verb: "x", Fields: []Field{{Label: "", Value: "y"}}},
		{Verb: "x", Fields: []Field{{Label: "{{.form.a}}", Value: "y"}}},
		{Verb: "{{.form.a}} {{.json.b}}"},
	} {
		if _, err := Compile(tpl); err == nil {
			t.Errorf("%+v compiled", tpl)
		}
	}
}
