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
	c, err := Compile(Template{Message: "Pay ₹{{.form.amount}} to {{.form.payee}}", Risk: "payment",
		Fields: []Field{{Label: "Payee", Value: "{{.form.payee}}"}, {Label: "Ref", Value: "{{.query.ref}}"}}})
	if err != nil {
		t.Fatal(err)
	}
	r, b := req("POST", "/pay?ref=A1", "application/x-www-form-urlencoded; charset=utf-8", "amount=5000&payee=Acme+Ltd")
	s, err := c.Summarize(r, b)
	if err != nil || s.Message != "Pay ₹5000 to Acme Ltd" || s.Fields[1].Value != "A1" || s.Risk != "payment" {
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
	c, err := Compile(Template{Message: "Submit {{.json.form}} for {{.json.period}}", Risk: "submit",
		Fields: []Field{{Label: "Tax", Value: "{{.json.tax.amount}}"}, {Label: "Filing", Value: "{{.path.id}}"}}}, "id")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	var got string
	var gotErr error
	mux.HandleFunc("POST /filings/{id}/submit", func(_ http.ResponseWriter, r *http.Request) {
		body := r.Header.Get("X-Body")
		s, err := c.Summarize(r, []byte(body))
		got, gotErr = s.Message+"|"+strings.Join([]string{s.Fields[0].Value, s.Fields[1].Value}, "|"), err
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
		{Message: "{{.form.a"},
		{Message: "x", Fields: []Field{{Label: "", Value: "y"}}},
		{Message: "x", Fields: []Field{{Label: "{{.form.a}}", Value: "y"}}},
		{Message: "{{.form.a}} {{.json.b}}"},
	} {
		if _, err := Compile(tpl); err == nil {
			t.Errorf("%+v compiled", tpl)
		}
	}
}

// Requests that two parsers could read differently, or whose values are not one plain value, are refused.
func TestParserDisagreementsAreRefused(t *testing.T) {
	js, err := Compile(Template{Message: "Pay {{.json.amount}} to {{.json.payee}}"})
	if err != nil {
		t.Fatal(err)
	}
	form, _ := Compile(Template{Message: "Pay {{.form.amount}} to {{.form.payee}}"})
	query, _ := Compile(Template{Message: "Pay {{.query.amount}} to {{.query.payee}}"})
	fixed, _ := Compile(Template{Message: "Delete account permanently"})
	open, _ := Compile(Template{Message: "Delete account permanently", AllowUnshownBody: true})
	cases := []struct {
		name       string
		c          *Compiled
		target, ct string
		body       string
	}{
		{"JSON keys differing in case", js, "/pay", "application/json", `{"amount":5,"payee":"Acme","Amount":5000,"PAYEE":"Mallory"}`},
		{"charset other than utf-8", js, "/pay", "application/json; charset=utf-7", `{"amount":5,"payee":"Acme"}`},
		{"unknown media type parameter", js, "/pay", "application/json; profile=x", `{"amount":5,"payee":"Acme"}`},
		{"form charset", form, "/pay", "application/x-www-form-urlencoded; charset=ibm037", "amount=5&payee=Acme"},
		{"query and form carry the same name", form, "/pay?amount=5000", "application/x-www-form-urlencoded", "amount=5&payee=Acme"},
		{"query and JSON carry the same name", js, "/pay?Amount=5000", "application/json", `{"amount":5,"payee":"Acme"}`},
		{"body on a route that shows only the query", query, "/pay?amount=5&payee=Acme", "application/x-www-form-urlencoded", "amount=5000&payee=Mallory"},
		{"body on a route that shows nothing", fixed, "/account", "application/json", `{"account":"other"}`},
		{"array value", js, "/pay", "application/json", `{"amount":[5000],"payee":"Acme"}`},
		{"boolean value", js, "/pay", "application/json", `{"amount":true,"payee":"Acme"}`},
		{"exponent number", js, "/pay", "application/json", `{"amount":5e3,"payee":"Acme"}`},
		{"leading zero is not JSON", js, "/pay", "application/json", `{"amount":05,"payee":"Acme"}`},
		{"form names folded by PHP", form, "/pay", "application/x-www-form-urlencoded", "amount=5&payee=Acme&amount.inr=5000"},
		{"bracketed form name", form, "/pay", "application/x-www-form-urlencoded", "amount=5&payee=Acme&amount[]=5000"},
		{"form names differing in case", form, "/pay", "application/x-www-form-urlencoded", "amount=5&payee=Acme&Amount=5000"},
	}
	for _, c := range cases {
		r, b := req("POST", c.target, c.ct, c.body)
		if s, err := c.c.Summarize(r, b); err == nil {
			t.Errorf("%s: summarised as %q", c.name, s.Message)
		}
	}
	// What must still work.
	r, b := req("POST", "/pay", "application/json; charset=UTF-8", `{"amount":5000.50,"payee":"Acme","note":["a"],"ok":true}`)
	if s, err := js.Summarize(r, b); err != nil || s.Message != "Pay 5000.50 to Acme" {
		t.Fatalf("%q %v", s.Message, err)
	}
	r, b = req("DELETE", "/account", "", "")
	if _, err := fixed.Summarize(r, b); err != nil {
		t.Fatal(err)
	}
	r, b = req("POST", "/account", "application/json", `{"x":1}`)
	if _, err := open.Summarize(r, b); err != nil {
		t.Fatal(err)
	}
}
