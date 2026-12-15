package httpsig

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The Ed25519 test key of RFC 9421, appendix B.1.4.
func rfcKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	seed, err := base64.RawURLEncoding.DecodeString("n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU")
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if base64.RawURLEncoding.EncodeToString(pub) != "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs" {
		t.Fatal("test key does not match the RFC")
	}
	return priv, pub
}

func rfcRequest() *http.Request {
	r := httptest.NewRequest("POST", "http://example.com/foo?param=Value&Pet=dog", strings.NewReader(`{"hello": "world"}`))
	r.Header.Set("Date", "Tue, 20 Apr 2021 02:07:55 GMT")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Length", "18")
	return r
}

// RFC 9421, appendix B.2.6. Ed25519 is deterministic, so signing must reproduce the published signature.
func TestRFC9421VectorB26(t *testing.T) {
	priv, pub := rfcKey(t)
	r := rfcRequest()
	err := Sign(r, priv, Params{Label: "sig-b26", KeyID: "test-key-ed25519", Created: time.Unix(1618884473, 0),
		Components: []string{"date", "@method", "@path", "@authority", "content-type", "content-length"}})
	if err != nil {
		t.Fatal(err)
	}
	wantInput := `sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`
	wantSig := `sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:`
	if got := r.Header.Get("Signature-Input"); got != wantInput {
		t.Fatalf("Signature-Input:\n got %s\nwant %s", got, wantInput)
	}
	if got := r.Header.Get("Signature"); got != wantSig {
		t.Fatalf("Signature:\n got %s\nwant %s", got, wantSig)
	}
	v, err := Verify(r, nil, VerifyOptions{Label: "sig-b26", MaxAge: time.Hour, Now: func() time.Time { return time.Unix(1618884500, 0) },
		Key: func(id string) ed25519.PublicKey {
			if id == "test-key-ed25519" {
				return pub
			}
			return nil
		}, Required: []string{"@method", "@path"}})
	if err != nil || v.KeyID != "test-key-ed25519" {
		t.Fatal(err)
	}
}

func signed(t *testing.T, mut func(*Params)) (*http.Request, []byte, VerifyOptions) {
	t.Helper()
	priv, pub := rfcKey(t)
	body := []byte(`{"amount":5000}`)
	r := httptest.NewRequest("POST", "http://app.internal/pay?x=1", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Digest", ContentDigest(body))
	now := time.Unix(1_800_000_000, 0)
	p := Params{KeyID: "k1", Created: now, Tag: "wetsign-release", Nonce: "n1",
		Components: []string{"@method", "@authority", "@path", "@query", "content-type", "content-digest"}}
	if mut != nil {
		mut(&p)
	}
	if err := Sign(r, priv, p); err != nil {
		t.Fatal(err)
	}
	return r, body, VerifyOptions{Now: func() time.Time { return now.Add(5 * time.Second) }, Tag: "wetsign-release",
		Required: []string{"@method", "@authority", "@path", "@query", "content-digest"},
		Key: func(id string) ed25519.PublicKey {
			if id == "k1" {
				return pub
			}
			return nil
		}}
}

func TestVerifyAcceptsOnlyWhatWasSigned(t *testing.T) {
	r, body, o := signed(t, nil)
	if _, err := Verify(r, body, o); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(r *http.Request, body *[]byte, o *VerifyOptions){
		"changed body": func(r *http.Request, b *[]byte, o *VerifyOptions) { *b = []byte(`{"amount":9000}`) },
		"changed body and digest": func(r *http.Request, b *[]byte, o *VerifyOptions) {
			*b = []byte(`{"amount":9000}`)
			r.Header.Set("Content-Digest", ContentDigest(*b))
		},
		"changed method":    func(r *http.Request, b *[]byte, o *VerifyOptions) { r.Method = "DELETE" },
		"changed path":      func(r *http.Request, b *[]byte, o *VerifyOptions) { r.URL.Path = "/other" },
		"changed query":     func(r *http.Request, b *[]byte, o *VerifyOptions) { r.URL.RawQuery = "x=2" },
		"changed authority": func(r *http.Request, b *[]byte, o *VerifyOptions) { r.Host = "evil.internal" },
		"unknown key": func(r *http.Request, b *[]byte, o *VerifyOptions) {
			o.Key = func(string) ed25519.PublicKey { return nil }
		},
		"other purpose": func(r *http.Request, b *[]byte, o *VerifyOptions) { o.Tag = "wetsign-audit" },
		"too old": func(r *http.Request, b *[]byte, o *VerifyOptions) {
			o.Now = func() time.Time { return time.Unix(1_800_000_000, 0).Add(2 * time.Minute) }
		},
		"from the future": func(r *http.Request, b *[]byte, o *VerifyOptions) {
			o.Now = func() time.Time { return time.Unix(1_800_000_000, 0).Add(-5 * time.Minute) }
		},
		"requires more than was covered": func(r *http.Request, b *[]byte, o *VerifyOptions) { o.Required = append(o.Required, "wetsign-receipt") },
		"no signature":                   func(r *http.Request, b *[]byte, o *VerifyOptions) { r.Header.Del("Signature") },
		"two signatures with the label": func(r *http.Request, b *[]byte, o *VerifyOptions) {
			r.Header.Add("Signature-Input", r.Header.Get("Signature-Input"))
		},
		"another algorithm": func(r *http.Request, b *[]byte, o *VerifyOptions) {
			r.Header.Set("Signature-Input", r.Header.Get("Signature-Input")+`;alg="hmac-sha256"`)
		},
		"component parameter": func(r *http.Request, b *[]byte, o *VerifyOptions) {
			r.Header.Set("Signature-Input", strings.Replace(r.Header.Get("Signature-Input"), `"content-type"`, `"content-type";sf`, 1))
		},
		"second digest header": func(r *http.Request, b *[]byte, o *VerifyOptions) { r.Header.Add("Content-Digest", "sha-256=:AAAA:") },
	}
	for name, mut := range cases {
		r, body, o := signed(t, nil)
		mut(r, &body, &o)
		if _, err := Verify(r, body, o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An expired signature.
	r, body, o = signed(t, func(p *Params) { p.Expires = p.Created.Add(2 * time.Second) })
	if _, err := Verify(r, body, o); err == nil {
		t.Error("expired: accepted")
	}
	// A signature that does not cover the digest proves nothing about the body.
	r, body, o = signed(t, func(p *Params) { p.Components = []string{"@method", "@authority", "@path", "@query"} })
	if _, err := Verify(r, body, o); err == nil {
		t.Error("digest not covered: accepted")
	}
}

func TestSignRefusesWhatItCannotCover(t *testing.T) {
	priv, _ := rfcKey(t)
	r := httptest.NewRequest("GET", "http://a/b", nil)
	for _, comps := range [][]string{{"x-missing"}, {"@target-uri"}, {"Content-Type"}, {"@method", "@method"}, {}} {
		if err := Sign(r, priv, Params{KeyID: "k", Created: time.Now(), Components: comps}); err == nil {
			t.Errorf("%v: signed", comps)
		}
	}
}
