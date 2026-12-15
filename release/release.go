// Package release is for the application behind the gate. It checks that a request really is an action the gate
// released: the RFC 9421 signature of the gate's key over the method, target, body digest and receipt, and a
// receipt that describes this very request.
//
// Without this check, "the application is only reachable through the gate" is a network promise. With it, a
// request that went around the gate is refused by the application itself.
package release

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/httpsig"
	"github.com/cB-Sigma/wetsign/receipt"
)

// Options say which gate is trusted.
type Options struct {
	// Keys are the gate's public keys, as served at its keys endpoint: the hop key that signs requests and the
	// key that signs receipts.
	Keys []receipt.JWK
	// MaxAge bounds the age of the signature. Default 60 seconds.
	MaxAge time.Duration
	// Seen is asked to remember a receipt ID; it returns false for one it has seen. The gate releases an action
	// once, and this is what lets the application refuse a captured request sent again. Without it, a request
	// captured between the gate and the application can be replayed until the signature expires: set it unless
	// that hop is private.
	Seen func(receiptID string, until time.Time) bool
	Now  func() time.Time
}

// Verify checks a request the application received, with its body read in full, and returns the receipt.
func Verify(r *http.Request, body []byte, o Options) (*receipt.Receipt, error) {
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	required := []string{"@method", "@authority", "@path", "@query", "content-digest", "wetsign-receipt"}
	if r.Header.Get("Content-Type") != "" {
		required = append(required, "content-type")
	}
	if r.Header.Get("Content-Encoding") != "" {
		required = append(required, "content-encoding")
	}
	v, err := httpsig.Verify(r, body, httpsig.VerifyOptions{
		Required: required, Tag: "wetsign-release", MaxAge: o.MaxAge, Now: o.Now,
		Key: func(id string) ed25519.PublicKey {
			for _, k := range o.Keys {
				if k.Kid == id && k.Kty == "OKP" && k.Crv == "Ed25519" && k.Use == "hop" {
					if x, err := base64.RawURLEncoding.DecodeString(k.X); err == nil {
						return ed25519.PublicKey(x)
					}
				}
			}
			return nil
		},
	})
	if err != nil {
		return nil, err
	}
	var receiptKeys []receipt.JWK
	for _, k := range o.Keys {
		if k.Use == "sig" {
			receiptKeys = append(receiptKeys, k)
		}
	}
	rc, err := receipt.Verify(r.Header.Get(gate.HeaderReceipt), receiptKeys)
	if err != nil {
		return nil, err
	}
	// The receipt must describe this request, not merely be a valid receipt for something.
	a := rc.Action
	path := r.URL.EscapedPath()
	switch {
	case a.Method != strings.ToUpper(r.Method), a.Path != path, a.Query != r.URL.RawQuery:
		return nil, errors.New("release: the receipt is for a different request")
	case a.ContentDigest != httpsig.ContentDigest(body), a.ContentLength != int64(len(body)):
		return nil, errors.New("release: the receipt is for a different body")
	case a.ContentType != r.Header.Get("Content-Type"), a.ContentEncoding != r.Header.Get("Content-Encoding"):
		return nil, errors.New("release: the receipt is for a different content type or encoding")
	case v.Nonce != rc.ID:
		return nil, errors.New("release: the signature and the receipt do not belong together")
	}
	// Bound headers must be covered by the signature and equal to what the receipt records.
	covered := map[string]bool{}
	for _, c := range v.Components {
		covered[c] = true
	}
	for _, h := range a.Headers {
		if strings.Join(r.Header.Values(h.Name), ", ") != h.Value || (h.Value != "" && !covered[h.Name]) {
			return nil, errors.New("release: a bound header differs from the receipt")
		}
	}
	if age := now.Unix() - rc.Times.Released; age > 120 || age < -60 {
		return nil, errors.New("release: the receipt is not fresh")
	}
	if o.Seen != nil && !o.Seen(rc.ID, now.Add(3*time.Minute)) {
		return nil, errors.New("release: this receipt was already used")
	}
	return rc, nil
}
