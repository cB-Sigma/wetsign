// Package receipt signs and verifies wetsign receipts: one compact JWS that says who approved what, when, and
// with which authenticator.
package receipt

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
)

// Type is the JWS "typ" of a receipt.
const Type = "wetsign-receipt+jws"

// Receipt is the signed payload. Structured parts owned by the gate (summary, grade, evidence) are carried as
// JSON so that this package depends on nothing.
type Receipt struct {
	ID       string `json:"jti"`
	Issuer   string `json:"iss"`
	IssuedAt int64  `json:"iat"`
	Subject  string `json:"sub"`

	Action    Action    `json:"action"`
	Challenge Challenge `json:"challenge"`
	Approval  Approval  `json:"approval"`
	Times     Times     `json:"times"`
	// Policy names the policy decision this release rests on, when a policy engine was asked.
	Policy string `json:"policy,omitempty"`
	// Mode says how the gate was deployed for this action: middleware, proxy or authorizer. In authorizer mode the
	// gate compared digests and could not itself forward the stored bytes.
	Mode string `json:"mode"`
}

type Action struct {
	Method          string          `json:"method"`
	Host            string          `json:"host"`
	Path            string          `json:"path"`
	Query           string          `json:"query"`
	ContentType     string          `json:"content_type"`
	ContentEncoding string          `json:"content_encoding"`
	ContentDigest   string          `json:"content_digest"` // RFC 9530 form: sha-256=:base64:
	ContentLength   int64           `json:"content_length"`
	Summary         json.RawMessage `json:"summary"`
	Headers         []Header        `json:"headers,omitempty"` // the request headers the route binds
	Digest          string          `json:"digest"`            // base64url of the action digest
	DigestAlg       string          `json:"digest_alg"`        // wetsign-action-v1
}

// Header is one bound request header: lower-case name, values joined by ", ".
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Challenge struct {
	ID    string `json:"id"`
	Nonce string `json:"nonce"` // base64url
	Value string `json:"value"` // base64url; SHA-256(label || 0x00 || nonce || action digest)
	Alg   string `json:"alg"`   // wetsign-challenge-v1
}

type Approval struct {
	Approver string          `json:"approver"`
	Kind     string          `json:"kind"`
	Grade    json.RawMessage `json:"grade"`
	Required json.RawMessage `json:"required"`
	// Evidence is what the approver returned. For a WebAuthn approval it holds the raw assertion, so that anyone
	// with the credential's public key can check the approval again without trusting the gate's key.
	Evidence json.RawMessage `json:"evidence,omitempty"`
}

type Times struct {
	Requested int64 `json:"requested"`
	Approved  int64 `json:"approved"`
	Released  int64 `json:"released"`
}

// JWK is a public key as served at the gate's keys endpoint.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y,omitempty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

// Key signs receipts. The default is a key the gate generates; Vault or OpenBao Transit is the other built-in.
type Key interface {
	// Public returns the public half. It is asked before every signature, so a rotated remote key is picked up.
	Public(ctx context.Context) (JWK, error)
	// Sign returns the JWS signature over input for the key Public describes: 64 bytes for EdDSA, r||s for ES256.
	Sign(ctx context.Context, input []byte) ([]byte, error)
}

var b64 = base64.RawURLEncoding

// Sign produces the compact JWS for r. The signature is verified against the key's own public half before it is
// returned: a receipt nobody can verify is not a receipt, and without a receipt the gate releases nothing.
func Sign(ctx context.Context, key Key, r Receipt) (string, error) {
	pub, err := key.Public(ctx)
	if err != nil {
		return "", fmt.Errorf("receipt key: %w", err)
	}
	if pub.Kid == "" || (pub.Alg != "EdDSA" && pub.Alg != "ES256") {
		return "", errors.New("receipt key: unusable public key")
	}
	header, err := json.Marshal(map[string]string{"alg": pub.Alg, "kid": pub.Kid, "typ": Type})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
	sig, err := key.Sign(ctx, []byte(input))
	if err != nil {
		return "", fmt.Errorf("receipt signing: %w", err)
	}
	if err := verifySig(pub, []byte(input), sig); err != nil {
		return "", fmt.Errorf("receipt signing: the signature does not verify: %w", err)
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// Verify checks a compact receipt against a set of public keys and returns its payload.
func Verify(compact string, keys []JWK) (*Receipt, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return nil, errors.New("receipt: not a compact JWS")
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("receipt: bad header")
	}
	var h struct {
		Alg  string `json:"alg"`
		Kid  string `json:"kid"`
		Typ  string `json:"typ"`
		Crit []any  `json:"crit"`
	}
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, errors.New("receipt: bad header")
	}
	if h.Typ != Type || len(h.Crit) != 0 {
		return nil, errors.New("receipt: not a wetsign receipt")
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("receipt: bad signature encoding")
	}
	for _, k := range keys {
		if k.Kid != h.Kid || k.Alg != h.Alg {
			continue
		}
		if err := verifySig(k, []byte(parts[0]+"."+parts[1]), sig); err != nil {
			return nil, err
		}
		pb, err := b64.DecodeString(parts[1])
		if err != nil {
			return nil, errors.New("receipt: bad payload")
		}
		var r Receipt
		if err := json.Unmarshal(pb, &r); err != nil {
			return nil, errors.New("receipt: bad payload")
		}
		return &r, nil
	}
	return nil, errors.New("receipt: no key matches")
}

func verifySig(k JWK, input, sig []byte) error {
	switch {
	case k.Alg == "EdDSA" && k.Kty == "OKP" && k.Crv == "Ed25519":
		x, err := b64.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return errors.New("receipt: bad Ed25519 key")
		}
		if !ed25519.Verify(ed25519.PublicKey(x), input, sig) {
			return errors.New("receipt: signature does not verify")
		}
		return nil
	case k.Alg == "ES256" && k.Kty == "EC" && k.Crv == "P-256":
		x, err1 := b64.DecodeString(k.X)
		y, err2 := b64.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 || len(sig) != 64 {
			return errors.New("receipt: bad P-256 key or signature")
		}
		// ParseUncompressedPublicKey refuses a point that is not on the curve (or a coordinate out of range).
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return errors.New("receipt: bad P-256 key")
		}
		d := sha256.Sum256(input)
		if !ecdsa.Verify(pub, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return errors.New("receipt: signature does not verify")
		}
		return nil
	}
	return errors.New("receipt: unsupported key")
}

// LocalKey is an Ed25519 key held by the gate. Without a file it lives in memory and a restart makes a new one,
// which is the safe standalone default; verifiers fetch the public half from the keys endpoint.
type LocalKey struct {
	priv ed25519.PrivateKey
	jwk  JWK
}

// NewLocalKey generates a fresh key.
func NewLocalKey() (*LocalKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return localKey(priv), nil
}

// LoadLocalKey reads a PKCS#8 PEM Ed25519 private key from a file only its owner may read.
func LoadLocalKey(path string) (*LocalKey, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("receipt key %s must be readable by its owner only", path)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: path is the operator-configured receipt key file, not request input
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("receipt key: no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("receipt key: not a PKCS#8 private key")
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("receipt key: not an Ed25519 key")
	}
	return localKey(priv), nil
}

func localKey(priv ed25519.PrivateKey) *LocalKey {
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	return &LocalKey{priv: priv, jwk: JWK{
		Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(pub),
		Kid: b64.EncodeToString(sum[:8]), Alg: "EdDSA", Use: "sig",
	}}
}

func (k *LocalKey) Public(context.Context) (JWK, error) { return k.jwk, nil }

func (k *LocalKey) Sign(_ context.Context, input []byte) ([]byte, error) {
	return ed25519.Sign(k.priv, input), nil
}

// Signer exposes the raw key for other uses of the gate's identity (HTTP message signatures).
func (k *LocalKey) Signer() ed25519.PrivateKey { return k.priv }
