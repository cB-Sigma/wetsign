package httpsig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// Key is the gate's own identity on its server-to-server hops: what it forwards to the application, its calls to
// a bring-your-own approver, and audit webhooks. The public half is served at the gate's keys endpoint.
type Key struct {
	ID      string
	Private ed25519.PrivateKey
}

// NewKey generates a key. Its ID is derived from the public key.
func NewKey() (*Key, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return keyFrom(priv), nil
}

// LoadKey reads a PKCS#8 PEM Ed25519 private key from a file only its owner may read.
func LoadKey(path string) (*Key, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("signing key %s must be readable by its owner only", path)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: path is the operator-configured signing key file, not request input
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("signing key: no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("signing key: not a PKCS#8 private key")
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("signing key: not an Ed25519 key")
	}
	return keyFrom(priv), nil
}

func keyFrom(priv ed25519.PrivateKey) *Key {
	sum := sha256.Sum256(priv.Public().(ed25519.PublicKey))
	return &Key{ID: "hop-" + base64.RawURLEncoding.EncodeToString(sum[:8]), Private: priv}
}

// Public returns the public half.
func (k *Key) Public() ed25519.PublicKey { return k.Private.Public().(ed25519.PublicKey) }

// Lookup returns a key source for Verify that knows this one key.
func (k *Key) Lookup() func(string) ed25519.PublicKey {
	return func(id string) ed25519.PublicKey {
		if id == k.ID {
			return k.Public()
		}
		return nil
	}
}
