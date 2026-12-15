// Package transit signs receipts with a key held in HashiCorp Vault or OpenBao Transit, so the private key never
// leaves the vault. It speaks the Transit HTTP API directly.
//
// Two key types are supported: ed25519 (receipts signed EdDSA) and ecdsa-p256 (ES256). Public reads the key's
// latest version and names it {key}-v{version}; Sign asks Transit to sign with exactly that version, so a rotated
// key is picked up (after at most the public-key cache time) and a receipt's kid always names the key that signed it.
//
// The key fails closed: a non-200 answer, a timeout, a malformed body, another key type, a signature made with
// another version or a signature of the wrong length or that does not verify is an error, and without a receipt
// the gate releases nothing. The token is sent only as the X-Vault-Token header to the configured address,
// redirects are not followed, and the token never appears in an error.
package transit

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cB-Sigma/wetsign/receipt"
)

// Defaults.
const (
	DefaultMount       = "transit"
	DefaultTimeout     = 5 * time.Second
	DefaultPublicCache = 30 * time.Second
)

// Options configures the key.
type Options struct {
	// Address is the base URL of Vault or OpenBao, for example https://vault.example.com:8200.
	Address string
	// Mount is the path the Transit engine is mounted at. Default "transit".
	Mount string
	// KeyName is the Transit key's name.
	KeyName string
	// Token authenticates the requests. Set Token or TokenFile, not both.
	Token string
	// TokenFile is read on every request, so a token renewed in the file (by an agent) is picked up.
	TokenFile string
	// Namespace is sent as X-Vault-Namespace when set.
	Namespace string
	// HTTPClient is used for the requests (redirects are never followed). Default: a plain client.
	HTTPClient *http.Client
	// Timeout bounds each request. Default 5 s.
	Timeout time.Duration
	// PublicCache is how long the public key is reused before it is read again. Default 30 s.
	PublicCache time.Duration
}

// Key implements receipt.Key.
type Key struct {
	base      string // address + /v1/ + mount
	name      string
	token     string
	tokenFile string
	namespace string
	client    *http.Client
	timeout   time.Duration
	cacheFor  time.Duration
	now       func() time.Time

	mu      sync.Mutex
	current *public
}

var _ receipt.Key = (*Key)(nil)

type public struct {
	jwk     receipt.JWK
	kind    string // ed25519 or ecdsa-p256
	version int
	ed      ed25519.PublicKey
	ec      *ecdsa.PublicKey
	fetched time.Time
}

var segment = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func validPath(p string, slashes bool) bool {
	parts := []string{p}
	if slashes {
		parts = strings.Split(p, "/")
	}
	for _, s := range parts {
		if !segment.MatchString(s) || s == "." || s == ".." {
			return false
		}
	}
	return true
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// New returns a Transit key. It does not contact the server.
func New(opts Options) (*Key, error) {
	u, err := url.Parse(opts.Address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("transit: address must be an http or https URL with a host and nothing after the path")
	}
	mount := strings.Trim(opts.Mount, "/")
	if mount == "" {
		mount = DefaultMount
	}
	if !validPath(mount, true) {
		return nil, fmt.Errorf("transit: invalid mount %q", opts.Mount)
	}
	if !validPath(opts.KeyName, false) {
		return nil, fmt.Errorf("transit: invalid key name %q", opts.KeyName)
	}
	if (opts.Token == "") == (opts.TokenFile == "") {
		return nil, errors.New("transit: set either a token or a token file")
	}
	if opts.Timeout < 0 || opts.PublicCache < 0 {
		return nil, errors.New("transit: timeouts must be positive")
	}
	k := &Key{
		base:      strings.TrimRight(u.String(), "/") + "/v1/" + mount,
		name:      opts.KeyName,
		token:     opts.Token,
		tokenFile: opts.TokenFile,
		namespace: opts.Namespace,
		timeout:   opts.Timeout,
		cacheFor:  opts.PublicCache,
		now:       time.Now,
	}
	if k.timeout == 0 {
		k.timeout = DefaultTimeout
	}
	if k.cacheFor == 0 {
		k.cacheFor = DefaultPublicCache
	}
	c := http.Client{}
	if opts.HTTPClient != nil {
		c = *opts.HTTPClient
	}
	c.CheckRedirect = noRedirect
	k.client = &c
	return k, nil
}

func (k *Key) readToken() (string, error) {
	if k.tokenFile == "" {
		return k.token, nil
	}
	raw, err := os.ReadFile(k.tokenFile)
	if err != nil {
		return "", fmt.Errorf("transit: read token file: %w", err)
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" || strings.ContainsAny(tok, "\r\n") {
		return "", errors.New("transit: the token file does not hold one token")
	}
	return tok, nil
}

// call sends one request and decodes the "data" object of a 200 answer into out.
func (k *Key) call(ctx context.Context, method, path string, body any, out any) error {
	tok, err := k.readToken()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, k.base+path, rd)
	if err != nil {
		return fmt.Errorf("transit: %w", err)
	}
	req.Header.Set("X-Vault-Token", tok)
	req.Header.Set("X-Vault-Request", "true")
	if k.namespace != "" {
		req.Header.Set("X-Vault-Namespace", k.namespace)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := k.client.Do(req)
	if err != nil {
		// The URL in a transport error holds no secret; the token is only a header.
		return fmt.Errorf("transit: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("transit: %s %s: read answer: %w", method, path, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("transit: %s %s: status %d%s", method, path, resp.StatusCode, vaultErrors(raw))
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || len(env.Data) == 0 || string(env.Data) == "null" {
		return fmt.Errorf("transit: %s %s: malformed answer", method, path)
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("transit: %s %s: malformed answer", method, path)
	}
	return nil
}

// vaultErrors returns the server's error messages, shortened, for an error string.
func vaultErrors(raw []byte) string {
	var e struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(raw, &e) != nil || len(e.Errors) == 0 {
		return ""
	}
	msg := strings.Join(e.Errors, "; ")
	if len(msg) > 200 {
		msg = msg[:200] + "..."
	}
	return ": " + msg
}

// Public returns the public half of the key's latest version.
func (k *Key) Public(ctx context.Context) (receipt.JWK, error) {
	p, err := k.public(ctx)
	if err != nil {
		return receipt.JWK{}, err
	}
	return p.jwk, nil
}

func (k *Key) public(ctx context.Context) (*public, error) {
	k.mu.Lock()
	cur := k.current
	k.mu.Unlock()
	if cur != nil && k.now().Sub(cur.fetched) < k.cacheFor {
		return cur, nil
	}
	p, err := k.fetch(ctx)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	k.current = p
	k.mu.Unlock()
	return p, nil
}

func (k *Key) fetch(ctx context.Context) (*public, error) {
	var d struct {
		Type          string `json:"type"`
		LatestVersion int    `json:"latest_version"`
		Keys          map[string]struct {
			PublicKey string `json:"public_key"`
		} `json:"keys"`
	}
	if err := k.call(ctx, http.MethodGet, "/keys/"+k.name, nil, &d); err != nil {
		return nil, err
	}
	if d.LatestVersion < 1 {
		return nil, errors.New("transit: the key has no version")
	}
	entry, ok := d.Keys[strconv.Itoa(d.LatestVersion)]
	if !ok || entry.PublicKey == "" {
		return nil, errors.New("transit: no public key for the latest version")
	}
	p := &public{kind: d.Type, version: d.LatestVersion, fetched: k.now()}
	kid := fmt.Sprintf("%s-v%d", k.name, d.LatestVersion)
	b64 := base64.RawURLEncoding
	switch d.Type {
	case "ed25519":
		raw, err := base64.StdEncoding.DecodeString(entry.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("transit: malformed Ed25519 public key")
		}
		p.ed = ed25519.PublicKey(raw)
		p.jwk = receipt.JWK{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(raw), Kid: kid, Alg: "EdDSA", Use: "sig"}
	case "ecdsa-p256":
		block, rest := pem.Decode([]byte(entry.PublicKey))
		if block == nil || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("transit: malformed P-256 public key")
		}
		pk, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, errors.New("transit: malformed P-256 public key")
		}
		ec, ok := pk.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P256() {
			return nil, errors.New("transit: not a P-256 public key")
		}
		e, err := ec.ECDH()
		if err != nil {
			return nil, errors.New("transit: malformed P-256 public key")
		}
		pt := e.Bytes() // 0x04 || X || Y
		if len(pt) != 65 {
			return nil, errors.New("transit: malformed P-256 public key")
		}
		p.ec = ec
		p.jwk = receipt.JWK{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(pt[1:33]), Y: b64.EncodeToString(pt[33:]),
			Kid: kid, Alg: "ES256", Use: "sig"}
	default:
		return nil, fmt.Errorf("transit: unsupported key type %q (want ed25519 or ecdsa-p256)", d.Type)
	}
	return p, nil
}

// Sign signs input with the version Public last reported. When a concurrent refresh has moved to a newer version
// in between, the signature does not match the kid already written and receipt.Sign refuses it: fail closed.
func (k *Key) Sign(ctx context.Context, input []byte) ([]byte, error) {
	k.mu.Lock()
	p := k.current
	k.mu.Unlock()
	if p == nil {
		var err error
		if p, err = k.public(ctx); err != nil {
			return nil, err
		}
	}
	body := map[string]any{
		"input":       base64.StdEncoding.EncodeToString(input),
		"key_version": p.version,
	}
	if p.kind == "ecdsa-p256" {
		body["hash_algorithm"] = "sha2-256"
		body["marshaling_algorithm"] = "jws"
	}
	var d struct {
		Signature  string `json:"signature"`
		KeyVersion *int   `json:"key_version"`
	}
	if err := k.call(ctx, http.MethodPost, "/sign/"+k.name, body, &d); err != nil {
		return nil, err
	}
	if d.KeyVersion != nil && *d.KeyVersion != p.version {
		return nil, fmt.Errorf("transit: signed with version %d, want %d", *d.KeyVersion, p.version)
	}
	parts := strings.SplitN(d.Signature, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" || parts[1] != "v"+strconv.Itoa(p.version) {
		return nil, fmt.Errorf("transit: signature is not from version %d", p.version)
	}
	var sig []byte
	var err error
	switch p.kind {
	case "ed25519":
		sig, err = base64.StdEncoding.DecodeString(parts[2])
		if err != nil || len(sig) != ed25519.SignatureSize {
			return nil, errors.New("transit: malformed Ed25519 signature")
		}
		if !ed25519.Verify(p.ed, input, sig) {
			return nil, errors.New("transit: the signature does not verify")
		}
	case "ecdsa-p256":
		sig, err = base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || len(sig) != 64 {
			return nil, errors.New("transit: malformed P-256 signature")
		}
		h := sha256.Sum256(input)
		if !ecdsa.Verify(p.ec, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil, errors.New("transit: the signature does not verify")
		}
	default:
		return nil, errors.New("transit: unsupported key type")
	}
	return sig, nil
}
