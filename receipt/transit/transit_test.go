package transit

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
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/receipt"
)

const testToken = "s.secret-token-value"

// fakeTransit is an in-process Transit engine with real keys, enough of the API for this package.
type fakeTransit struct {
	t     *testing.T
	mu    sync.Mutex
	token string
	keys  map[string]*fakeKey

	// Failure switches.
	status      int           // answer every request with this status
	signStatus  int           // answer sign requests with this status
	garbage     string        // "", "random", "short", "notbase64", "body"
	wrongVer    bool          // label the signature with another version
	delay       time.Duration // wait before answering
	namespace   string        // last X-Vault-Namespace seen
	signedWith  []int         // versions used by sign requests
	sawHashAlgo string
	sawMarshal  string
}

type fakeKey struct {
	kind     string
	versions []any // ed25519.PrivateKey or *ecdsa.PrivateKey, version i+1
}

func newFake(t *testing.T) (*fakeTransit, *httptest.Server) {
	f := &fakeTransit{t: t, token: testToken, keys: map[string]*fakeKey{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeTransit) addKey(name, kind string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[name] = &fakeKey{kind: kind}
	f.rotateLocked(name)
}

func (f *fakeTransit) rotateLocked(name string) {
	k := f.keys[name]
	switch k.kind {
	case "ed25519":
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		k.versions = append(k.versions, priv)
	case "ecdsa-p256":
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		k.versions = append(k.versions, priv)
	default:
		k.versions = append(k.versions, nil)
	}
}

func (f *fakeTransit) rotate(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rotateLocked(name)
}

func (f *fakeTransit) set(fn func(f *fakeTransit)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func fail(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{msg}})
}

func reply(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func (f *fakeTransit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	delay := f.delay
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.namespace = r.Header.Get("X-Vault-Namespace")
	if f.status != 0 {
		fail(w, f.status, "forced failure")
		return
	}
	if r.Header.Get("X-Vault-Token") != f.token {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/transit/")
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(path, "keys/"):
		k, ok := f.keys[strings.TrimPrefix(path, "keys/")]
		if !ok {
			fail(w, http.StatusNotFound, "")
			return
		}
		keys := map[string]any{}
		for i, v := range k.versions {
			var pub string
			switch p := v.(type) {
			case ed25519.PrivateKey:
				pub = base64.StdEncoding.EncodeToString(p.Public().(ed25519.PublicKey))
			case *ecdsa.PrivateKey:
				der, _ := x509.MarshalPKIXPublicKey(&p.PublicKey)
				pub = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
			default:
				pub = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
			}
			keys[strconv.Itoa(i+1)] = map[string]any{"name": k.kind, "public_key": pub, "creation_time": time.Now()}
		}
		reply(w, map[string]any{"type": k.kind, "name": path, "latest_version": len(k.versions), "keys": keys})
	case r.Method == http.MethodPost && strings.HasPrefix(path, "sign/"):
		if f.signStatus != 0 {
			fail(w, f.signStatus, "forced sign failure")
			return
		}
		k, ok := f.keys[strings.TrimPrefix(path, "sign/")]
		if !ok {
			fail(w, http.StatusNotFound, "")
			return
		}
		var req struct {
			Input       string `json:"input"`
			KeyVersion  int    `json:"key_version"`
			HashAlgo    string `json:"hash_algorithm"`
			Marshaling  string `json:"marshaling_algorithm"`
			Unsupported string `json:"signature_algorithm"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			fail(w, http.StatusBadRequest, "bad body")
			return
		}
		input, err := base64.StdEncoding.DecodeString(req.Input)
		if err != nil {
			fail(w, http.StatusBadRequest, "bad input")
			return
		}
		ver := req.KeyVersion
		if ver == 0 {
			ver = len(k.versions)
		}
		if ver < 1 || ver > len(k.versions) {
			fail(w, http.StatusBadRequest, "bad version")
			return
		}
		f.signedWith = append(f.signedWith, ver)
		f.sawHashAlgo, f.sawMarshal = req.HashAlgo, req.Marshaling
		var enc string
		switch p := k.versions[ver-1].(type) {
		case ed25519.PrivateKey:
			if req.HashAlgo != "" || req.Marshaling != "" {
				fail(w, http.StatusBadRequest, "hash parameters are not for ed25519")
				return
			}
			enc = base64.StdEncoding.EncodeToString(ed25519.Sign(p, input))
		case *ecdsa.PrivateKey:
			if req.HashAlgo != "sha2-256" || req.Marshaling != "jws" {
				fail(w, http.StatusBadRequest, "want sha2-256 and jws")
				return
			}
			h := sha256.Sum256(input)
			rr, ss, err := ecdsa.Sign(rand.Reader, p, h[:])
			if err != nil {
				fail(w, http.StatusInternalServerError, "sign")
				return
			}
			sig := make([]byte, 64)
			rr.FillBytes(sig[:32])
			ss.FillBytes(sig[32:])
			enc = base64.RawURLEncoding.EncodeToString(sig)
		default:
			fail(w, http.StatusBadRequest, "unsupported")
			return
		}
		switch f.garbage {
		case "random":
			junk := make([]byte, 64)
			rand.Read(junk)
			if k.kind == "ed25519" {
				enc = base64.StdEncoding.EncodeToString(junk)
			} else {
				enc = base64.RawURLEncoding.EncodeToString(junk)
			}
		case "short":
			enc = enc[:len(enc)/2]
		case "notbase64":
			enc = "!!!***"
		case "body":
			_, _ = w.Write([]byte(`{"data": "not an object"`))
			return
		}
		label := ver
		if f.wrongVer {
			label = ver + 1
		}
		reply(w, map[string]any{"signature": fmt.Sprintf("vault:v%d:%s", label, enc), "key_version": ver})
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/rotate"):
		name := strings.TrimSuffix(strings.TrimPrefix(path, "keys/"), "/rotate")
		if _, ok := f.keys[name]; !ok {
			fail(w, http.StatusNotFound, "")
			return
		}
		f.rotateLocked(name)
		reply(w, map[string]any{})
	default:
		fail(w, http.StatusNotFound, "no handler")
	}
}

func newKey(t *testing.T, addr, name string, mod func(*Options)) *Key {
	t.Helper()
	o := Options{Address: addr, KeyName: name, Token: testToken}
	if mod != nil {
		mod(&o)
	}
	k, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sample() receipt.Receipt {
	return receipt.Receipt{ID: "r1", Issuer: "https://gate.example", IssuedAt: 1, Subject: "alice", Mode: "middleware"}
}

func roundTrip(t *testing.T, k *Key) (string, receipt.JWK) {
	t.Helper()
	ctx := context.Background()
	compact, err := receipt.Sign(ctx, k, sample())
	if err != nil {
		t.Fatalf("receipt.Sign: %v", err)
	}
	pub, err := k.Public(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := receipt.Verify(compact, []receipt.JWK{pub})
	if err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}
	if got.Subject != "alice" {
		t.Fatalf("payload: %+v", got)
	}
	return compact, pub
}

func TestRoundTrip(t *testing.T) {
	for _, tc := range []struct{ kind, alg, kty string }{{"ed25519", "EdDSA", "OKP"}, {"ecdsa-p256", "ES256", "EC"}} {
		t.Run(tc.kind, func(t *testing.T) {
			f, srv := newFake(t)
			f.addKey("receipts", tc.kind)
			k := newKey(t, srv.URL, "receipts", func(o *Options) { o.Namespace = "team-a" })
			_, pub := roundTrip(t, k)
			if pub.Alg != tc.alg || pub.Kty != tc.kty || pub.Kid != "receipts-v1" || pub.Use != "sig" {
				t.Fatalf("JWK: %+v", pub)
			}
			if f.namespace != "team-a" {
				t.Fatalf("namespace header: %q", f.namespace)
			}
			if tc.kind == "ecdsa-p256" && (f.sawHashAlgo != "sha2-256" || f.sawMarshal != "jws") {
				t.Fatalf("sign parameters: %q %q", f.sawHashAlgo, f.sawMarshal)
			}
		})
	}
}

func TestRotationPickedUp(t *testing.T) {
	for _, kind := range []string{"ed25519", "ecdsa-p256"} {
		t.Run(kind, func(t *testing.T) {
			f, srv := newFake(t)
			f.addKey("r", kind)
			now := time.Now()
			k := newKey(t, srv.URL, "r", nil)
			k.now = func() time.Time { return now }
			old, oldPub := roundTrip(t, k)
			f.rotate("r")

			// Within the cache time the old version is still used, and signs with it explicitly.
			roundTrip(t, k)
			if f.signedWith[len(f.signedWith)-1] != 1 {
				t.Fatalf("signed with %v, want version 1 while cached", f.signedWith)
			}

			now = now.Add(DefaultPublicCache + time.Second)
			_, newPub := roundTrip(t, k)
			if newPub.Kid != "r-v2" || f.signedWith[len(f.signedWith)-1] != 2 {
				t.Fatalf("after rotation: kid %s, signed with %v", newPub.Kid, f.signedWith)
			}
			// Receipts signed before the rotation still verify with the old public key.
			if _, err := receipt.Verify(old, []receipt.JWK{newPub, oldPub}); err != nil {
				t.Fatalf("old receipt: %v", err)
			}
		})
	}
}

// signFails checks that receipt.Sign refuses and that the token never appears in the error.
func signFails(t *testing.T, k *Key, want string) {
	t.Helper()
	_, err := receipt.Sign(context.Background(), k, sample())
	if err == nil {
		t.Fatal("receipt.Sign succeeded")
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatalf("the error holds the token: %v", err)
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not mention %q", err, want)
	}
}

func TestFailsClosed(t *testing.T) {
	cases := []struct {
		name string
		kind string
		set  func(f *fakeTransit)
		opts func(o *Options)
		want string
	}{
		{"Forbidden", "ed25519", func(f *fakeTransit) { f.status = 403 }, nil, "403"},
		{"WrongToken", "ed25519", nil, func(o *Options) { o.Token = "s.other" }, "403"},
		{"ServerError", "ed25519", func(f *fakeTransit) { f.status = 500 }, nil, "500"},
		{"SignServerError", "ecdsa-p256", func(f *fakeTransit) { f.signStatus = 500 }, nil, "500"},
		{"GarbageEd25519", "ed25519", func(f *fakeTransit) { f.garbage = "random" }, nil, "verify"},
		{"GarbageP256", "ecdsa-p256", func(f *fakeTransit) { f.garbage = "random" }, nil, "verify"},
		{"ShortEd25519", "ed25519", func(f *fakeTransit) { f.garbage = "short" }, nil, "malformed"},
		{"ShortP256", "ecdsa-p256", func(f *fakeTransit) { f.garbage = "short" }, nil, "malformed"},
		{"NotBase64", "ed25519", func(f *fakeTransit) { f.garbage = "notbase64" }, nil, "malformed"},
		{"MalformedBody", "ed25519", func(f *fakeTransit) { f.garbage = "body" }, nil, "malformed"},
		{"WrongVersion", "ed25519", func(f *fakeTransit) { f.wrongVer = true }, nil, "version"},
		{"UnsupportedType", "rsa-2048", nil, nil, "unsupported key type"},
		{"Timeout", "ed25519", func(f *fakeTransit) { f.delay = time.Second },
			func(o *Options) { o.Timeout = 100 * time.Millisecond }, "deadline"},
		{"MissingKey", "", nil, nil, "404"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, srv := newFake(t)
			if tc.kind != "" {
				f.addKey("k", tc.kind)
			}
			if tc.set != nil {
				f.set(tc.set)
			}
			signFails(t, newKey(t, srv.URL, "k", tc.opts), tc.want)
		})
	}
}

// TestVersionChangedBetweenPublicAndSign: a refresh to a new version between Public and Sign is refused by
// receipt.Sign, because the signature no longer matches the kid in the header.
func TestVersionChangedBetweenPublicAndSign(t *testing.T) {
	f, srv := newFake(t)
	f.addKey("k", "ed25519")
	k := newKey(t, srv.URL, "k", nil)
	other := newKey(t, srv.URL, "k", nil)
	ctx := context.Background()
	pub, err := k.Public(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.rotate("k")
	// Simulate the refresh by pointing k at a newer view of the key.
	if _, err := other.Public(ctx); err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	k.current = other.current
	k.mu.Unlock()
	sig, err := k.Sign(ctx, []byte("input"))
	if err != nil {
		t.Fatal(err)
	}
	x, _ := base64.RawURLEncoding.DecodeString(pub.X)
	if ed25519.Verify(ed25519.PublicKey(x), []byte("input"), sig) {
		t.Fatal("signature from the new version verified against the old public key")
	}
}

func TestTokenFileReread(t *testing.T) {
	f, srv := newFake(t)
	f.addKey("k", "ed25519")
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := newKey(t, srv.URL, "k", func(o *Options) { o.Token = ""; o.TokenFile = path })
	roundTrip(t, k)

	f.set(func(f *fakeTransit) { f.token = "s.rotated" })
	signFails(t, k, "403")
	if err := os.WriteFile(path, []byte("s.rotated"), 0o600); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, k)

	os.Remove(path)
	if _, err := k.Sign(context.Background(), []byte("x")); err == nil {
		t.Fatal("Sign without a token file succeeded")
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	var leaked bool
	var mu sync.Mutex
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		leaked = leaked || r.Header.Get("X-Vault-Token") != ""
		mu.Unlock()
	}))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	k := newKey(t, redirect.URL, "k", func(o *Options) { o.HTTPClient = &http.Client{} })
	signFails(t, k, "307")
	mu.Lock()
	defer mu.Unlock()
	if leaked {
		t.Fatal("the token was sent to the redirect target")
	}
}

func TestNewValidates(t *testing.T) {
	ok := Options{Address: "https://vault.example:8200", KeyName: "k", Token: "t"}
	bad := map[string]func(o *Options){
		"no address":       func(o *Options) { o.Address = "" },
		"scheme":           func(o *Options) { o.Address = "ftp://vault" },
		"user info":        func(o *Options) { o.Address = "https://u:p@vault" },
		"query":            func(o *Options) { o.Address = "https://vault/?x=1" },
		"no key":           func(o *Options) { o.KeyName = "" },
		"key with slash":   func(o *Options) { o.KeyName = "a/b" },
		"key dotdot":       func(o *Options) { o.KeyName = ".." },
		"mount dotdot":     func(o *Options) { o.Mount = "transit/../sys" },
		"no token":         func(o *Options) { o.Token = "" },
		"both tokens":      func(o *Options) { o.TokenFile = "/x" },
		"negative timeout": func(o *Options) { o.Timeout = -1 },
	}
	for name, mod := range bad {
		o := ok
		mod(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	o := ok
	o.Mount = "/team/transit/"
	k, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	if k.base != "https://vault.example:8200/v1/team/transit" || k.timeout != DefaultTimeout || k.cacheFor != DefaultPublicCache {
		t.Fatalf("key: %+v", k)
	}
	k, err = New(ok)
	if err != nil || k.base != "https://vault.example:8200/v1/transit" {
		t.Fatalf("default mount: %v %+v", err, k)
	}
}
