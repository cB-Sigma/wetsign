// Command byo-approver is a reference implementation of wetsign's bring-your-own approver contract
// (docs/byo/approver.openapi.yaml). It verifies the gate's signature on every request, prints each action to its
// terminal and approves it when the operator types "y", signing the challenge with its own Ed25519 key.
//
// It is an example, not a product: approvals live in memory, and the terminal it runs in is the "separate
// device". Run it on a machine the requester's desktop cannot operate, or it proves no more than tier 1.
//
//	byo-approver -listen 127.0.0.1:8099 -gate-keys https://portal.example/.wetsign/keys [-key approver.pem]
//
// Without -key it generates a key and prints its public half, to be configured at the gate as VerifyKey.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cB-Sigma/wetsign/httpsig"
)

var b64 = base64.RawURLEncoding

const signatureContext = "wetsign-approver-v1\x00"

type field struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type request struct {
	ID           string `json:"id"`
	Challenge    string `json:"challenge"`
	ActionDigest string `json:"action_digest"`
	Subject      string `json:"subject"`
	Summary      struct {
		Message string  `json:"message"`
		Risk    string  `json:"risk"`
		Site    string  `json:"site"`
		Fields  []field `json:"fields"`
	} `json:"summary"`
	RequiredTier int   `json:"required_tier"`
	ExpiresAt    int64 `json:"expires_at"`
}

type approval struct {
	req       request
	challenge []byte
	status    string
	signature string
}

// service holds approvals in memory. ask decides one approval; the command asks the terminal.
type service struct {
	gateKeys func(keyID string) ed25519.PublicKey
	signer   ed25519.PrivateKey
	ask      func(r request, fingerprint string) bool
	operator string
	now      func() time.Time

	mu        sync.Mutex
	approvals map[string]*approval
	seen      map[string]time.Time // signature nonces, to refuse replays
	prompts   sync.Mutex           // one question at a time on the terminal
}

func newService(gateKeys func(string) ed25519.PublicKey, signer ed25519.PrivateKey, ask func(request, string) bool) *service {
	return &service{gateKeys: gateKeys, signer: signer, ask: ask, now: time.Now, operator: "terminal-operator",
		approvals: map[string]*approval{}, seen: map[string]time.Time{}}
}

func (s *service) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /capabilities", s.capabilities)
	mux.HandleFunc("POST /approvals", s.create)
	mux.HandleFunc("GET /approvals/{id}", s.status)
	mux.HandleFunc("DELETE /approvals/{id}", s.cancel)
	return s.verified(mux)
}

// verified refuses any request the gate did not sign for this purpose.
func (s *service) verified(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			http.Error(w, "unreadable body", http.StatusBadRequest)
			return
		}
		need := []string{"@method", "@authority", "@path", "@query"}
		if len(body) > 0 {
			need = append(need, "content-digest", "content-type")
		}
		v, err := httpsig.Verify(r, body, httpsig.VerifyOptions{Key: s.gateKeys, Required: need, Tag: "wetsign-approver"})
		if err != nil || v.Nonce == "" {
			http.Error(w, "signature refused", http.StatusUnauthorized)
			return
		}
		s.mu.Lock()
		now := s.now()
		for n, t := range s.seen {
			if now.Sub(t) > 2*time.Minute {
				delete(s.seen, n)
			}
		}
		_, replay := s.seen[v.Nonce]
		s.seen[v.Nonce] = now
		s.mu.Unlock()
		if replay {
			http.Error(w, "replayed request", http.StatusUnauthorized)
			return
		}
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *service) capabilities(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"name": "byo-approver terminal", "shows_action": true, "separate_device": true, "max_tier": 3})
}

func (s *service) create(w http.ResponseWriter, r *http.Request) {
	var req request
	if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "expected a JSON approval request", http.StatusBadRequest)
		return
	}
	ch, err := b64.DecodeString(req.Challenge)
	if err != nil || len(ch) != 32 || req.Summary.Message == "" {
		http.Error(w, "malformed approval request", http.StatusBadRequest)
		return
	}
	idb := make([]byte, 12)
	_, _ = rand.Read(idb)
	id := b64.EncodeToString(idb)
	a := &approval{req: req, challenge: ch, status: "pending"}
	s.mu.Lock()
	s.approvals[id] = a
	s.mu.Unlock()
	fp := hex.EncodeToString(ch[:4])
	go s.decide(a, fp)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "display": map[string]any{
		"message": "Approve this on the approver's terminal", "code": fp}})
}

func (s *service) decide(a *approval, fp string) {
	s.prompts.Lock()
	defer s.prompts.Unlock()
	if s.now().Unix() >= a.req.ExpiresAt {
		return
	}
	ok := s.ask(a.req, fp)
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.status != "pending" {
		return
	}
	if !ok {
		a.status = "denied"
		return
	}
	a.status = "approved"
	a.signature = b64.EncodeToString(ed25519.Sign(s.signer, append([]byte(signatureContext), a.challenge...)))
}

func (s *service) status(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.approvals[r.PathValue("id")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	st := a.status
	if st == "pending" && s.now().Unix() >= a.req.ExpiresAt {
		st = "expired"
	}
	out := map[string]any{"status": st, "challenge": a.req.Challenge}
	if st == "approved" {
		out["signature"] = a.signature
		out["approver_subject"] = s.operator
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *service) cancel(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if a, ok := s.approvals[r.PathValue("id")]; ok && a.status == "pending" {
		a.status = "denied"
	}
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// clean keeps terminal output to printable text, so a summary cannot move the cursor or rewrite the prompt.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x200b && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, s)
}

// terminal asks the operator on standard input.
func terminal(in *bufio.Reader, out io.Writer) func(request, string) bool {
	return func(r request, fp string) bool {
		fmt.Fprintf(out, "\n=== Approval requested by %s ===\n", clean(r.Subject))
		if r.Summary.Site != "" {
			fmt.Fprintf(out, "Site:   %s\n", clean(r.Summary.Site))
		}
		fmt.Fprintf(out, "Action: %s (%s)\n", clean(r.Summary.Message), clean(r.Summary.Risk))
		for _, f := range r.Summary.Fields {
			fmt.Fprintf(out, "  %s: %s\n", clean(f.Label), clean(f.Value))
		}
		fmt.Fprintf(out, "Check:  %s   expires %s\n", fp, time.Unix(r.ExpiresAt, 0).Format(time.TimeOnly))
		fmt.Fprint(out, "Approve? [y/N] ")
		line, _ := in.ReadString('\n')
		return strings.TrimSpace(strings.ToLower(line)) == "y"
	}
}

// gateKeys reads the gate's keys endpoint once and keeps the Ed25519 keys marked for hop signatures.
func gateKeys(ctx context.Context, url string) (func(string) ed25519.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("keys endpoint: HTTP %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kty, Crv, X, Kid, Use string
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&set); err != nil {
		return nil, err
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range set.Keys {
		x, err := b64.DecodeString(k.X)
		if k.Use == "hop" && k.Kty == "OKP" && k.Crv == "Ed25519" && err == nil && len(x) == ed25519.PublicKeySize {
			keys[k.Kid] = x
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("the gate publishes no hop key")
	}
	return func(id string) ed25519.PublicKey {
		for kid, k := range keys {
			if subtle.ConstantTimeCompare([]byte(kid), []byte(id)) == 1 {
				return k
			}
		}
		return nil
	}, nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8099", "address to listen on")
	keysURL := flag.String("gate-keys", "", "the gate's keys endpoint, e.g. https://portal.example/.wetsign/keys")
	keyFile := flag.String("key", "", "PKCS#8 PEM Ed25519 key that signs approved challenges (generated when empty)")
	flag.Parse()
	if *keysURL == "" {
		log.Fatal("-gate-keys is required")
	}
	keys, err := gateKeys(context.Background(), *keysURL)
	if err != nil {
		log.Fatalf("reading the gate's keys: %v", err)
	}
	var signer ed25519.PrivateKey
	if *keyFile != "" {
		k, err := httpsig.LoadKey(*keyFile)
		if err != nil {
			log.Fatal(err)
		}
		signer = k.Private
	} else {
		_, signer, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("Approver public key (configure as VerifyKey at the gate): %s\n", b64.EncodeToString(signer.Public().(ed25519.PublicKey)))
	s := newService(keys, signer, terminal(bufio.NewReader(os.Stdin), os.Stdout))
	srv := &http.Server{Addr: *listen, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("listening on %s", *listen)
	log.Fatal(srv.ListenAndServe())
}
