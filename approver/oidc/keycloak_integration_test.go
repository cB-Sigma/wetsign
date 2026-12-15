package oidc

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/gate"
)

const keycloakImage = "quay.io/keycloak/keycloak:26.0"

// keycloak starts Keycloak in a container (or uses WETSIGN_KEYCLOAK_URL, an already running one with the
// bootstrap admin admin/admin) and returns its base URL.
func keycloak(t *testing.T) string {
	t.Helper()
	if os.Getenv("WETSIGN_INTEGRATION") != "1" {
		t.Skip("set WETSIGN_INTEGRATION=1 to run against a real Keycloak in Docker")
	}
	if u := os.Getenv("WETSIGN_KEYCLOAK_URL"); u != "" {
		return strings.TrimRight(u, "/")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not available")
	}
	out, err := exec.Command("docker", "run", "-d", "--rm", "-p", "127.0.0.1::8080",
		"-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=admin", keycloakImage, "start-dev").Output()
	if err != nil {
		t.Skipf("cannot start %s: %v", keycloakImage, err)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	port, err := exec.Command("docker", "port", id, "8080").Output()
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + strings.TrimSpace(strings.Split(string(port), "\n")[0])
	deadline := time.Now().Add(150 * time.Second)
	for {
		resp, err := http.Get(base + "/realms/master/.well-known/openid-configuration")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return base
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("Keycloak did not start in time")
		}
		time.Sleep(2 * time.Second)
	}
}

type kcAdmin struct {
	t     *testing.T
	base  string
	token string
}

func (k *kcAdmin) login() {
	resp, err := http.PostForm(k.base+"/realms/master/protocol/openid-connect/token", url.Values{
		"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {"admin"}})
	if err != nil {
		k.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.AccessToken == "" {
		k.t.Fatalf("admin login: %d %v", resp.StatusCode, err)
	}
	k.token = out.AccessToken
}

func (k *kcAdmin) call(method, path string, body any) []byte {
	k.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, k.base+"/admin"+path, strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+k.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		k.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		k.t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, out)
	}
	return out
}

var loginForm = regexp.MustCompile(`<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"`)

// browser is a cookie-carrying client that follows Keycloak's redirects but stops at the gate's callback.
type browser struct {
	t      *testing.T
	client *http.Client
	logins int
}

func newBrowser(t *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, client: &http.Client{Jar: jar, Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == "portal.test" {
			return http.ErrUseLastResponse
		}
		return nil
	}}}
}

// signIn opens the authorization URL, fills the login form if one is shown, and returns the callback URL.
func (b *browser) signIn(authURL, user, password string) *url.URL {
	b.t.Helper()
	resp, err := b.client.Get(authURL)
	if err != nil {
		b.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusFound {
		loc, _ := url.Parse(resp.Header.Get("Location"))
		return loc // no login form: the provider reused its session
	}
	m := loginForm.FindSubmatch(body)
	if m == nil {
		b.t.Fatalf("no login form (%d): %.300s", resp.StatusCode, body)
	}
	b.logins++
	resp, err = b.client.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {user}, "password": {password}, "credentialId": {""}})
	if err != nil {
		b.t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		b.t.Fatalf("login did not redirect (%d): %.500s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Host != "portal.test" {
		b.t.Fatalf("unexpected redirect %q", resp.Header.Get("Location"))
	}
	return loc
}

// releasedEvidence retries the action with the token and returns the evidence in the released receipt.
func (w *world) releasedEvidence(path, token string) Evidence {
	w.t.Helper()
	if rec := w.do("POST", origin+path, "alice", "x", gate.HeaderApproval, token); rec.Code != 200 {
		w.t.Fatalf("release: %d %s", rec.Code, rec.Body)
	}
	var ev Evidence
	for _, line := range strings.Split(strings.TrimSpace(w.events.String()), "\n") {
		var e audit.Event
		_ = json.Unmarshal([]byte(line), &e)
		if e.Event != audit.Released {
			continue
		}
		parts := strings.Split(e.Receipt, ".")
		payload, err := b64.DecodeString(parts[1])
		if err != nil {
			w.t.Fatal(err)
		}
		var r struct {
			Approval struct {
				Evidence Evidence `json:"evidence"`
			} `json:"approval"`
		}
		if err := json.Unmarshal(payload, &r); err != nil {
			w.t.Fatal(err)
		}
		ev = r.Approval.Evidence
	}
	return ev
}

func TestIntegrationKeycloak(t *testing.T) {
	base := keycloak(t)
	adm := &kcAdmin{t: t, base: base}
	adm.login()
	realm := fmt.Sprintf("wetsign%d", time.Now().UnixNano()%1_000_000)
	adm.call("POST", "/realms", map[string]any{"realm": realm, "enabled": true})
	redirect := origin + "/.wetsign/x/oidc-kc/callback"
	adm.call("POST", "/realms/"+realm+"/clients", map[string]any{
		"clientId": clientID, "secret": secret, "publicClient": false, "standardFlowEnabled": true,
		"directAccessGrantsEnabled": false, "redirectUris": []string{redirect},
		"attributes": map[string]string{"pkce.code.challenge.method": "S256", "acr.loa.map": `{"silver":"1","gold":"2"}`},
	})
	adm.call("POST", "/realms/"+realm+"/users", map[string]any{
		"username": "alice", "enabled": true, "email": "alice@portal.test", "emailVerified": true, "firstName": "Alice", "lastName": "Test",
		"credentials": []map[string]any{{"type": "password", "value": "correct horse", "temporary": false}},
	})
	issuer := base + "/realms/" + realm
	cfg := Config{ID: "kc", Issuer: issuer, ClientID: clientID, ClientSecret: secret, RedirectOrigin: origin, SubjectClaim: "preferred_username"}

	t.Run("step-up with PAR, then a fresh login on the same browser session", func(t *testing.T) {
		w := newWorld(t, &fakeIdP{}, cfg)
		br := newBrowser(t)

		c1 := w.challenge("/t1", "alice")
		u := w.start(c1, "alice", "kc")
		if q, _ := url.Parse(u); q.Query().Get("request_uri") == "" || len(q.Query()) != 2 {
			t.Fatalf("Keycloak advertises PAR, so the browser URL must carry only client_id and request_uri: %s", u)
		}
		if cb := w.callback(br.signIn(u, "alice", "correct horse")); cb.Code != 200 {
			t.Fatalf("first approval: %d (%s)", cb.Code, w.rejections())
		}
		_, st := w.status(c1, "alice")
		ev1 := w.releasedEvidence("/t1", st["retry_token"].(string))
		if !ev1.UsedPAR || ev1.Subject == "" || ev1.AuthTime == 0 {
			t.Fatalf("evidence: %+v", ev1)
		}

		// Keycloak's auth_time has a resolution of one second: let the second challenge start in a later second.
		time.Sleep(1100 * time.Millisecond)
		before := time.Now().Unix()
		c2 := w.challenge("/t1", "alice")
		u2 := w.start(c2, "alice", "kc")
		if cb := w.callback(br.signIn(u2, "alice", "correct horse")); cb.Code != 200 {
			t.Fatalf("second approval: %d (%s)", cb.Code, w.rejections())
		}
		if br.logins != 2 {
			t.Fatalf("the second approval must force a new login on the same Keycloak session; logins = %d", br.logins)
		}
		_, st = w.status(c2, "alice")
		ev2 := w.releasedEvidence("/t1", st["retry_token"].(string))
		if ev2.AuthTime < before || ev2.AuthTime <= ev1.AuthTime {
			t.Fatalf("auth_time not fresh: first %d, second %d, challenge at %d", ev1.AuthTime, ev2.AuthTime, before)
		}
		t.Logf("Keycloak %s: PAR used, nonce echoed, auth_time %d then %d (second challenge at %d), acr %q, amr %v",
			keycloakImage, ev1.AuthTime, ev2.AuthTime, before, ev2.ACR, ev2.AMR)
	})

	t.Run("callback of one approval cannot complete another", func(t *testing.T) {
		w := newWorld(t, &fakeIdP{}, cfg)
		br := newBrowser(t)
		a := w.challenge("/t1", "alice")
		b := w.challenge("/t1", "alice")
		ua := w.start(a, "alice", "kc")
		w.start(b, "alice", "kc")
		loc := br.signIn(ua, "alice", "correct horse")
		q := loc.Query()
		q.Set("state", b.id+"."+strings.SplitN(q.Get("state"), ".", 2)[1])
		moved := *loc
		moved.RawQuery = q.Encode()
		if cb := w.callback(&moved); cb.Code == 200 {
			t.Fatal("a's callback approved b")
		}
		if cb := w.callback(loc); cb.Code != 200 {
			t.Fatalf("a: %s", w.rejections())
		}
	})

	t.Run("acr: a value the flow reaches is accepted, a higher essential one is refused", func(t *testing.T) {
		silver := cfg
		silver.ID, silver.ACRValues = "kc", []string{"silver"}
		w := newWorld(t, &fakeIdP{}, silver)
		br := newBrowser(t)
		c := w.challenge("/t1", "alice")
		cb := w.callback(br.signIn(w.start(c, "alice", "kc"), "alice", "correct horse"))
		t.Logf("acr silver (LoA 1, reached by a password login): callback %d, rejections %q", cb.Code, w.rejections())
		if cb.Code != 200 {
			t.Fatalf("silver: %s", w.rejections())
		}

		gold := cfg
		gold.ID, gold.ACRValues = "kc", []string{"gold"}
		w2 := newWorld(t, &fakeIdP{}, gold)
		br2 := newBrowser(t)
		c2 := w2.challenge("/t1", "alice")
		u := w2.start(c2, "alice", "kc")
		resp, err := br2.client.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var loc *url.URL
		if m := loginForm.FindSubmatch(body); m != nil {
			resp, err = br2.client.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {"alice"}, "password": {"correct horse"}, "credentialId": {""}})
			if err != nil {
				t.Fatal(err)
			}
			body, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		if resp.StatusCode == http.StatusFound {
			loc, _ = url.Parse(resp.Header.Get("Location"))
		}
		if loc == nil || loc.Host != "portal.test" {
			t.Logf("gold: Keycloak did not redirect back (%d); nothing can be approved: %.200s", resp.StatusCode, body)
			return
		}
		cb = w2.callback(loc)
		t.Logf("acr gold (LoA 2, not reachable by this flow): Keycloak redirected with error=%q; callback %d; rejections %q",
			loc.Query().Get("error"), cb.Code, w2.rejections())
		if cb.Code == 200 {
			t.Fatal("an essential acr the flow cannot reach was approved")
		}
		if _, out := w2.status(c2, "alice"); out["state"] == "approved" {
			t.Fatal("approved")
		}
	})
}
