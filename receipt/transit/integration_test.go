package transit

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/receipt"
)

const rootToken = "wetsign-integration-root"

func integration(t *testing.T) {
	t.Helper()
	if os.Getenv("WETSIGN_INTEGRATION") != "1" {
		t.Skip("set WETSIGN_INTEGRATION=1 to run against a real Vault or OpenBao")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not available")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skip("the docker daemon is not reachable")
	}
}

// startDev runs image in dev mode with a known root token and returns its address.
func startDev(t *testing.T, image string) string {
	t.Helper()
	if err := exec.Command("docker", "image", "inspect", image).Run(); err != nil {
		if out, err := exec.Command("docker", "pull", image).CombinedOutput(); err != nil {
			t.Skipf("cannot pull %s: %v: %s", image, err, strings.TrimSpace(string(out)))
		}
	}
	out, err := exec.Command("docker", "run", "-d", "--rm", "--cap-add=IPC_LOCK", "-p", "127.0.0.1::8200",
		"-e", "VAULT_DEV_ROOT_TOKEN_ID="+rootToken, "-e", "BAO_DEV_ROOT_TOKEN_ID="+rootToken,
		image, "server", "-dev", "-dev-root-token-id="+rootToken, "-dev-listen-address=0.0.0.0:8200").CombinedOutput()
	if err != nil {
		t.Skipf("cannot start %s: %v: %s", image, err, strings.TrimSpace(string(out)))
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	pout, err := exec.Command("docker", "port", id, "8200/tcp").Output()
	if err != nil {
		t.Fatalf("docker port: %v", err)
	}
	addr := "http://" + strings.TrimSpace(strings.SplitN(string(pout), "\n", 2)[0])

	deadline := time.Now().Add(60 * time.Second)
	for {
		var health struct {
			Initialized bool   `json:"initialized"`
			Sealed      bool   `json:"sealed"`
			Version     string `json:"version"`
		}
		resp, err := http.Get(addr + "/v1/sys/health")
		if err == nil {
			_ = json.NewDecoder(resp.Body).Decode(&health) // checked through the fields below
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && health.Initialized && !health.Sealed {
				t.Logf("%s: version %s at %s", image, health.Version, addr)
				return addr
			}
		}
		if time.Now().After(deadline) {
			logs, _ := exec.Command("docker", "logs", id).CombinedOutput()
			t.Fatalf("%s did not become ready: %v\n%s", image, err, logs)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// admin sends a request with the root token, failing the test on anything but 2xx.
func admin(t *testing.T, addr, method, path string, body any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, addr+"/v1/"+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", rootToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		var e bytes.Buffer
		_, _ = e.ReadFrom(resp.Body)
		t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, e.String())
	}
}

func transitAgainst(t *testing.T, image string) {
	addr := startDev(t, image)
	admin(t, addr, http.MethodPost, "sys/mounts/transit", map[string]any{"type": "transit"})
	ctx := context.Background()

	for _, tc := range []struct{ kind, alg string }{{"ed25519", "EdDSA"}, {"ecdsa-p256", "ES256"}} {
		t.Run(tc.kind, func(t *testing.T) {
			name := "receipts-" + tc.kind
			admin(t, addr, http.MethodPost, "transit/keys/"+name, map[string]any{"type": tc.kind})

			tokenFile := t.TempDir() + "/token"
			if err := os.WriteFile(tokenFile, []byte(rootToken+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			k, err := New(Options{Address: addr, KeyName: name, TokenFile: tokenFile, PublicCache: time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}

			sign := func() (string, receipt.JWK) {
				t.Helper()
				compact, err := receipt.Sign(ctx, k, sample())
				if err != nil {
					t.Fatalf("receipt.Sign: %v", err)
				}
				pub, err := k.Public(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := receipt.Verify(compact, []receipt.JWK{pub}); err != nil {
					t.Fatalf("receipt.Verify: %v", err)
				}
				return compact, pub
			}

			old, pub1 := sign()
			if pub1.Alg != tc.alg || pub1.Kid != name+"-v1" {
				t.Fatalf("JWK: %+v", pub1)
			}

			admin(t, addr, http.MethodPost, "transit/keys/"+name+"/rotate", nil)
			time.Sleep(5 * time.Millisecond)
			_, pub2 := sign()
			if pub2.Kid != name+"-v2" {
				t.Fatalf("after rotation: kid %s, want %s-v2", pub2.Kid, name)
			}
			if _, err := receipt.Verify(old, []receipt.JWK{pub2, pub1}); err != nil {
				t.Fatalf("receipt from before the rotation: %v", err)
			}
			if _, err := receipt.Verify(old, []receipt.JWK{pub2}); err == nil {
				t.Fatal("old receipt verified without the old key")
			}

			// A token without access is refused, and the token is not in the error.
			if err := os.WriteFile(tokenFile, []byte("s.not-a-real-token"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err = receipt.Sign(ctx, k, sample())
			if err == nil || strings.Contains(err.Error(), "s.not-a-real-token") {
				t.Fatalf("receipt.Sign with a bad token: %v", err)
			}
		})
	}

	t.Run("UnsupportedType", func(t *testing.T) {
		admin(t, addr, http.MethodPost, "transit/keys/rsa", map[string]any{"type": "rsa-2048"})
		k, err := New(Options{Address: addr, KeyName: "rsa", Token: rootToken})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := receipt.Sign(ctx, k, sample()); err == nil || !strings.Contains(err.Error(), "unsupported") {
			t.Fatalf("rsa key: %v", err)
		}
	})
}

func TestIntegrationVaultTransit(t *testing.T) {
	integration(t)
	transitAgainst(t, "hashicorp/vault:1.18")
}

func TestIntegrationOpenBaoTransit(t *testing.T) {
	integration(t)
	image := "openbao/openbao:latest"
	if err := exec.Command("docker", "image", "inspect", image).Run(); err != nil {
		if exec.Command("docker", "image", "inspect", "quay.io/"+image).Run() == nil {
			image = "quay.io/" + image
		}
	}
	transitAgainst(t, image)
}
