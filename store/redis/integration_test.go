package redis

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/internal/storetest"
)

func integration(t *testing.T) {
	t.Helper()
	if os.Getenv("WETSIGN_INTEGRATION") != "1" {
		t.Skip("set WETSIGN_INTEGRATION=1 to run against a real server")
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// waitReady pings addr until it answers and logs the server's product and version.
func waitReady(t *testing.T, addr string) {
	t.Helper()
	c := goredis.NewClient(&goredis.Options{Addr: addr, MaxRetries: -1})
	defer c.Close()
	deadline := time.Now().Add(20 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := c.Ping(ctx).Err()
		cancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server at %s did not answer: %v", addr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	info, err := c.Info(context.Background(), "server").Result()
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(strings.NewReader(info))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "redis_version:") || strings.HasPrefix(line, "valkey_version:") || strings.HasPrefix(line, "server_name:") {
			t.Log(line)
		}
	}
}

// startRedisServer runs a local redis-server binary without persistence and returns its address and a function
// that stops it.
func startRedisServer(t *testing.T) (string, func()) {
	t.Helper()
	bin, err := exec.LookPath("redis-server")
	if err != nil {
		t.Skip("redis-server is not installed")
	}
	port := freePort(t)
	cmd := exec.Command(bin, "--port", strconv.Itoa(port), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no",
		"--dir", t.TempDir())
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start redis-server: %v", err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	stop := func() {
		select {
		case <-done:
			return
		default:
		}
		_ = cmd.Process.Kill()
		<-done
	}
	t.Cleanup(stop)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	waitReady(t, addr)
	return addr, stop
}

// startValkey runs Valkey in Docker and returns its address and a function that stops it.
func startValkey(t *testing.T) (string, func()) {
	t.Helper()
	const image = "valkey/valkey:8-alpine"
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not available")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skip("the docker daemon is not reachable")
	}
	// Output, not CombinedOutput: when the image is not cached, docker prints the pull's progress on standard
	// error, and only the container ID on standard output.
	out, err := exec.Command("docker", "run", "-d", "-p", "127.0.0.1::6379", image,
		"valkey-server", "--save", "", "--appendonly", "no").Output()
	if err != nil {
		t.Skipf("cannot start %s: %v", image, err)
	}
	lines := strings.Fields(string(out))
	if len(lines) == 0 {
		t.Fatalf("docker run printed no container ID")
	}
	id := lines[len(lines)-1]
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			_ = exec.Command("docker", "rm", "-f", id).Run()
		}
	}
	t.Cleanup(stop)
	// The published port can take a moment to appear. The container is kept (no --rm) so that, if it exited,
	// its own log says why.
	var pout []byte
	for deadline := time.Now().Add(15 * time.Second); ; {
		pout, err = exec.Command("docker", "port", id, "6379/tcp").Output()
		if err == nil && len(strings.TrimSpace(string(pout))) > 0 {
			break
		}
		if time.Now().After(deadline) {
			logs, _ := exec.Command("docker", "logs", "--tail", "30", id).CombinedOutput()
			state, _ := exec.Command("docker", "inspect", "-f", "{{.State.Status}} exit={{.State.ExitCode}}", id).CombinedOutput()
			t.Fatalf("docker port: %v; container %s; logs:\n%s", err, strings.TrimSpace(string(state)), logs)
		}
		time.Sleep(300 * time.Millisecond)
	}
	addr := strings.TrimSpace(strings.SplitN(string(pout), "\n", 2)[0])
	waitReady(t, addr)
	return addr, stop
}

func testAgainst(t *testing.T, start func(*testing.T) (string, func())) {
	addr, stop := start(t)
	s := newStore(t, addr, Options{Timeout: time.Second})
	if err := s.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	storetest.Run(t, func(*testing.T) gate.Store { return s })

	t.Run("OutageMidway", func(t *testing.T) {
		ctx := context.Background()
		k := "outage"
		if err := s.Create(ctx, k, []byte("v"), time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Get(ctx, k); err != nil {
			t.Fatal(err)
		}
		stop()
		_, err := s.Take(ctx, k)
		if err == nil || errors.Is(err, gate.ErrNotFound) {
			t.Fatalf("Take with the server stopped: %v, want an outage error", err)
		}
		t.Logf("Take with the server stopped: %v", err)
		if _, err := s.Get(ctx, k); err == nil || errors.Is(err, gate.ErrNotFound) {
			t.Fatalf("Get with the server stopped: %v, want an outage error", err)
		}
	})
}

func TestIntegrationRedisServer(t *testing.T) {
	integration(t)
	testAgainst(t, startRedisServer)
}

func TestIntegrationValkeyDocker(t *testing.T) {
	integration(t)
	testAgainst(t, startValkey)
}
