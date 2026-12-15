package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cB-Sigma/wetsign/approver/builtin"
	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/internal/storetest"
)

func integration(t *testing.T) {
	t.Helper()
	if os.Getenv("WETSIGN_INTEGRATION") != "1" {
		t.Skip("set WETSIGN_INTEGRATION=1 to run against a real Postgres")
	}
}

// pgBin finds the newest Postgres server binaries installed under /usr/lib/postgresql, or on PATH.
func pgBin() (string, error) {
	dirs, _ := filepath.Glob("/usr/lib/postgresql/*/bin")
	sort.Slice(dirs, func(i, j int) bool {
		vi, _ := strconv.Atoi(filepath.Base(filepath.Dir(dirs[i])))
		vj, _ := strconv.Atoi(filepath.Base(filepath.Dir(dirs[j])))
		return vi > vj
	})
	for _, d := range dirs {
		if _, err := os.Stat(filepath.Join(d, "initdb")); err == nil {
			return d, nil
		}
	}
	if p, err := exec.LookPath("initdb"); err == nil {
		return filepath.Dir(p), nil
	}
	return "", errors.New("no initdb under /usr/lib/postgresql/*/bin or on PATH")
}

// runAs returns the credential to run Postgres with: it refuses to run as root, so as root the server runs as the
// "postgres" user (or "nobody"); otherwise as the current user.
func runAs() (*syscall.Credential, int, int, error) {
	if os.Geteuid() != 0 {
		return nil, os.Getuid(), os.Getgid(), nil
	}
	for _, name := range []string{"postgres", "nobody"} {
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		uid, err1 := strconv.Atoi(u.Uid)
		gid, err2 := strconv.Atoi(u.Gid)
		if err1 != nil || err2 != nil || uid == 0 {
			continue
		}
		return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, uid, gid, nil
	}
	return nil, 0, 0, errors.New("running as root and there is no unprivileged user to run Postgres as")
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

// startPostgres initialises a throwaway cluster in a temporary directory and runs it on a unix socket in that
// directory. It skips the test, with the reason, when it cannot.
func startPostgres(t *testing.T) (*pgxpool.Pool, func()) {
	t.Helper()
	bin, err := pgBin()
	if err != nil {
		t.Skipf("cannot start Postgres: %v", err)
	}
	cred, uid, gid, err := runAs()
	if err != nil {
		t.Skipf("cannot start Postgres: %v", err)
	}
	// Not t.TempDir: its parent directories are private to the test's user, and the server may run as another.
	dir, err := os.MkdirTemp("", "wetsign-pg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chown(dir, uid, gid); err != nil {
		t.Skipf("cannot start Postgres: %v", err)
	}
	data := filepath.Join(dir, "data")
	cmd := func(name string, args ...string) *exec.Cmd {
		c := exec.Command(filepath.Join(bin, name), args...)
		c.Dir = dir
		c.Env = append(os.Environ(), "LC_ALL=C", "TZ=UTC")
		if cred != nil {
			c.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
		}
		return c
	}
	if out, err := cmd("initdb", "-D", data, "-U", "postgres", "--auth=trust", "-E", "UTF8", "--no-sync").CombinedOutput(); err != nil {
		t.Skipf("cannot start Postgres: initdb: %v: %s", err, strings.TrimSpace(string(out)))
	}
	port := freePort(t)
	srv := cmd("postgres", "-D", data, "-p", strconv.Itoa(port), "-k", dir, "-c", "listen_addresses=",
		"-c", "fsync=off", "-c", "max_connections=200")
	var log bytes.Buffer
	srv.Stdout, srv.Stderr = &log, &log
	if err := srv.Start(); err != nil {
		t.Skipf("cannot start Postgres: %v", err)
	}
	done := make(chan struct{})
	go func() { _ = srv.Wait(); close(done) }()
	stop := func() {
		select {
		case <-done:
			return
		default:
		}
		_ = srv.Process.Signal(syscall.SIGINT) // fast shutdown; best effort, Kill follows
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			_ = srv.Process.Kill()
			<-done
		}
	}
	t.Cleanup(stop)

	dsn := fmt.Sprintf("host=%s port=%d user=postgres dbname=postgres sslmode=disable pool_max_conns=32", dir, port)
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	deadline := time.Now().Add(30 * time.Second)
	for {
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err == nil {
			pctx, cancel := context.WithTimeout(ctx, time.Second)
			err = pool.Ping(pctx)
			cancel()
			if err == nil {
				t.Cleanup(pool.Close)
				var version string
				if err := pool.QueryRow(ctx, "SELECT version()").Scan(&version); err == nil {
					t.Log(version)
				}
				return pool, stop
			}
			pool.Close()
		}
		select {
		case <-done:
			t.Skipf("cannot start Postgres: the server exited: %s", strings.TrimSpace(log.String()))
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("Postgres did not accept connections: %v\n%s", err, log.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func newIntegrationStore(t *testing.T, pool *pgxpool.Pool, opts Options) *Store {
	t.Helper()
	ctx := context.Background()
	s, err := New(ctx, pool, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	// Migrate is idempotent.
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	return s
}

func TestIntegrationPostgres(t *testing.T) {
	integration(t)
	pool, stop := startPostgres(t)
	ctx := context.Background()
	s := newIntegrationStore(t, pool, Options{})

	t.Run("Conformance", func(t *testing.T) {
		storetest.Run(t, func(*testing.T) gate.Store { return s })
	})

	t.Run("ConcurrentMigrate", func(t *testing.T) {
		o := Options{TablePrefix: "concurrent_"}
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st, err := New(ctx, pool, o)
				if err == nil {
					err = st.Migrate(ctx)
				}
				if err != nil {
					errs <- err
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
	})

	t.Run("TakeUnderLoad", func(t *testing.T) {
		const goroutines = 64
		for round := 0; round < 20; round++ {
			k := fmt.Sprintf("load/%d/%d", time.Now().UnixNano(), round)
			if err := s.Create(ctx, k, []byte("once"), time.Now().Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			var wins atomic.Int64
			var wg sync.WaitGroup
			start := make(chan struct{})
			errs := make(chan error, goroutines)
			for i := 0; i < goroutines; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					v, err := s.Take(ctx, k)
					switch {
					case err == nil && string(v) == "once":
						wins.Add(1)
					case err == nil:
						errs <- fmt.Errorf("Take returned %q", v)
					case !errors.Is(err, gate.ErrNotFound):
						errs <- err
					}
				}()
			}
			close(start)
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Error(err)
			}
			if n := wins.Load(); n != 1 {
				t.Fatalf("round %d: %d of %d callers got the value", round, n, goroutines)
			}
		}
	})

	t.Run("Sweep", func(t *testing.T) {
		sw := newIntegrationStore(t, pool, Options{TablePrefix: "sweep_"})
		if err := sw.Create(ctx, "short", []byte("v"), time.Now().Add(storetest.TTL)); err != nil {
			t.Fatal(err)
		}
		if err := sw.Create(ctx, "long", []byte("v"), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(storetest.TTL + 500*time.Millisecond)
		n, err := sw.Sweep(ctx)
		if err != nil || n != 1 {
			t.Fatalf("Sweep = %d, %v; want 1", n, err)
		}
		if _, err := sw.Get(ctx, "long"); err != nil {
			t.Fatalf("live row swept: %v", err)
		}
	})

	t.Run("NoTablesFailsClosed", func(t *testing.T) {
		st, err := New(ctx, pool, Options{TablePrefix: "never_migrated_"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Take(ctx, "k"); err == nil || errors.Is(err, gate.ErrNotFound) {
			t.Fatalf("Take without a table: %v", err)
		}
		if _, err := st.Get(ctx, "k"); err == nil || errors.Is(err, gate.ErrNotFound) {
			t.Fatalf("Get without a table: %v", err)
		}
		if err := st.Swap(ctx, "k", nil, nil); err == nil || errors.Is(err, gate.ErrNotFound) {
			t.Fatalf("Swap without a table: %v", err)
		}
	})

	t.Run("Credentials", func(t *testing.T) { credentials(t, pool) })

	// Last: the server is stopped.
	t.Run("OutageMidway", func(t *testing.T) {
		k := "outage"
		if err := s.Create(ctx, k, []byte("v"), time.Now().Add(time.Minute)); err != nil {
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

func cred(subject string, id byte, mode string) builtin.Credential {
	return builtin.Credential{
		Subject:   subject,
		Mode:      mode,
		Label:     "key " + string(rune('A'+id)),
		Attested:  mode == builtin.ModeKey,
		AAGUID:    "00000000-0000-0000-0000-000000000000",
		CreatedAt: time.Date(2026, 1, 1, 0, 0, int(id), 0, time.UTC),
		Data: webauthn.Credential{
			ID:        []byte{0xc0, id, 0x00, 0xff},
			PublicKey: []byte{1, 2, 3, id},
			Authenticator: webauthn.Authenticator{
				SignCount: uint32(id),
			},
		},
	}
}

func credentials(t *testing.T, pool *pgxpool.Pool) {
	ctx := context.Background()
	c, err := NewCredentials(ctx, pool, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	alice1, alice2, bob1 := cred("alice", 1, builtin.ModeKey), cred("alice", 2, builtin.ModePasskey), cred("bob", 3, builtin.ModePhone)
	for _, x := range []builtin.Credential{alice2, alice1, bob1} {
		if err := c.Add(ctx, x); err != nil {
			t.Fatalf("Add %x: %v", x.Data.ID, err)
		}
	}

	// A credential ID is unique across subjects.
	dup := cred("bob", 1, builtin.ModePasskey)
	if err := c.Add(ctx, dup); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("Add duplicate ID for another subject: %v", err)
	}
	if err := c.Add(ctx, alice1); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("Add duplicate: %v", err)
	}
	if err := c.Add(ctx, builtin.Credential{Subject: "x"}); err == nil {
		t.Fatal("Add without an ID succeeded")
	}

	list := func(subject string) []builtin.Credential {
		t.Helper()
		l, err := c.List(ctx, subject)
		if err != nil {
			t.Fatalf("List(%s): %v", subject, err)
		}
		return l
	}
	got := list("alice")
	if len(got) != 2 || !bytes.Equal(got[0].Data.ID, alice1.Data.ID) || !bytes.Equal(got[1].Data.ID, alice2.Data.ID) {
		t.Fatalf("List(alice) = %+v", got)
	}
	if got[0].Label != alice1.Label || !got[0].Attested || got[0].Mode != builtin.ModeKey ||
		!got[0].CreatedAt.Equal(alice1.CreatedAt) || !bytes.Equal(got[0].Data.PublicKey, alice1.Data.PublicKey) {
		t.Fatalf("round trip: %+v", got[0])
	}
	if l := list("bob"); len(l) != 1 || !bytes.Equal(l[0].Data.ID, bob1.Data.ID) {
		t.Fatalf("List(bob) = %+v", l)
	}
	if l := list("nobody"); len(l) != 0 {
		t.Fatalf("List(nobody) = %+v", l)
	}

	// Update moves the counter; it only touches the subject's own credential.
	alice1.Data.Authenticator.SignCount = 42
	if err := c.Update(ctx, alice1); err != nil {
		t.Fatal(err)
	}
	if l := list("alice"); l[0].Data.Authenticator.SignCount != 42 {
		t.Fatalf("Update not stored: %+v", l[0])
	}
	stolen := bob1
	stolen.Subject = "alice"
	if err := c.Update(ctx, stolen); !errors.Is(err, builtin.ErrNoCredential) {
		t.Fatalf("Update of another subject's credential: %v", err)
	}
	if err := c.Update(ctx, cred("alice", 9, builtin.ModeKey)); !errors.Is(err, builtin.ErrNoCredential) {
		t.Fatalf("Update of a missing credential: %v", err)
	}

	// Remove only removes the subject's own credential.
	if err := c.Remove(ctx, "alice", bob1.Data.ID); !errors.Is(err, builtin.ErrNoCredential) {
		t.Fatalf("Remove of another subject's credential: %v", err)
	}
	if err := c.Remove(ctx, "alice", alice1.Data.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(ctx, "alice", alice1.Data.ID); !errors.Is(err, builtin.ErrNoCredential) {
		t.Fatalf("second Remove: %v", err)
	}
	if l := list("alice"); len(l) != 1 || !bytes.Equal(l[0].Data.ID, alice2.Data.ID) {
		t.Fatalf("List after Remove = %+v", l)
	}
	// A removed ID can be enrolled again.
	if err := c.Add(ctx, alice1); err != nil {
		t.Fatalf("re-Add after Remove: %v", err)
	}

	// A record that does not match its row is refused, not served.
	if _, err := pool.Exec(ctx, `UPDATE wetsign_credentials SET subject = 'mallory' WHERE credential_id = $1`, bob1.Data.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.List(ctx, "mallory"); err == nil {
		t.Fatal("List served a record whose subject does not match its row")
	}
}
