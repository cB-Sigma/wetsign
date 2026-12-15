package redis

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"

	"github.com/cB-Sigma/wetsign/gate"
	"github.com/cB-Sigma/wetsign/internal/storetest"
)

// newMini starts miniredis with keys expiring on the wall clock, as on a real server.
func newMini(t *testing.T) *miniredis.Miniredis {
	t.Helper()
	m := miniredis.RunT(t)
	m.ClockTTL(true)
	return m
}

func newStore(t *testing.T, addr string, opts Options) *Store {
	t.Helper()
	opts.Addrs = []string{addr}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestConformanceMiniredis(t *testing.T) {
	m := newMini(t)
	s := newStore(t, m.Addr(), Options{})
	storetest.Run(t, func(*testing.T) gate.Store { return s })
}

func TestKeyPrefix(t *testing.T) {
	m := newMini(t)
	s := newStore(t, m.Addr(), Options{})
	if err := s.Create(context.Background(), "a", []byte("v"), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !m.Exists("wetsign:a") {
		t.Fatalf("keys: %v", m.Keys())
	}
	p := newStore(t, m.Addr(), Options{KeyPrefix: "other/"})
	if _, err := p.Get(context.Background(), "a"); !errors.Is(err, gate.ErrNotFound) {
		t.Fatalf("Get under another prefix: %v", err)
	}
}

func TestNewOptions(t *testing.T) {
	c := goredis.NewClient(&goredis.Options{Addr: "127.0.0.1:1"})
	defer c.Close()
	for name, o := range map[string]Options{
		"none":     {},
		"both":     {Client: c, Addrs: []string{"127.0.0.1:1"}},
		"empty":    {Addrs: []string{""}},
		"negative": {Client: c, Timeout: -time.Second},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("%s: New accepted %+v", name, o)
		}
	}
	s, err := New(Options{Client: c})
	if err != nil {
		t.Fatal(err)
	}
	if s.prefix != DefaultKeyPrefix || s.timeout != DefaultTimeout {
		t.Fatalf("defaults: %q %v", s.prefix, s.timeout)
	}
}

// TestFailsClosed checks that every kind of failure is an error and never "not found" or success.
func TestFailsClosed(t *testing.T) {
	ctx := context.Background()
	m := newMini(t)
	s := newStore(t, m.Addr(), Options{Timeout: 300 * time.Millisecond})

	// A key of another type is an error reply, not a missing key.
	if _, err := m.Lpush(DefaultKeyPrefix+"list", "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "list"); err == nil || errors.Is(err, gate.ErrNotFound) {
		t.Fatalf("Get wrong type: %v", err)
	}
	if _, err := s.Take(ctx, "list"); err == nil || errors.Is(err, gate.ErrNotFound) {
		t.Fatalf("Take wrong type: %v", err)
	}
	if err := s.Swap(ctx, "list", []byte("a"), []byte("b")); err == nil || errors.Is(err, gate.ErrNotFound) || errors.Is(err, gate.ErrConflict) {
		t.Fatalf("Swap wrong type: %v", err)
	}

	// Server errors.
	m.SetError("LOADING the server is busy")
	if _, err := s.Take(ctx, "x"); err == nil || errors.Is(err, gate.ErrNotFound) {
		t.Fatalf("Take with server error: %v", err)
	}
	if err := s.Create(ctx, "x", []byte("v"), time.Now().Add(time.Minute)); err == nil || errors.Is(err, gate.ErrExists) {
		t.Fatalf("Create with server error: %v", err)
	}
	m.SetError("")

	// The server goes away.
	m.Close()
	if _, err := s.Take(ctx, "x"); err == nil || errors.Is(err, gate.ErrNotFound) {
		t.Fatalf("Take with the server down: %v", err)
	}
	if _, err := s.Get(ctx, "x"); err == nil || errors.Is(err, gate.ErrNotFound) {
		t.Fatalf("Get with the server down: %v", err)
	}
	if err := s.Delete(ctx, "x"); err == nil {
		t.Fatal("Delete with the server down succeeded")
	}
	if err := s.Ping(ctx); err == nil {
		t.Fatal("Ping with the server down succeeded")
	}
}
