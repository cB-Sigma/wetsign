// Package storetest is the conformance suite every gate.Store must pass: the memory store, Redis or Valkey, and
// Postgres. It checks the contract the gate relies on, above all that Take hands a value out at most once and that
// an expired key behaves exactly like a missing one.
package storetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/gate"
)

// TTL is the lifetime the expiry tests give a key. It is long enough to survive stores that keep whole seconds or
// milliseconds and short enough to keep the suite quick.
const TTL = 1500 * time.Millisecond

// Run runs the suite. newStore is called once per subtest and must return an empty store (or one whose keys cannot
// collide with another subtest's).
func Run(t *testing.T, newStore func(t *testing.T) gate.Store) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(t *testing.T, s gate.Store)
	}{
		{"RoundTripBinary", roundTripBinary},
		{"CreateExisting", createExisting},
		{"Missing", missing},
		{"SwapConflict", swapConflict},
		{"SwapRoundTrip", swapRoundTrip},
		{"SwapKeepsExpiry", swapKeepsExpiry},
		{"Expiry", expiry},
		{"CreatePastExpiry", createPastExpiry},
		{"DeleteMissing", deleteMissing},
		{"Delete", deleteKey},
		{"TakeOnce", takeOnce},
		{"ConcurrentTake", concurrentTake},
		{"ConcurrentSwap", concurrentSwap},
		{"ValueIsCopied", valueIsCopied},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.fn(t, newStore(t))
		})
	}
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

var counter atomic.Int64

// key returns a key unique to this run, so stores shared between subtests do not collide.
func key(_ *testing.T) string {
	return fmt.Sprintf("storetest/%d/%d", time.Now().UnixNano(), counter.Add(1))
}

func later() time.Time { return time.Now().Add(time.Minute) }

// binary holds every byte value, a NUL and invalid UTF-8.
func binary() []byte {
	b := make([]byte, 0, 260)
	for i := 0; i < 256; i++ {
		b = append(b, byte(i))
	}
	return append(b, 0, 0xff, 0xfe, 0)
}

func mustCreate(t *testing.T, s gate.Store, k string, v []byte, exp time.Time) {
	t.Helper()
	if err := s.Create(ctx(t), k, v, exp); err != nil {
		t.Fatalf("Create(%q): %v", k, err)
	}
}

func wantValue(t *testing.T, s gate.Store, k string, want []byte) {
	t.Helper()
	got, err := s.Get(ctx(t), k)
	if err != nil {
		t.Fatalf("Get(%q): %v", k, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Get(%q) = %x, want %x", k, got, want)
	}
}

func wantErr(t *testing.T, op string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: err = %v, want %v", op, err, want)
	}
}

func roundTripBinary(t *testing.T, s gate.Store) {
	k := key(t)
	v := binary()
	mustCreate(t, s, k, v, later())
	wantValue(t, s, k, v)

	empty := key(t)
	mustCreate(t, s, empty, []byte{}, later())
	got, err := s.Get(ctx(t), empty)
	if err != nil || len(got) != 0 {
		t.Fatalf("Get(empty) = %x, %v", got, err)
	}
}

func createExisting(t *testing.T, s gate.Store) {
	k := key(t)
	mustCreate(t, s, k, []byte("first"), later())
	wantErr(t, "Create on existing key", s.Create(ctx(t), k, []byte("second"), later()), gate.ErrExists)
	wantValue(t, s, k, []byte("first"))
}

func missing(t *testing.T, s gate.Store) {
	k := key(t)
	_, err := s.Get(ctx(t), k)
	wantErr(t, "Get missing", err, gate.ErrNotFound)
	_, err = s.Take(ctx(t), k)
	wantErr(t, "Take missing", err, gate.ErrNotFound)
	wantErr(t, "Swap missing", s.Swap(ctx(t), k, []byte("a"), []byte("b")), gate.ErrNotFound)
	// Nothing was created by the failed calls.
	_, err = s.Get(ctx(t), k)
	wantErr(t, "Get after failed Swap", err, gate.ErrNotFound)
}

func swapConflict(t *testing.T, s gate.Store) {
	k := key(t)
	mustCreate(t, s, k, []byte("current"), later())
	wantErr(t, "Swap stale", s.Swap(ctx(t), k, []byte("stale"), []byte("next")), gate.ErrConflict)
	wantValue(t, s, k, []byte("current"))
	// A prefix of the current value is not the current value.
	wantErr(t, "Swap prefix", s.Swap(ctx(t), k, []byte("curr"), []byte("next")), gate.ErrConflict)
	wantValue(t, s, k, []byte("current"))
}

func swapRoundTrip(t *testing.T, s gate.Store) {
	k := key(t)
	v1, v2 := binary(), append([]byte("v2:"), binary()...)
	mustCreate(t, s, k, v1, later())
	if err := s.Swap(ctx(t), k, v1, v2); err != nil {
		t.Fatalf("Swap: %v", err)
	}
	wantValue(t, s, k, v2)
	wantErr(t, "Swap from replaced value", s.Swap(ctx(t), k, v1, []byte("x")), gate.ErrConflict)
}

func swapKeepsExpiry(t *testing.T, s gate.Store) {
	k := key(t)
	mustCreate(t, s, k, []byte("a"), time.Now().Add(TTL))
	if err := s.Swap(ctx(t), k, []byte("a"), []byte("b")); err != nil {
		t.Fatalf("Swap: %v", err)
	}
	wantValue(t, s, k, []byte("b"))
	waitGone(t, s, k)
}

// waitGone polls until the key reads as missing, failing if it outlives its expiry by a wide margin.
func waitGone(t *testing.T, s gate.Store, k string) {
	t.Helper()
	deadline := time.Now().Add(TTL + 5*time.Second)
	for {
		_, err := s.Get(ctx(t), k)
		if errors.Is(err, gate.ErrNotFound) {
			return
		}
		if err != nil {
			t.Fatalf("Get while waiting for expiry: %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("key %q did not expire", k)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func expiry(t *testing.T, s gate.Store) {
	k := key(t)
	mustCreate(t, s, k, []byte("short"), time.Now().Add(TTL))
	wantValue(t, s, k, []byte("short"))
	waitGone(t, s, k)

	_, err := s.Take(ctx(t), k)
	wantErr(t, "Take expired", err, gate.ErrNotFound)
	wantErr(t, "Swap expired", s.Swap(ctx(t), k, []byte("short"), []byte("x")), gate.ErrNotFound)
	if err := s.Delete(ctx(t), k); err != nil {
		t.Fatalf("Delete expired: %v", err)
	}

	// An expired key does not block a new one under the same name.
	k2 := key(t)
	mustCreate(t, s, k2, []byte("old"), time.Now().Add(TTL))
	waitGone(t, s, k2)
	mustCreate(t, s, k2, []byte("new"), later())
	wantValue(t, s, k2, []byte("new"))
	got, err := s.Take(ctx(t), k2)
	if err != nil || string(got) != "new" {
		t.Fatalf("Take after re-create = %q, %v", got, err)
	}
}

func createPastExpiry(t *testing.T, s gate.Store) {
	k := key(t)
	if err := s.Create(ctx(t), k, []byte("v"), time.Now().Add(-time.Second)); err == nil {
		t.Fatal("Create with an expiry in the past succeeded")
	}
	_, err := s.Get(ctx(t), k)
	wantErr(t, "Get after refused Create", err, gate.ErrNotFound)
}

func deleteMissing(t *testing.T, s gate.Store) {
	if err := s.Delete(ctx(t), key(t)); err != nil {
		t.Fatalf("Delete missing: %v", err)
	}
}

func deleteKey(t *testing.T, s gate.Store) {
	k := key(t)
	mustCreate(t, s, k, []byte("v"), later())
	if err := s.Delete(ctx(t), k); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	_, err := s.Get(ctx(t), k)
	wantErr(t, "Get after Delete", err, gate.ErrNotFound)
	mustCreate(t, s, k, []byte("again"), later())
	wantValue(t, s, k, []byte("again"))
}

func takeOnce(t *testing.T, s gate.Store) {
	k := key(t)
	v := binary()
	mustCreate(t, s, k, v, later())
	got, err := s.Take(ctx(t), k)
	if err != nil || !bytes.Equal(got, v) {
		t.Fatalf("Take = %x, %v", got, err)
	}
	_, err = s.Take(ctx(t), k)
	wantErr(t, "second Take", err, gate.ErrNotFound)
	_, err = s.Get(ctx(t), k)
	wantErr(t, "Get after Take", err, gate.ErrNotFound)
}

const workers = 64

func concurrentTake(t *testing.T, s gate.Store) {
	for round := 0; round < 5; round++ {
		k := key(t)
		v := []byte(fmt.Sprintf("value-%d", round))
		mustCreate(t, s, k, v, later())
		var wins atomic.Int64
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				got, err := s.Take(ctx(t), k)
				switch {
				case err == nil:
					if !bytes.Equal(got, v) {
						errs <- fmt.Errorf("s.Take returned %q", got)
					}
					wins.Add(1)
				case !errors.Is(err, gate.ErrNotFound):
					errs <- err
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Errorf("concurrent Take: %v", err)
		}
		if n := wins.Load(); n != 1 {
			t.Fatalf("round %d: %d callers got the value, want exactly 1", round, n)
		}
	}
}

func concurrentSwap(t *testing.T, s gate.Store) {
	for round := 0; round < 5; round++ {
		k := key(t)
		old := []byte("old")
		mustCreate(t, s, k, old, later())
		var wins atomic.Int64
		var winner atomic.Value
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				next := []byte(fmt.Sprintf("new-%d", i))
				err := s.Swap(ctx(t), k, old, next)
				switch {
				case err == nil:
					wins.Add(1)
					winner.Store(next)
				case !errors.Is(err, gate.ErrConflict):
					errs <- err
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Errorf("concurrent Swap: %v", err)
		}
		if n := wins.Load(); n != 1 {
			t.Fatalf("round %d: %d Swaps succeeded, want exactly 1", round, n)
		}
		wantValue(t, s, k, winner.Load().([]byte))
	}
}

// valueIsCopied checks that neither the store nor the caller can change the other's bytes afterwards.
func valueIsCopied(t *testing.T, s gate.Store) {
	k := key(t)
	v := []byte("original")
	mustCreate(t, s, k, v, later())
	v[0] = 'X'
	got, err := s.Get(ctx(t), k)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != "original" {
		t.Fatalf("stored value changed with the caller's slice: %q", got)
	}
	got[0] = 'Y'
	wantValue(t, s, k, []byte("original"))
}
