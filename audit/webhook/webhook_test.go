package webhook

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/httpsig"
)

type receiver struct {
	t     *testing.T
	srv   *httptest.Server
	key   *httpsig.Key
	mu    sync.Mutex
	got   []audit.Event
	ids   []string
	fail  int // answer 500 to this many requests first
	block chan struct{}
	bad   int
}

func newReceiver(t *testing.T, key *httpsig.Key) *receiver {
	r := &receiver{t: t, key: key}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) serve(w http.ResponseWriter, req *http.Request) {
	if r.block != nil {
		<-r.block
	}
	body, _ := io.ReadAll(req.Body)
	_, err := httpsig.Verify(req, body, httpsig.VerifyOptions{Key: r.key.Lookup(), Tag: Tag,
		Required: []string{"@method", "@authority", "@path", "content-digest", "content-type", "wetsign-event", "wetsign-delivery"}})
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.bad++
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	r.ids = append(r.ids, req.Header.Get(HeaderDelivery))
	if r.fail > 0 {
		r.fail--
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var e audit.Event
	if json.Unmarshal(body, &e) != nil || req.Header.Get(HeaderEvent) != e.Event {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	r.got = append(r.got, e)
	w.WriteHeader(http.StatusNoContent)
}

func (r *receiver) events() []audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]audit.Event(nil), r.got...)
}

func key(t *testing.T) *httpsig.Key {
	k, err := httpsig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func newSink(t *testing.T, url string, k *httpsig.Key, mut func(*Config)) *Sink {
	t.Helper()
	cfg := Config{URL: url, Key: k, Backoff: 5 * time.Millisecond, Timeout: time.Second, Logger: quiet}
	if mut != nil {
		mut(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDeliversSignedEvents(t *testing.T) {
	k := key(t)
	r := newReceiver(t, k)
	s := newSink(t, r.srv.URL+"/audit", k, nil)
	for _, name := range []string{audit.Challenged, audit.Started, audit.Approved} {
		if err := s.Emit(context.Background(), audit.Event{Event: name, Approval: "a1"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.events(); len(got) != 3 || got[0].Event != audit.Challenged || r.bad != 0 {
		t.Fatalf("got %v (bad %d)", got, r.bad)
	}
	// A receiver that knows another key refuses.
	r2 := newReceiver(t, key(t))
	s2 := newSink(t, r2.srv.URL, k, func(c *Config) { c.Retries = 1 })
	if err := s2.Emit(context.Background(), audit.Event{Event: audit.Released}); err == nil || r2.bad == 0 {
		t.Fatal("delivery with an unknown key accepted")
	}
	_ = s2.Close(context.Background())
}

func TestRetriesKeepTheDeliveryID(t *testing.T) {
	k := key(t)
	r := newReceiver(t, k)
	r.fail = 3
	s := newSink(t, r.srv.URL, k, nil)
	if err := s.Emit(context.Background(), audit.Event{Event: audit.Approved}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close(context.Background())
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.got) != 1 || len(r.ids) != 4 {
		t.Fatalf("got %d events after %d attempts", len(r.got), len(r.ids))
	}
	for _, id := range r.ids {
		if id != r.ids[0] || id == "" {
			t.Fatalf("delivery IDs differ across retries: %v", r.ids)
		}
	}
}

func TestQueueFull(t *testing.T) {
	k := key(t)
	r := newReceiver(t, k)
	r.block = make(chan struct{})
	s := newSink(t, r.srv.URL, k, func(c *Config) { c.QueueSize = 2 })
	var err error
	for i := 0; i < 5 && err == nil; i++ {
		err = s.Emit(context.Background(), audit.Event{Event: audit.Started})
	}
	if err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatalf("queue full: %v", err)
	}
	close(r.block)
	_ = s.Close(context.Background())
}

func TestReleasedIsSynchronous(t *testing.T) {
	k := key(t)
	r := newReceiver(t, k)
	s := newSink(t, r.srv.URL, k, nil)
	if err := s.Emit(context.Background(), audit.Event{Event: audit.Released, Receipt: "x.y.z"}); err != nil {
		t.Fatal(err)
	}
	// Delivered before Emit returned, without waiting for the queue.
	if got := r.events(); len(got) != 1 || got[0].Receipt != "x.y.z" {
		t.Fatalf("got %v", got)
	}
	// A failing receiver: the error is returned, bounded by the timeout.
	r.mu.Lock()
	r.fail = 1000
	r.mu.Unlock()
	start := time.Now()
	if err := s.Emit(context.Background(), audit.Event{Event: audit.Released}); err == nil {
		t.Fatal("failed release delivery returned no error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("synchronous delivery not bounded")
	}
	// An unreachable receiver too.
	dead := newSink(t, "http://127.0.0.1:1/audit", k, func(c *Config) { c.Timeout = 300 * time.Millisecond })
	if err := dead.Emit(context.Background(), audit.Event{Event: audit.Released}); err == nil {
		t.Fatal("unreachable receiver returned no error")
	}
	_ = dead.Close(context.Background())
	_ = s.Close(context.Background())
	if err := s.Emit(context.Background(), audit.Event{Event: audit.Started}); err == nil {
		t.Fatal("emit after close accepted")
	}
}

func workerRunning() bool {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Contains(string(buf[:n]), "webhook.(*Sink).run")
}

func TestNoGoroutineLeakAfterClose(t *testing.T) {
	k := key(t)
	r := newReceiver(t, k)
	r.fail = 1 << 30 // never succeeds: the worker is retrying when Close comes
	s := newSink(t, r.srv.URL, k, func(c *Config) { c.Backoff = time.Second })
	for range 10 {
		_ = s.Emit(context.Background(), audit.Event{Event: audit.Started})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := s.Close(ctx); err == nil {
		t.Fatal("close with undelivered events reported nothing")
	}
	deadline := time.Now().Add(2 * time.Second)
	for workerRunning() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if workerRunning() {
		t.Fatal("delivery worker still running after Close")
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestConfig(t *testing.T) {
	k := key(t)
	for i, c := range []Config{{URL: "http://logs.example/in", Key: k}, {URL: "https://logs.example/in"}, {URL: "::", Key: k}, {URL: "https://logs.example", Key: k, Retries: -1}} {
		if _, err := New(c); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}
