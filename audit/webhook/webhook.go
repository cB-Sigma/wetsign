// Package webhook delivers the gate's audit events to an HTTPS endpoint the adopter already runs (a log
// collector, a SIEM's HTTP input), one signed POST per event.
//
// Each delivery carries the event as JSON, an RFC 9530 Content-Digest, and an RFC 9421 signature by the gate's hop
// key (tag "wetsign-audit") covering the method, authority, path, digest, content type and the two headers
// below. Wetsign-Event names the event; Wetsign-Delivery is a random ID that stays the same across retries, so a
// receiver can drop duplicates.
//
// Events are queued and sent in the background with retries, except a Released event: it is sent at once and its
// delivery error is returned, because the gate refuses to release an action it cannot record. A full queue is
// also an error, never a silent drop. Events still failing after the last retry are logged (name and delivery
// ID only) and dropped: the queue is not durable, so keep the standard-output sink alongside this one where losing
// a non-release event matters.
package webhook

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
	"github.com/cB-Sigma/wetsign/httpsig"
)

// Tag is the purpose tag of the delivery signatures.
const Tag = "wetsign-audit"

// Header names.
const (
	HeaderEvent    = "Wetsign-Event"
	HeaderDelivery = "Wetsign-Delivery"
)

// Config configures the sink.
type Config struct {
	// URL receives the POSTs. https is required unless the host is localhost or a loopback address.
	URL string
	// Key signs every delivery. Required.
	Key *httpsig.Key
	// Timeout bounds one delivery attempt, and the whole synchronous delivery of a Released event. Default 5 s.
	Timeout time.Duration
	// QueueSize bounds the events waiting for delivery. Default 1024.
	QueueSize int
	// Retries after the first attempt, with exponential backoff. Default 5.
	Retries int
	// HTTPClient sends the deliveries. Defaults to a client with Timeout.
	HTTPClient *http.Client
	// Backoff is the first retry delay, doubled each time up to 30 s. Default 500 ms.
	Backoff time.Duration
	// Logger receives delivery failures. Defaults to slog.Default().
	Logger *slog.Logger
}

// Sink implements audit.Sink.
type Sink struct {
	cfg    Config
	client *http.Client
	queue  chan item
	mu     sync.RWMutex
	closed bool
	stop   context.CancelFunc
	ctx    context.Context
	done   chan struct{}
}

var _ audit.Sink = (*Sink)(nil)

type item struct {
	name     string
	body     []byte
	delivery string
}

// New validates the configuration and starts the delivery worker. Close stops it.
func New(cfg Config) (*Sink, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("wetsign webhook: URL is not usable")
	}
	loopbackHTTP := u.Scheme == "http" && loopback(u.Hostname())
	if u.Scheme != "https" && !loopbackHTTP {
		return nil, errors.New("wetsign webhook: URL must use https")
	}
	if cfg.Key == nil || cfg.Key.ID == "" || len(cfg.Key.Private) == 0 {
		return nil, errors.New("wetsign webhook: a signing Key is required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 1024
	}
	if cfg.Retries < 0 {
		return nil, errors.New("wetsign webhook: Retries cannot be negative")
	}
	if cfg.Retries == 0 {
		cfg.Retries = 5
	}
	if cfg.Backoff <= 0 {
		cfg.Backoff = 500 * time.Millisecond
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	ctx, stop := context.WithCancel(context.Background())
	s := &Sink{cfg: cfg, client: client, queue: make(chan item, cfg.QueueSize), ctx: ctx, stop: stop, done: make(chan struct{})}
	go s.run()
	return s, nil
}

func loopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Emit queues an event. A Released event is delivered before Emit returns, and its failure is returned.
func (s *Sink) Emit(ctx context.Context, e audit.Event) error {
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	id, err := newID()
	if err != nil {
		return err
	}
	it := item{name: e.Event, body: body, delivery: id}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return errors.New("wetsign webhook: the sink is closed")
	}
	if e.Event == audit.Released {
		ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
		defer cancel()
		return s.deliver(ctx, it, true)
	}
	select {
	case s.queue <- it:
		return nil
	default:
		return errors.New("wetsign webhook: the delivery queue is full")
	}
}

func (s *Sink) run() {
	defer close(s.done)
	for it := range s.queue {
		if s.ctx.Err() != nil {
			s.cfg.Logger.Error("audit webhook event abandoned at close", "event", it.name, "delivery", it.delivery)
			continue
		}
		if err := s.deliver(s.ctx, it, false); err != nil {
			s.cfg.Logger.Error("audit webhook delivery failed", "event", it.name, "delivery", it.delivery, "err", err)
		}
	}
}

// deliver tries until success, a permanent refusal, the retry budget or the context runs out.
func (s *Sink) deliver(ctx context.Context, it item, sync bool) error {
	wait := s.cfg.Backoff
	var last error
	for attempt := 0; attempt <= s.cfg.Retries; attempt++ {
		if attempt > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return errors.Join(last, ctx.Err())
			case <-t.C:
			}
			wait = min(wait*2, 30*time.Second)
		}
		retry, err := s.post(ctx, it)
		if err == nil {
			return nil
		}
		last = err
		if !retry {
			return err
		}
		if sync && ctx.Err() != nil {
			break
		}
	}
	return last
}

// post sends one attempt. It reports whether a failure is worth retrying.
func (s *Sink) post(ctx context.Context, it item) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.URL, bytes.NewReader(it.body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Digest", httpsig.ContentDigest(it.body))
	req.Header.Set(HeaderEvent, it.name)
	req.Header.Set(HeaderDelivery, it.delivery)
	if err := httpsig.Sign(req, s.cfg.Key.Private, httpsig.Params{
		Components: []string{"@method", "@authority", "@path", "content-digest", "content-type", "wetsign-event", "wetsign-delivery"},
		Created:    time.Now(), KeyID: s.cfg.Key.ID, Tag: Tag,
	}); err != nil {
		return false, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return true, errors.New("wetsign webhook: the receiver did not answer")
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false, nil
	}
	retry := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout
	return retry, fmt.Errorf("wetsign webhook: the receiver answered HTTP %d", resp.StatusCode)
}

// Close stops accepting events and waits until the queue is delivered or ctx ends; then it abandons what is left.
func (s *Sink) Close(ctx context.Context) error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.queue)
	}
	s.mu.Unlock()
	select {
	case <-s.done:
		s.stop()
		return nil
	case <-ctx.Done():
		s.stop()
		<-s.done
		return ctx.Err()
	}
}
