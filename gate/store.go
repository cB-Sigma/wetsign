package gate

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"
)

// Store errors. Any other error from a Store is treated as an outage, and an outage refuses.
var (
	ErrNotFound = errors.New("wetsign: not found")
	ErrExists   = errors.New("wetsign: already exists")
	ErrConflict = errors.New("wetsign: changed by someone else")
)

// Store is the small key/value contract the gate keeps its pending approvals in. Every operation is atomic, and
// an expired key behaves exactly like a missing one. Implementations: memory (here), Redis or Valkey, Postgres.
type Store interface {
	// Create writes value under key until expires. It fails with ErrExists when the key is present.
	Create(ctx context.Context, key string, value []byte, expires time.Time) error
	// Get returns the value, or ErrNotFound.
	Get(ctx context.Context, key string) ([]byte, error)
	// Swap replaces expected by replacement only if the stored value is exactly expected; otherwise ErrConflict (or ErrNotFound).
	// The key's expiry is unchanged.
	Swap(ctx context.Context, key string, expected, replacement []byte) error
	// Take returns the value and deletes it in one step: of any number of concurrent callers, at most one gets the
	// value and every other gets ErrNotFound. This is the single-use guarantee.
	Take(ctx context.Context, key string) ([]byte, error)
	// Delete removes the key. A missing key is not an error.
	Delete(ctx context.Context, key string) error
}

type memEntry struct {
	value   []byte
	expires time.Time
}

// MemoryStore keeps state in the process. It is the default: correct for one replica, lost on restart (a restart
// voids pending approvals, which fails closed).
type MemoryStore struct {
	mu    sync.Mutex
	items map[string]memEntry
	now   func() time.Time
	ops   int
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{items: map[string]memEntry{}, now: time.Now}
}

// live returns the entry if present and not expired. Caller holds the lock.
func (m *MemoryStore) live(key string) (memEntry, bool) {
	e, ok := m.items[key]
	if !ok {
		return memEntry{}, false
	}
	if !m.now().Before(e.expires) {
		delete(m.items, key)
		return memEntry{}, false
	}
	return e, true
}

// sweep drops expired entries now and then so abandoned approvals do not pile up. Caller holds the lock.
func (m *MemoryStore) sweep() {
	m.ops++
	if m.ops < 1024 {
		return
	}
	m.ops = 0
	now := m.now()
	for k, e := range m.items {
		if !now.Before(e.expires) {
			delete(m.items, k)
		}
	}
}

func (m *MemoryStore) Create(_ context.Context, key string, value []byte, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep()
	if _, ok := m.live(key); ok {
		return ErrExists
	}
	if !m.now().Before(expires) {
		return errors.New("wetsign: expiry is not in the future")
	}
	m.items[key] = memEntry{value: bytes.Clone(value), expires: expires}
	return nil
}

func (m *MemoryStore) Get(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.live(key)
	if !ok {
		return nil, ErrNotFound
	}
	return bytes.Clone(e.value), nil
}

func (m *MemoryStore) Swap(_ context.Context, key string, expected, replacement []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.live(key)
	if !ok {
		return ErrNotFound
	}
	if !bytes.Equal(e.value, expected) {
		return ErrConflict
	}
	m.items[key] = memEntry{value: bytes.Clone(replacement), expires: e.expires}
	return nil
}

func (m *MemoryStore) Take(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.live(key)
	if !ok {
		return nil, ErrNotFound
	}
	delete(m.items, key)
	return e.value, nil
}

func (m *MemoryStore) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.items, key)
	return nil
}
