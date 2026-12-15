// Package redis keeps the gate's pending approvals in Redis (6.2 or later) or Valkey, so that several replicas of
// the gate share them.
//
// Every operation is one atomic server command: Create is SET NX PXAT, Take is GETDEL (the single-use guarantee),
// Swap is a short script that compares and replaces the value while keeping its expiry. Expiry is the server's own
// key expiry, so an expired key is a missing key for every operation.
//
// The store fails closed. A nil reply is the only answer read as "not found"; a timeout, a connection error, an
// error reply or an unexpected answer is returned as an error, which the gate treats as an outage and refuses.
package redis

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/cB-Sigma/wetsign/gate"
)

// DefaultKeyPrefix is put in front of every key the store writes.
const DefaultKeyPrefix = "wetsign:"

// DefaultTimeout bounds each operation.
const DefaultTimeout = 2 * time.Second

// Options configures the store. Either Client or Addrs is set, not both.
type Options struct {
	// Client is a ready client (single node, cluster or sentinel). The store does not close it.
	Client goredis.UniversalClient

	// Addrs are the server addresses (host:port). One address is a single server; several are a cluster, or a
	// sentinel group when MasterName is set.
	Addrs []string
	// MasterName selects sentinel mode.
	MasterName string
	Username   string
	Password   string
	// DB is the database number (single server and sentinel only).
	DB int
	// TLS, when set, is used for every connection.
	TLS *tls.Config

	// KeyPrefix is put in front of every key. Default "wetsign:".
	KeyPrefix string
	// Timeout bounds each operation. Default 2 s.
	Timeout time.Duration
}

// Store implements gate.Store.
type Store struct {
	client  goredis.UniversalClient
	owned   bool
	prefix  string
	timeout time.Duration
}

var _ gate.Store = (*Store)(nil)

// New returns a store. It does not contact the server; use Ping for a readiness check.
func New(opts Options) (*Store, error) {
	s := &Store{prefix: opts.KeyPrefix, timeout: opts.Timeout}
	if s.prefix == "" {
		s.prefix = DefaultKeyPrefix
	}
	if s.timeout == 0 {
		s.timeout = DefaultTimeout
	}
	if s.timeout < 0 {
		return nil, errors.New("redis store: timeout must be positive")
	}
	switch {
	case opts.Client != nil && len(opts.Addrs) > 0:
		return nil, errors.New("redis store: set either a client or addresses, not both")
	case opts.Client != nil:
		s.client = opts.Client
	case len(opts.Addrs) > 0:
		for _, a := range opts.Addrs {
			if a == "" {
				return nil, errors.New("redis store: empty address")
			}
		}
		s.client = goredis.NewUniversalClient(&goredis.UniversalOptions{
			Addrs:                 opts.Addrs,
			MasterName:            opts.MasterName,
			Username:              opts.Username,
			Password:              opts.Password,
			DB:                    opts.DB,
			TLSConfig:             opts.TLS,
			ContextTimeoutEnabled: true,
			DialTimeout:           s.timeout,
			ReadTimeout:           s.timeout,
			WriteTimeout:          s.timeout,
		})
		s.owned = true
	default:
		return nil, errors.New("redis store: no client and no address")
	}
	return s, nil
}

// Close closes the client the store created. A client passed in Options is left open.
func (s *Store) Close() error {
	if s.owned {
		return s.client.Close()
	}
	return nil
}

// Ping checks that the server answers.
func (s *Store) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	if err := s.client.Ping(ctx).Err(); err != nil {
		return outage("ping", err)
	}
	return nil
}

func (s *Store) key(k string) string { return s.prefix + k }

func outage(op string, err error) error {
	return fmt.Errorf("redis store: %s: %w", op, err)
}

func (s *Store) Create(ctx context.Context, key string, value []byte, expires time.Time) error {
	if !time.Now().Before(expires) {
		return errors.New("redis store: expiry is not in the future")
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	res, err := s.client.Do(ctx, "SET", s.key(key), value, "NX", "PXAT", expires.UnixMilli()).Result()
	if errors.Is(err, goredis.Nil) {
		return gate.ErrExists
	}
	if err != nil {
		return outage("create", err)
	}
	if res != "OK" {
		return outage("create", fmt.Errorf("unexpected reply %T", res))
	}
	return nil
}

func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	v, err := s.client.Get(ctx, s.key(key)).Bytes()
	if errors.Is(err, goredis.Nil) {
		return nil, gate.ErrNotFound
	}
	if err != nil {
		return nil, outage("get", err)
	}
	return v, nil
}

func (s *Store) Take(ctx context.Context, key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	v, err := s.client.GetDel(ctx, s.key(key)).Bytes()
	if errors.Is(err, goredis.Nil) {
		return nil, gate.ErrNotFound
	}
	if err != nil {
		return nil, outage("take", err)
	}
	return v, nil
}

// swapScript replaces the value only when it is exactly ARGV[1], keeping the key's expiry. It answers 0 when the
// key is missing (or expired), 1 when the value differs and 2 when it was replaced.
var swapScript = goredis.NewScript(`
local v = redis.call('GET', KEYS[1])
if v == false then return 0 end
if v ~= ARGV[1] then return 1 end
redis.call('SET', KEYS[1], ARGV[2], 'KEEPTTL')
return 2
`)

func (s *Store) Swap(ctx context.Context, key string, expected, replacement []byte) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	n, err := swapScript.Run(ctx, s.client, []string{s.key(key)}, expected, replacement).Int64()
	if err != nil {
		return outage("swap", err)
	}
	switch n {
	case 0:
		return gate.ErrNotFound
	case 1:
		return gate.ErrConflict
	case 2:
		return nil
	}
	return outage("swap", fmt.Errorf("unexpected reply %d", n))
}

func (s *Store) Delete(ctx context.Context, key string) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	if err := s.client.Del(ctx, s.key(key)).Err(); err != nil {
		return outage("delete", err)
	}
	return nil
}
