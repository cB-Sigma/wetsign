// Package postgres keeps the gate's state in Postgres: the pending approvals (a gate.Store) and the built-in
// approver's credential table (a builtin.CredentialStore), so that several replicas of the gate share both.
//
// Every operation is a single SQL statement, atomic on its own without an explicit transaction. Expiry is compared
// with the database clock (now()) only: an expired row is a missing row for every operation, and Sweep removes
// expired rows now and then. The tables are created by Migrate, never implicitly.
//
// The store fails closed. Only a statement that ran and matched no live row is read as "not found"; a timeout, a
// connection error, a database error or a row that does not decode is returned as an error, which the gate treats
// as an outage and refuses.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cB-Sigma/wetsign/gate"
)

// DefaultTablePrefix is put in front of every table and index name.
const DefaultTablePrefix = "wetsign_"

// DefaultTimeout bounds each operation.
const DefaultTimeout = 5 * time.Second

// Options configures the store and the credential table.
type Options struct {
	// TablePrefix is put in front of the table names: lower-case letters, digits and underscores, starting with a
	// letter or underscore, at most 40 characters. Default "wetsign_" (tables wetsign_kv and wetsign_credentials).
	TablePrefix string
	// Timeout bounds each operation. Default 5 s.
	Timeout time.Duration
}

var identifier = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,39}$`)

type tables struct {
	pool    *pgxpool.Pool
	timeout time.Duration
	kv      string
	creds   string
	prefix  string
}

func newTables(ctx context.Context, pool *pgxpool.Pool, opts Options) (tables, error) {
	prefix := opts.TablePrefix
	if prefix == "" {
		prefix = DefaultTablePrefix
	}
	if !identifier.MatchString(prefix) {
		return tables{}, fmt.Errorf("postgres store: table prefix %q is not a plain lower-case identifier", prefix)
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 {
		return tables{}, errors.New("postgres store: timeout must be positive")
	}
	if pool == nil {
		return tables{}, errors.New("postgres store: no connection pool")
	}
	t := tables{pool: pool, timeout: timeout, kv: prefix + "kv", creds: prefix + "credentials", prefix: prefix}
	pctx, cancel := t.ctx(ctx)
	defer cancel()
	if err := pool.Ping(pctx); err != nil {
		return tables{}, fmt.Errorf("postgres store: %w", err)
	}
	return t, nil
}

func (t tables) ctx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, t.timeout)
}

// migrate creates both tables if they do not exist. An advisory lock keeps two replicas from racing.
func (t tables) migrate(ctx context.Context) error {
	ctx, cancel := t.ctx(ctx)
	defer cancel()
	stmts := []string{
		`SELECT pg_advisory_xact_lock(hashtext('wetsign-migrate'))`,
		`CREATE TABLE IF NOT EXISTS ` + t.kv + ` (
			key        text        PRIMARY KEY,
			value      bytea       NOT NULL,
			expires_at timestamptz NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS ` + t.kv + `_expires_idx ON ` + t.kv + ` (expires_at)`,
		`CREATE TABLE IF NOT EXISTS ` + t.creds + ` (
			credential_id bytea       PRIMARY KEY,
			subject       text        NOT NULL,
			mode          text        NOT NULL,
			attested      boolean     NOT NULL,
			created_at    timestamptz NOT NULL,
			record        jsonb       NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS ` + t.creds + `_subject_idx ON ` + t.creds + ` (subject)`,
	}
	err := pgx.BeginFunc(ctx, t.pool, func(tx pgx.Tx) error {
		for _, s := range stmts {
			if _, err := tx.Exec(ctx, s); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("postgres store: migrate: %w", err)
	}
	return nil
}

// Store implements gate.Store on the kv table.
type Store struct {
	t tables

	qCreate, qGet, qTake, qSwap, qLive, qDelete, qSweep string
}

var _ gate.Store = (*Store)(nil)

// New returns a store on pool, which the caller owns and closes. It checks that the database answers; it does not
// create tables (call Migrate).
func New(ctx context.Context, pool *pgxpool.Pool, opts Options) (*Store, error) {
	t, err := newTables(ctx, pool, opts)
	if err != nil {
		return nil, err
	}
	kv := t.kv
	return &Store{
		t: t,
		// The insert happens only for a future expiry; on a conflict the row is replaced only when it has expired.
		// The second column reports whether the expiry was in the future, so one statement tells "exists" from
		// "expiry in the past".
		qCreate: `WITH ins AS (
				INSERT INTO ` + kv + ` AS t (key, value, expires_at)
				SELECT $1::text, $2::bytea, $3::timestamptz WHERE $3::timestamptz > now()
				ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at
				WHERE t.expires_at <= now()
				RETURNING 1
			)
			SELECT (SELECT count(*) FROM ins), $3::timestamptz > now()`,
		qGet:    `SELECT value FROM ` + kv + ` WHERE key = $1 AND expires_at > now()`,
		qTake:   `DELETE FROM ` + kv + ` WHERE key = $1 AND expires_at > now() RETURNING value`,
		qSwap:   `UPDATE ` + kv + ` SET value = $3 WHERE key = $1 AND value = $2 AND expires_at > now()`,
		qLive:   `SELECT count(*) FROM ` + kv + ` WHERE key = $1 AND expires_at > now()`,
		qDelete: `DELETE FROM ` + kv + ` WHERE key = $1`,
		qSweep:  `DELETE FROM ` + kv + ` WHERE expires_at <= now()`,
	}, nil
}

// Migrate creates the kv and credential tables if they do not exist. It is safe to run on every start.
func (s *Store) Migrate(ctx context.Context) error { return s.t.migrate(ctx) }

func outage(op string, err error) error {
	return fmt.Errorf("postgres store: %s: %w", op, err)
}

func (s *Store) Create(ctx context.Context, key string, value []byte, expires time.Time) error {
	ctx, cancel := s.t.ctx(ctx)
	defer cancel()
	if value == nil {
		value = []byte{}
	}
	var n int64
	var future bool
	if err := s.t.pool.QueryRow(ctx, s.qCreate, key, value, expires).Scan(&n, &future); err != nil {
		return outage("create", err)
	}
	switch {
	case !future:
		return errors.New("postgres store: expiry is not in the future")
	case n == 1:
		return nil
	case n == 0:
		return gate.ErrExists
	}
	return outage("create", fmt.Errorf("unexpected row count %d", n))
}

func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	return s.one(ctx, "get", s.qGet, key)
}

func (s *Store) Take(ctx context.Context, key string) ([]byte, error) {
	return s.one(ctx, "take", s.qTake, key)
}

func (s *Store) one(ctx context.Context, op, q, key string) ([]byte, error) {
	ctx, cancel := s.t.ctx(ctx)
	defer cancel()
	var v []byte
	err := s.t.pool.QueryRow(ctx, q, key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, gate.ErrNotFound
	}
	if err != nil {
		return nil, outage(op, err)
	}
	if v == nil {
		v = []byte{}
	}
	return v, nil
}

func (s *Store) Swap(ctx context.Context, key string, expected, replacement []byte) error {
	ctx, cancel := s.t.ctx(ctx)
	defer cancel()
	if expected == nil {
		expected = []byte{}
	}
	if replacement == nil {
		replacement = []byte{}
	}
	tag, err := s.t.pool.Exec(ctx, s.qSwap, key, expected, replacement)
	if err != nil {
		return outage("swap", err)
	}
	switch tag.RowsAffected() {
	case 1:
		return nil
	case 0:
	default:
		return outage("swap", fmt.Errorf("unexpected row count %d", tag.RowsAffected()))
	}
	var live int64
	if err := s.t.pool.QueryRow(ctx, s.qLive, key).Scan(&live); err != nil {
		return outage("swap", err)
	}
	if live == 0 {
		return gate.ErrNotFound
	}
	return gate.ErrConflict
}

func (s *Store) Delete(ctx context.Context, key string) error {
	ctx, cancel := s.t.ctx(ctx)
	defer cancel()
	if _, err := s.t.pool.Exec(ctx, s.qDelete, key); err != nil {
		return outage("delete", err)
	}
	return nil
}

// Sweep deletes expired rows and returns how many it removed. Expired rows are already invisible to every
// operation; sweeping only reclaims space, so run it now and then (every few minutes is plenty).
func (s *Store) Sweep(ctx context.Context) (int64, error) {
	ctx, cancel := s.t.ctx(ctx)
	defer cancel()
	tag, err := s.t.pool.Exec(ctx, s.qSweep)
	if err != nil {
		return 0, outage("sweep", err)
	}
	return tag.RowsAffected(), nil
}
