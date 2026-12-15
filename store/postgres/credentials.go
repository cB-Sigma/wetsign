package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cB-Sigma/wetsign/approver/builtin"
)

// ErrDuplicate is returned by Add when the credential ID is already enrolled, for any subject.
var ErrDuplicate = errors.New("wetsign: this credential is already enrolled")

// Credentials implements builtin.CredentialStore on the credentials table. The credential ID is the primary key,
// so one authenticator can be enrolled once, for one subject. The full record is kept as JSON; subject, mode,
// attestation and creation time are also columns for queries. It holds public keys only.
type Credentials struct {
	t tables

	qList, qAdd, qUpdate, qRemove string
}

var _ builtin.CredentialStore = (*Credentials)(nil)

// NewCredentials returns the credential table on pool, which the caller owns and closes. It checks that the
// database answers; it does not create tables (call Migrate).
func NewCredentials(ctx context.Context, pool *pgxpool.Pool, opts Options) (*Credentials, error) {
	t, err := newTables(ctx, pool, opts)
	if err != nil {
		return nil, err
	}
	c := t.creds
	return &Credentials{
		t:     t,
		qList: `SELECT credential_id, subject, record FROM ` + c + ` WHERE subject = $1 ORDER BY created_at, credential_id`,
		qAdd: `INSERT INTO ` + c + ` (credential_id, subject, mode, attested, created_at, record)
			VALUES ($1, $2, $3, $4, $5, $6::jsonb) ON CONFLICT (credential_id) DO NOTHING`,
		qUpdate: `UPDATE ` + c + ` SET mode = $3, attested = $4, created_at = $5, record = $6::jsonb
			WHERE credential_id = $1 AND subject = $2`,
		qRemove: `DELETE FROM ` + c + ` WHERE credential_id = $1 AND subject = $2`,
	}, nil
}

// Migrate creates the kv and credential tables if they do not exist. It is safe to run on every start.
func (c *Credentials) Migrate(ctx context.Context) error { return c.t.migrate(ctx) }

func (c *Credentials) List(ctx context.Context, subject string) ([]builtin.Credential, error) {
	ctx, cancel := c.t.ctx(ctx)
	defer cancel()
	rows, err := c.t.pool.Query(ctx, c.qList, subject)
	if err != nil {
		return nil, outage("list credentials", err)
	}
	defer rows.Close()
	var out []builtin.Credential
	for rows.Next() {
		var id, record []byte
		var sub string
		if err := rows.Scan(&id, &sub, &record); err != nil {
			return nil, outage("list credentials", err)
		}
		var cred builtin.Credential
		if err := json.Unmarshal(record, &cred); err != nil {
			return nil, outage("list credentials", errors.New("a stored record does not decode"))
		}
		// The columns and the record must agree; a row that does not is refused, not repaired.
		if cred.Subject != sub || sub != subject || !bytes.Equal(cred.Data.ID, id) {
			return nil, outage("list credentials", errors.New("a stored record does not match its row"))
		}
		out = append(out, cred)
	}
	if err := rows.Err(); err != nil {
		return nil, outage("list credentials", err)
	}
	return out, nil
}

func record(cred builtin.Credential) ([]byte, error) {
	if len(cred.Data.ID) == 0 {
		return nil, errors.New("postgres store: credential has no ID")
	}
	if cred.Subject == "" {
		return nil, errors.New("postgres store: credential has no subject")
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return nil, fmt.Errorf("postgres store: encode credential: %w", err)
	}
	return raw, nil
}

func (c *Credentials) Add(ctx context.Context, cred builtin.Credential) error {
	raw, err := record(cred)
	if err != nil {
		return err
	}
	ctx, cancel := c.t.ctx(ctx)
	defer cancel()
	tag, err := c.t.pool.Exec(ctx, c.qAdd, cred.Data.ID, cred.Subject, cred.Mode, cred.Attested, cred.CreatedAt, string(raw))
	if err != nil {
		return outage("add credential", err)
	}
	switch tag.RowsAffected() {
	case 1:
		return nil
	case 0:
		return ErrDuplicate
	}
	return outage("add credential", fmt.Errorf("unexpected row count %d", tag.RowsAffected()))
}

func (c *Credentials) Update(ctx context.Context, cred builtin.Credential) error {
	raw, err := record(cred)
	if err != nil {
		return err
	}
	ctx, cancel := c.t.ctx(ctx)
	defer cancel()
	tag, err := c.t.pool.Exec(ctx, c.qUpdate, cred.Data.ID, cred.Subject, cred.Mode, cred.Attested, cred.CreatedAt, string(raw))
	if err != nil {
		return outage("update credential", err)
	}
	switch tag.RowsAffected() {
	case 1:
		return nil
	case 0:
		return builtin.ErrNoCredential
	}
	return outage("update credential", fmt.Errorf("unexpected row count %d", tag.RowsAffected()))
}

func (c *Credentials) Remove(ctx context.Context, subject string, id []byte) error {
	ctx, cancel := c.t.ctx(ctx)
	defer cancel()
	tag, err := c.t.pool.Exec(ctx, c.qRemove, id, subject)
	if err != nil {
		return outage("remove credential", err)
	}
	switch tag.RowsAffected() {
	case 1:
		return nil
	case 0:
		return builtin.ErrNoCredential
	}
	return outage("remove credential", fmt.Errorf("unexpected row count %d", tag.RowsAffected()))
}
