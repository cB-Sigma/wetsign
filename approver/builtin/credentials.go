package builtin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Credential modes. The mode is fixed at enrolment and decides which approver a credential can serve.
const (
	// ModePasskey: a passkey on the device the site is used from. Friction tier.
	ModePasskey = "passkey"
	// ModeKey: a hardware security key whose attestation chain and model were verified at enrolment.
	ModeKey = "key"
	// ModePhone: a credential created on the phone approval page.
	ModePhone = "phone"
)

// Credential is one enrolled authenticator. This table is the only state of its own wetsign keeps, and it holds
// public keys only.
type Credential struct {
	Subject string `json:"subject"`
	Mode    string `json:"mode"`
	Label   string `json:"label"`
	// Attested is true only for a hardware key whose attestation chain verified against the configured roots and
	// whose model is on the allow-list.
	Attested  bool                `json:"attested"`
	AAGUID    string              `json:"aaguid"`
	CreatedAt time.Time           `json:"created_at"`
	Data      webauthn.Credential `json:"data"`
}

// ErrNoCredential is returned when a credential does not exist.
var ErrNoCredential = errors.New("wetsign: no such credential")

// CredentialStore keeps the built-in approver's credentials.
type CredentialStore interface {
	List(ctx context.Context, subject string) ([]Credential, error)
	// Add stores a new credential; a credential ID that already exists, for anyone, is an error.
	Add(ctx context.Context, c Credential) error
	// Update replaces a credential of the same subject and ID (its signature counter moves).
	Update(ctx context.Context, c Credential) error
	Remove(ctx context.Context, subject string, id []byte) error
}

// MemoryCredentials keeps credentials in the process, optionally mirrored to one JSON file so a single-replica
// install survives restarts. For more than one replica use the Postgres store.
type MemoryCredentials struct {
	mu   sync.Mutex
	all  []Credential
	path string
}

// NewMemoryCredentials returns an empty in-memory table.
func NewMemoryCredentials() *MemoryCredentials { return &MemoryCredentials{} }

// OpenFileCredentials loads (or starts) a table mirrored to path. The file is written with owner-only access.
func OpenFileCredentials(path string) (*MemoryCredentials, error) {
	m := &MemoryCredentials{path: path}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: path is the operator-configured credentials file (credentials_file), not request input
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &m.all); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *MemoryCredentials) save() error {
	if m.path == "" {
		return nil
	}
	raw, err := json.Marshal(m.all)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(m.path), ".wetsign-credentials-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), m.path) //nolint:gosec // G703: m.path is the operator-configured credentials file (credentials_file), not request input
}

func (m *MemoryCredentials) List(_ context.Context, subject string) ([]Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Credential
	for _, c := range m.all {
		if c.Subject == subject {
			out = append(out, c)
		}
	}
	return out, nil
}

func (m *MemoryCredentials) Add(_ context.Context, c Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.all {
		if bytes.Equal(e.Data.ID, c.Data.ID) {
			return errors.New("wetsign: this credential is already enrolled")
		}
	}
	m.all = append(m.all, c)
	if err := m.save(); err != nil {
		m.all = m.all[:len(m.all)-1]
		return err
	}
	return nil
}

func (m *MemoryCredentials) Update(_ context.Context, c Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, e := range m.all {
		if e.Subject == c.Subject && bytes.Equal(e.Data.ID, c.Data.ID) {
			m.all[i] = c
			return m.save()
		}
	}
	return ErrNoCredential
}

func (m *MemoryCredentials) Remove(_ context.Context, subject string, id []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, e := range m.all {
		if e.Subject == subject && bytes.Equal(e.Data.ID, id) {
			m.all = append(m.all[:i:i], m.all[i+1:]...)
			return m.save()
		}
	}
	return ErrNoCredential
}
