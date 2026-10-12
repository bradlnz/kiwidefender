// Package portal implements an optional local console with account roles.
// It has no Docker socket client; optional AI runs only fixed local CLI commands.
package portal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/localio"
)

const (
	// ponytail: one crash-safe snapshot is enough for the first fleet; move scan
	// documents to a database when these measured fleet limits are insufficient.
	maxStateBytes = 64 << 20
	maxScans      = 256
	maxFindings   = 25000
	maxPackages   = 100000
)

var modelName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)

// Provider secrets never appear in API responses. Enabling outbound requests is
// independent of saving a key; every test/explanation is initiated by an admin.
type credential struct {
	Key       string    `json:"key"`
	Model     string    `json:"model"`
	Enabled   bool      `json:"enabled"`
	UpdatedAt time.Time `json:"updated_at"`
}
type Provider struct {
	ID         string    `json:"id"`
	Model      string    `json:"model"`
	Configured bool      `json:"configured"`
	Enabled    bool      `json:"enabled"`
	UpdatedAt  time.Time `json:"updated_at"`
	Local      bool      `json:"local,omitempty"`
}
type Audit struct {
	At     time.Time `json:"at"`
	Action string    `json:"action"`
	Object string    `json:"object"`
	Actor  string    `json:"actor,omitempty"`
}
type state struct {
	ExceptionTriage map[string]ExceptionReview `json:"exception_triage,omitempty"`
	Version         int                        `json:"version"`
	Scans           []Scan                     `json:"scans"`
	Triage          map[string]string          `json:"triage"`
	Audit           []Audit                    `json:"audit"`
	Records         []Document                 `json:"records,omitempty"`
	Appliances      map[string]Appliance       `json:"appliances,omitempty"`
}
type Store struct {
	sqlMu       sync.Mutex
	sql         *sqlSnapshot
	mu          sync.RWMutex
	writeMu     sync.Mutex // Serializes durable mutations; readers retain the last committed state.
	dir         string
	lock        *os.File
	cipher      cipher.AEAD
	credentials map[string]credential
	users       map[string]account
	data        state
	failed      bool
	index       *SearchIndex
	db          *couchDB
}

// OpenStore requires a separately provisioned 256-bit encryption key. Keep it
// outside the state directory and out of state backups. Losing it loses the keys.
func OpenStore(dir string, key []byte) (*Store, error) {
	return openStore(dir, key, nil)
}

func openStore(dir string, key []byte, db *couchDB) (*Store, error) {
	if len(key) != 32 {
		return nil, errors.New("portal master key must be 32 random bytes")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := localio.CheckDir(dir, true); err != nil {
		return nil, err
	}
	lock, err := localio.OpenPrivate(filepath.Join(dir, ".portal.lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("portal state is already in use")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		lock.Close()
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		lock.Close()
		return nil, err
	}
	s := &Store{dir: dir, lock: lock, cipher: aead, db: db, credentials: map[string]credential{}, data: state{Version: 1, Scans: []Scan{}, Triage: map[string]string{}, Audit: []Audit{}}}
	success := false
	defer func() {
		if !success {
			s.Close()
		}
	}()
	b, err := s.read("state.json", maxStateBytes)
	if err == nil {
		if json.Unmarshal(b, &s.data) != nil || s.data.Version != 1 || len(s.data.Scans) > maxScans || len(s.data.Audit) > 500 {
			return nil, errors.New("invalid portal state")
		}
		total, packages := 0, 0
		for _, scan := range s.data.Scans {
			total += len(scan.Findings)
			packages += len(scan.Inventory)
		}
		if total > maxFindings || packages > maxPackages || len(s.data.Triage) > maxFindings || len(s.data.ExceptionTriage) > 50000 {
			return nil, errors.New("portal state exceeds limits")
		}
		if s.data.Triage == nil {
			s.data.Triage = map[string]string{}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	b, err = s.read("providers.enc", 64<<10)
	if err == nil {
		n := aead.NonceSize()
		if len(b) < n {
			return nil, errors.New("invalid encrypted provider store")
		}
		plain, err := aead.Open(nil, b[:n], b[n:], []byte("KiwiDefender/portal/providers/v1"))
		if err != nil {
			return nil, errors.New("cannot unlock provider store with this master key")
		}
		if json.Unmarshal(plain, &s.credentials) != nil || len(s.credentials) > 2 {
			return nil, errors.New("invalid provider store")
		}
		for id, c := range s.credentials {
			if !validProvider(id) || !validKey(c.Key) || !modelName.MatchString(c.Model) {
				return nil, errors.New("invalid provider configuration")
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if s.data.Appliances == nil {
		s.data.Appliances = map[string]Appliance{}
	}
	s.users = map[string]account{}
	b, err = s.read("users.json", 256<<10)
	if err == nil {
		if json.Unmarshal(b, &s.users) != nil || s.users == nil {
			return nil, errors.New("invalid user store")
		}
		if err = validateAccounts(s.users); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if len(s.data.Records) > 50000 || len(s.data.Appliances) > 1024 {
		return nil, errors.New("fleet state exceeds limits")
	}
	s.index = buildIndex(s.data, "")
	success = true
	return s, nil
}
func (s *Store) Close() error {
	s.sqlMu.Lock()
	if s.sql != nil {
		s.sql.db.Close()
		s.sql = nil
	}
	s.sqlMu.Unlock()
	if s.db != nil {
		s.db.client.CloseIdleConnections()
	}
	if s.lock != nil {
		err := s.lock.Close()
		s.lock = nil
		return err
	}
	return nil
}
func (s *Store) Healthy() bool { s.mu.RLock(); defer s.mu.RUnlock(); return !s.failed }
func readPrivate(path string, limit int64) ([]byte, error) {
	f, err := localio.OpenPrivate(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if len(b) > int(limit) {
		return nil, errors.New("state file exceeds size limit")
	}
	return b, err
}

// Writes require Store.writeMu and Store.mu. Rename and directory fsync make a complete
// new snapshot crash-safe on a local filesystem that honours synchronization.
func (s *Store) write(name string, b []byte) error {
	if s.failed {
		return errors.New("portal storage is unhealthy; restart after investigation")
	}
	if len(b) > maxStateBytes {
		return errors.New("portal state is full")
	}
	if s.db != nil {
		s.mu.Unlock()
		err := s.db.writeBlob(name, b)
		s.mu.Lock()
		if err != nil {
			s.failed = true
		}
		return err
	}
	path := filepath.Join(s.dir, name)
	if f, err := localio.OpenPrivate(path, os.O_RDONLY); err == nil {
		f.Close()
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".pending-")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(temp, path); err != nil {
		return err
	}
	d, err := os.Open(s.dir)
	if err == nil {
		err = d.Sync()
		d.Close()
	}
	if err != nil {
		s.failed = true
		return errors.New("portal storage synchronization uncertain; restart required")
	}
	return nil
}
func validProvider(id string) bool { return id == "openai" || id == "anthropic" }
func validKey(key string) bool {
	if len(key) < 16 || len(key) > 4096 {
		return false
	}
	for _, c := range key {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}
func (s *Store) Providers() []Provider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []Provider{}
	for _, id := range []string{"openai", "anthropic"} {
		c, ok := s.credentials[id]
		out = append(out, Provider{ID: id, Model: c.Model, Configured: ok, Enabled: c.Enabled, UpdatedAt: c.UpdatedAt})
	}
	return out
}
func (s *Store) Credential(id string) (credential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.credentials[id]
	if !ok || !c.Enabled {
		return credential{}, errors.New("provider is not configured and enabled")
	}
	return c, nil
}
func (s *Store) SaveProvider(id, key, model string, enabled, remove bool) error {
	if !validProvider(id) {
		return errors.New("unsupported provider")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]credential, len(s.credentials))
	for k, v := range s.credentials {
		next[k] = v
	}
	if remove {
		delete(next, id)
	} else {
		if key == "" {
			key = next[id].Key
		}
		if !validKey(key) || !modelName.MatchString(model) {
			return errors.New("a valid API key and model ID are required")
		}
		next[id] = credential{Key: key, Model: model, Enabled: enabled, UpdatedAt: time.Now().UTC()}
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.cipher.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return err
	}
	sealed := s.cipher.Seal(nonce, nonce, b, []byte("KiwiDefender/portal/providers/v1"))
	if err = s.write("providers.enc", sealed); err != nil {
		return err
	}
	s.credentials = next
	// This separate state journal is not transactional with the vault or tamper-proof.
	action := "provider.saved"
	if remove {
		action = "provider.deleted"
	}
	return s.recordLocked(action, id)
}
func (s *Store) recordLocked(action, object string) error {
	next := s.data
	next.Audit = append(append([]Audit(nil), s.data.Audit...), Audit{At: time.Now().UTC(), Action: action, Object: object})
	if len(next.Audit) > 500 {
		next.Audit = next.Audit[len(next.Audit)-500:]
	}
	if err := s.saveState(next); err != nil {
		return err
	}
	s.data = next // Audit-only updates do not change searchable documents.
	return nil
}
func (s *Store) Record(action, object string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recordLocked(action, object)
}
func hashID(parts ...string) string {
	b, _ := json.Marshal(parts)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
