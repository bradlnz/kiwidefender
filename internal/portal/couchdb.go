package portal

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bradlnz/kiwidefender/internal/localio"
)

type couchDocument struct {
	ID      string          `json:"_id"`
	Rev     string          `json:"_rev,omitempty"`
	Deleted bool            `json:"_deleted,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
}
type couchVersion struct {
	rev  string
	hash [32]byte
}
type couchDB struct {
	url, username, password string
	client                  *http.Client
	known                   map[string]couchVersion
	initial                 map[string][]byte
	reconcile               bool
}

// One portal owns the bounded in-memory index. CouchDB revisions reject stale
// writes; failed or partial bulk writes stop further mutations until restart.
func OpenCouchStore(dir string, key []byte, endpoint, credentials string, migrate bool) (*Store, error) {
	db, err := openCouchDB(endpoint, credentials)
	if err != nil {
		return nil, err
	}
	if _, exists := db.known["meta"]; !exists {
		_, localErr := os.Stat(filepath.Join(dir, "state.json"))
		if localErr == nil && !migrate {
			db.client.CloseIdleConnections()
			return nil, errors.New("local state exists; use --couchdb-migrate once to import it")
		}
		if migrate {
			s, err := OpenStore(dir, key)
			if err != nil {
				db.client.CloseIdleConnections()
				return nil, err
			}
			for _, name := range []string{"users.json", "providers.enc"} {
				b, readErr := readPrivate(filepath.Join(dir, name), 256<<10)
				if os.IsNotExist(readErr) {
					continue
				}
				if readErr != nil {
					err = readErr
					break
				}
				if err = db.writeBlob(name, b); err != nil {
					break
				}
			}
			if err == nil {
				err = db.saveState(s.data)
			}
			if err != nil {
				s.Close()
				db.client.CloseIdleConnections()
				return nil, err
			}
			db.initial = nil
			s.db = db
			return s, nil
		}
	}
	s, err := openStore(dir, key, db)
	if err == nil && db.reconcile {
		// Validate and lock the workspace before persisting bounded crash recovery.
		if err = db.saveState(s.data); err != nil {
			s.Close()
			return nil, err
		}
	}
	if err != nil {
		db.client.CloseIdleConnections()
	}
	db.initial = nil
	return s, err
}

func openCouchDB(endpoint, credentials string) (*couchDB, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Count(strings.Trim(u.Path, "/"), "/") != 0 || strings.Trim(u.Path, "/") == "" {
		return nil, errors.New("couchdb-url must identify one database without embedded credentials")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback()) {
		return nil, errors.New("CouchDB requires HTTPS except on a literal loopback address")
	}
	if err := localio.CheckDir(filepath.Dir(credentials), true); err != nil {
		return nil, err
	}
	b, err := localio.ReadPrivate(credentials, 8192)
	if err != nil {
		return nil, err
	}
	var auth struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if json.Unmarshal(b, &auth) != nil || auth.Username == "" || auth.Password == "" || strings.ContainsAny(auth.Username, ":\r\n") {
		return nil, errors.New("invalid CouchDB credentials file")
	}
	db := &couchDB{url: strings.TrimRight(endpoint, "/"), username: auth.Username, password: auth.Password, known: map[string]couchVersion{}, initial: map[string][]byte{}, client: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if err = db.load(); err != nil {
		db.client.CloseIdleConnections()
		return nil, err
	}
	return db, nil
}

func (db *couchDB) request(method, path string, body any, result any) error {
	var b []byte
	var err error
	if body != nil {
		b, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequest(method, db.url+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.SetBasicAuth(db.username, db.password)
	req.Header.Set("Content-Type", "application/json")
	response, err := db.client.Do(req)
	if err != nil {
		return errors.New("CouchDB request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 && response.StatusCode != 201 {
		return fmt.Errorf("CouchDB returned HTTP %d", response.StatusCode)
	}
	b, err = io.ReadAll(io.LimitReader(response.Body, maxStateBytes+1))
	if err != nil || len(b) > maxStateBytes {
		return errors.New("CouchDB response unreadable or oversized")
	}
	if result != nil {
		return json.Unmarshal(b, result)
	}
	return nil
}

func (db *couchDB) load() error {
	loaded := state{Version: 1, Triage: map[string]string{}}
	var scans []Scan
	var records []Document
	last := ""
	totalBytes := 0
	for {
		q := url.Values{"include_docs": {"true"}, "limit": {"128"}}
		if last != "" {
			key, _ := json.Marshal(last)
			q.Set("startkey", string(key))
			q.Set("skip", "1")
		}
		var page struct {
			Rows []struct {
				ID  string        `json:"id"`
				Doc couchDocument `json:"doc"`
			} `json:"rows"`
		}
		if err := db.request("GET", "/_all_docs?"+q.Encode(), nil, &page); err != nil {
			return err
		}
		for _, row := range page.Rows {
			d := row.Doc
			if d.ID != row.ID || d.Rev == "" || !json.Valid(d.Data) {
				return errors.New("invalid CouchDB document")
			}
			totalBytes += len(d.Data)
			if totalBytes > maxStateBytes || len(db.known) >= 50259 {
				return errors.New("CouchDB workspace exceeds portal capacity")
			}
			db.known[d.ID] = couchVersion{d.Rev, sha256.Sum256(d.Data)}
			switch {
			case d.ID == "meta":
				if json.Unmarshal(d.Data, &loaded) != nil {
					return errors.New("invalid CouchDB metadata")
				}
			case strings.HasPrefix(d.ID, "scan-"):
				var scan Scan
				if json.Unmarshal(d.Data, &scan) != nil {
					return errors.New("invalid CouchDB scan")
				}
				scans = append(scans, scan)
			case strings.HasPrefix(d.ID, "event-"):
				var record Document
				if json.Unmarshal(d.Data, &record) != nil {
					return errors.New("invalid CouchDB event")
				}
				records = append(records, record)
			case d.ID == "blob-ghidra.enc":
				// Preserve the retired vault for rollback without enabling Ghidra.
			case d.ID == "blob-users.json":
				db.initial["users.json"] = d.Data
			case d.ID == "blob-providers.enc":
				var sealed []byte
				if json.Unmarshal(d.Data, &sealed) != nil {
					return errors.New("invalid CouchDB provider vault")
				}
				db.initial["providers.enc"] = sealed
			default:
				return errors.New("unexpected document in KiwiDefender database")
			}
		}
		if len(page.Rows) < 128 {
			break
		}
		next := page.Rows[len(page.Rows)-1].ID
		if next <= last {
			return errors.New("CouchDB pagination did not advance")
		}
		last = next
	}
	// Older writers could add new events before deleting retained-out records.
	// Recover an interrupted replacement within the existing byte/document bounds.
	if len(records) > 50000 {
		records = retained(records, time.Now().UTC())
		db.reconcile = true
	}
	loaded.Scans, loaded.Records = scans, records
	if _, ok := db.known["meta"]; ok {
		b, err := json.Marshal(loaded)
		if err != nil {
			return err
		}
		db.initial["state.json"] = b
	}
	return nil
}

func (db *couchDB) writeBlob(name string, b []byte) error {
	if name == "providers.enc" {
		var err error
		b, err = json.Marshal(b)
		if err != nil {
			return err
		}
	}
	return db.bulk([]couchDocument{{ID: "blob-" + name, Rev: db.known["blob-"+name].rev, Data: b}})
}

func (db *couchDB) saveState(next state) error {
	wanted := map[string]json.RawMessage{}
	for _, scan := range next.Scans {
		b, err := json.Marshal(scan)
		if err != nil {
			return err
		}
		wanted["scan-"+hashID(scan.ApplianceID, scan.ArtifactType, scan.Artifact)] = b
	}
	for _, record := range next.Records {
		b, err := json.Marshal(record)
		if err != nil {
			return err
		}
		wanted["event-"+record.ID] = b
	}
	next.Scans, next.Records = nil, nil
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	wanted["meta"] = b
	totalBytes := 0
	for _, data := range wanted {
		totalBytes += len(data)
		if totalBytes > maxStateBytes {
			return errors.New("CouchDB workspace exceeds portal capacity")
		}
	}
	changes := []couchDocument{}
	for id, data := range wanted {
		old, exists := db.known[id]
		if !exists || old.hash != sha256.Sum256(data) {
			changes = append(changes, couchDocument{ID: id, Rev: old.rev, Data: data})
		}
	}
	for id, old := range db.known {
		if strings.HasPrefix(id, "blob-") {
			continue
		}
		if _, exists := wanted[id]; !exists {
			changes = append(changes, couchDocument{ID: id, Rev: old.rev, Deleted: true})
		}
	}
	// Delete expired/replaced records first so interruption cannot exceed capacity.
	// Write metadata last so an interrupted initial import cannot appear complete.
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Deleted != changes[j].Deleted {
			return changes[i].Deleted
		}
		if changes[i].ID == "meta" {
			return false
		}
		if changes[j].ID == "meta" {
			return true
		}
		return changes[i].ID < changes[j].ID
	})
	for len(changes) > 0 {
		n, size := 0, 0
		for n < len(changes) && n < 1024 && (n == 0 || size+len(changes[n].Data) < 8<<20) {
			size += len(changes[n].Data)
			n++
		}
		if err := db.bulk(changes[:n]); err != nil {
			return err
		}
		changes = changes[n:]
	}
	return nil
}

func (db *couchDB) bulk(docs []couchDocument) error {
	var results []struct {
		ID    string `json:"id"`
		Rev   string `json:"rev"`
		Error string `json:"error"`
	}
	if err := db.request("POST", "/_bulk_docs", map[string]any{"docs": docs}, &results); err != nil {
		return err
	}
	if len(results) != len(docs) {
		return errors.New("CouchDB did not acknowledge every document")
	}
	for i, result := range results {
		if result.Error != "" || result.ID != docs[i].ID || result.Rev == "" {
			return errors.New("CouchDB document write failed or conflicted; restart required")
		}
	}
	for i, result := range results {
		if docs[i].Deleted {
			delete(db.known, result.ID)
		} else {
			db.known[result.ID] = couchVersion{result.Rev, sha256.Sum256(docs[i].Data)}
		}
	}
	return nil
}

func (s *Store) read(name string, limit int64) ([]byte, error) {
	if s.db == nil {
		return readPrivate(filepath.Join(s.dir, name), limit)
	}
	b, exists := s.db.initial[name]
	if !exists {
		return nil, os.ErrNotExist
	}
	if int64(len(b)) > limit {
		return nil, errors.New("CouchDB document exceeds limit")
	}
	return b, nil
}

func (s *Store) saveState(next state) error {
	if s.failed {
		return errors.New("portal storage is unhealthy; restart required")
	}
	if s.db != nil {
		s.mu.Unlock()
		err := s.db.saveState(next)
		s.mu.Lock()
		if err != nil {
			s.failed = true
			slog.Error("portal database write failed; further writes disabled", "error", err)
		}
		return err
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return s.write("state.json", b)
}
