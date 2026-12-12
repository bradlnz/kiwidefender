package portal

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
)

const passwordIterations = 600000

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

type User struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	Disabled bool   `json:"disabled"`
}

type account struct {
	User
	Salt    string `json:"salt"`
	Hash    string `json:"hash"`
	Version uint64 `json:"version"`
}

func validRole(role string) bool {
	return role == "admin" || role == "operator" || role == "viewer"
}

func validateAccounts(accounts map[string]account) error {
	if len(accounts) > 128 {
		return errors.New("at most 128 users are supported")
	}
	admins := 0
	for name, a := range accounts {
		salt, se := hex.DecodeString(a.Salt)
		hash, he := hex.DecodeString(a.Hash)
		if name != a.Username || !usernamePattern.MatchString(name) || !validRole(a.Role) || a.Version == 0 || se != nil || he != nil || len(salt) != 16 || len(hash) != 32 {
			return errors.New("invalid user account")
		}
		if a.Role == "admin" && !a.Disabled {
			admins++
		}
	}
	if len(accounts) > 0 && admins == 0 {
		return errors.New("at least one enabled administrator is required")
	}
	return nil
}

func (s *Store) Users() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	users := make([]User, 0, len(s.users))
	for _, a := range s.users {
		users = append(users, a.User)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	return users
}

func (s *Store) Account(name string) (account, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.users[name]
	return a, ok
}

func (s *Store) Authenticate(name, password string) (account, bool) {
	a, ok := s.Account(name)
	// Unknown users perform the same password work as known users.
	salt, _ := hex.DecodeString(a.Salt)
	if !ok {
		salt = make([]byte, 16)
	}
	hash, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, 32)
	want, _ := hex.DecodeString(a.Hash)
	match := subtle.ConstantTimeCompare(hash, want)
	return a, err == nil && ok && !a.Disabled && match == 1
}

func (s *Store) SaveUser(user User, password string) error {
	return s.saveUser(user, password, false)
}

func (s *Store) SetupUser(username, password string) error {
	return s.saveUser(User{Username: username, Role: "admin"}, password, true)
}

func (s *Store) saveUser(user User, password string, first bool) error {
	if !usernamePattern.MatchString(user.Username) || !validRole(user.Role) {
		return errors.New("use a valid username and admin, operator or viewer role")
	}
	var salt, hash []byte
	if password != "" {
		if len(password) < 12 || len(password) > 128 {
			return errors.New("password must contain 12..128 bytes")
		}
		salt = make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		var err error
		hash, err = pbkdf2.Key(sha256.New, password, salt, passwordIterations, 32)
		if err != nil {
			return err
		}
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if first && len(s.users) != 0 {
		return errors.New("initial user setup is already complete")
	}
	a, exists := s.users[user.Username]
	if !exists && password == "" {
		return errors.New("a new user requires a password")
	}
	a.User = user
	a.Version++
	if password != "" {
		a.Salt, a.Hash = hex.EncodeToString(salt), hex.EncodeToString(hash)
	}
	next := make(map[string]account, len(s.users)+1)
	for name, value := range s.users {
		next[name] = value
	}
	next[user.Username] = a
	if err := validateAccounts(next); err != nil {
		return err
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err = s.write("users.json", b); err != nil {
		return err
	}
	s.users = next
	return s.recordLocked("user.saved", user.Username)
}

func roleAllows(role, method, path string) bool {
	if !validRole(role) {
		return false
	}
	switch method + " " + path {
	case "GET /api/session", "GET /api/overview", "GET /api/graph", "GET /api/code/snippet", "GET /api/observability/trace", "GET /api/observability/exception", "GET /api/observability/issue", "GET /api/search", "GET /api/packages", "POST /api/logout", "POST /api/query":
		return true
	case "GET /api/repositories", "GET /api/repositories/jobs", "POST /api/repositories/scan", "POST /api/findings/triage", "POST /api/findings/explain", "POST /api/security/classify", "POST /api/observability/issues/triage":
		return role != "viewer"
	case "GET /api/users", "POST /api/users", "POST /api/providers", "POST /api/providers/test":
		return role == "admin"
	}
	return false
}
