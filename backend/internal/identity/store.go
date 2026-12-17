package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// MaxUsersFileBytes bounds the users file read at start-up.
const MaxUsersFileBytes = 4 << 20

// ErrNotFound and ErrExists are returned by the store.
var (
	ErrNotFound = errors.New("user not found")
	ErrExists   = errors.New("user already exists")
)

// UserStore is what the rest of the platform needs from user storage. A database can implement it later.
type UserStore interface {
	ByID(id string) (User, bool)
	ByUsername(username string) (User, bool)
	Create(u User) error
	Update(id string, fn func(*User)) (User, error)
	List() []User
}

type usersFile struct {
	Users []User `json:"users"`
}

// FileStore keeps users in memory and persists every change atomically (temp file, fsync, rename) with mode 0600.
type FileStore struct {
	mu     sync.RWMutex
	path   string
	byID   map[string]User
	byName map[string]string
}

// OpenFileStore loads path. A missing file is an empty store (created on the first change). Unknown fields,
// duplicates and invalid users are errors, so a damaged file stops the server instead of weakening it.
func OpenFileStore(path string) (*FileStore, error) {
	s := &FileStore{path: path, byID: map[string]User{}, byName: map[string]string{}}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxUsersFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxUsersFileBytes {
		return nil, fmt.Errorf("users file larger than %d bytes", MaxUsersFileBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var uf usersFile
	if err := dec.Decode(&uf); err != nil {
		return nil, fmt.Errorf("users file: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("users file: unexpected data after the JSON document")
	}
	for _, u := range uf.Users {
		if err := u.Validate(); err != nil {
			return nil, fmt.Errorf("users file: %w", err)
		}
		if _, dup := s.byID[u.ID]; dup {
			return nil, fmt.Errorf("users file: duplicate id %q", u.ID)
		}
		if _, dup := s.byName[u.Username]; dup {
			return nil, fmt.Errorf("users file: duplicate username %q", u.Username)
		}
		s.byID[u.ID], s.byName[u.Username] = u, u.ID
	}
	return s, nil
}

func (s *FileStore) ByID(id string) (User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.byID[id]
	return u, ok
}

func (s *FileStore) ByUsername(username string) (User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.byName[strings.ToLower(username)]
	if !ok {
		return User{}, false
	}
	return s.byID[id], true
}

func (s *FileStore) List() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, 0, len(s.byID))
	for _, u := range s.byID {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Create adds a user. On a persistence error nothing changes.
func (s *FileStore) Create(u User) error {
	if err := u.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byID[u.ID]; ok {
		return ErrExists
	}
	if _, ok := s.byName[u.Username]; ok {
		return ErrExists
	}
	s.byID[u.ID], s.byName[u.Username] = u, u.ID
	if err := s.persistLocked(); err != nil {
		delete(s.byID, u.ID)
		delete(s.byName, u.Username)
		return err
	}
	return nil
}

// Update applies fn to a copy of the user. The id and username cannot be changed. If anything that affects
// access changed, AttrVersion is incremented so existing sessions stop being valid. On error nothing changes.
func (s *FileStore) Update(id string, fn func(*User)) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.byID[id]
	if !ok {
		return User{}, ErrNotFound
	}
	nu := old
	fn(&nu)
	nu.ID, nu.Username, nu.AttrVersion = old.ID, old.Username, old.AttrVersion
	if err := nu.Validate(); err != nil {
		return User{}, err
	}
	if !securityRelevantEqual(old, nu) {
		nu.AttrVersion = old.AttrVersion + 1
	}
	s.byID[id] = nu
	if err := s.persistLocked(); err != nil {
		s.byID[id] = old
		return User{}, err
	}
	return nu, nil
}

func (s *FileStore) persistLocked() error {
	users := make([]User, 0, len(s.byID))
	for _, u := range s.byID {
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].ID < users[j].ID })
	data, err := json.MarshalIndent(usersFile{Users: users}, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".users-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() { _ = os.Remove(name) }
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, os.ErrPermission) {
		// Chmod is best effort on Windows.
		_ = err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(name, s.path); err != nil {
		cleanup()
		return err
	}
	return nil
}
