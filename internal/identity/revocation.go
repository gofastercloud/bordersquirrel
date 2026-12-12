package identity

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ErrTokenRevoked is returned when a token or any ancestor in its delegation chain is revoked.
var ErrTokenRevoked = errors.New("delegation token or ancestor has been revoked")

// RevocationKind identifies the target category of a revocation entry.
type RevocationKind string

const (
	RevocationRootSession RevocationKind = "root_session"
	RevocationRootGrant   RevocationKind = "root_grant"
	RevocationToken       RevocationKind = "token"
	RevocationWorkload    RevocationKind = "workload"
)

// RevocationEntry is a single persisted JSONL revocation record.
type RevocationEntry struct {
	Kind      RevocationKind `json:"kind"`
	Target    string         `json:"target"`
	RevokedAt string         `json:"revoked_at"`
}

// RevocationStore is a thread-safe store tracking revoked root sessions, root grants,
// token JTIs, and SPIFFE workload IDs, with optional atomic JSONL persistence.
type RevocationStore struct {
	mu           sync.RWMutex
	path         string
	rootSessions map[string]struct{}
	rootGrants   map[string]struct{}
	tokens       map[string]struct{}
	workloads    map[string]struct{}
	entries      []RevocationEntry
}

// NewRevocationStore creates an in-memory RevocationStore.
func NewRevocationStore() *RevocationStore {
	return &RevocationStore{
		rootSessions: make(map[string]struct{}),
		rootGrants:   make(map[string]struct{}),
		tokens:       make(map[string]struct{}),
		workloads:    make(map[string]struct{}),
	}
}

// OpenRevocationStore loads an existing JSONL revocation log from path (if present)
// and persists subsequent revocations atomically.
func OpenRevocationStore(path string) (*RevocationStore, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("revocation store path is empty")
	}
	s := NewRevocationStore()
	s.path = path

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("read revocation store %s: %w", path, err)
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry RevocationEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("parse revocation entry: %w", err)
		}
		s.applyEntryLocked(entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan revocation store %s: %w", path, err)
	}
	return s, nil
}

// RevokeRootSession revokes a root session ID and all downstream tokens.
func (s *RevocationStore) RevokeRootSession(id string) error {
	return s.record(RevocationRootSession, id)
}

// RevokeRootGrant revokes a root grant ID and all downstream tokens.
func (s *RevocationStore) RevokeRootGrant(id string) error {
	return s.record(RevocationRootGrant, id)
}

// RevokeToken revokes a specific delegation token JTI.
func (s *RevocationStore) RevokeToken(jti string) error {
	return s.record(RevocationToken, jti)
}

// RevokeWorkload revokes a SPIFFE workload ID (affecting both mTLS SVIDs and act chains).
func (s *RevocationStore) RevokeWorkload(spiffeID string) error {
	return s.record(RevocationWorkload, spiffeID)
}

// IsRootSessionRevoked reports whether id has been revoked.
func (s *RevocationStore) IsRootSessionRevoked(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.rootSessions[id]
	return ok
}

// IsRootGrantRevoked reports whether id has been revoked.
func (s *RevocationStore) IsRootGrantRevoked(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.rootGrants[id]
	return ok
}

// IsTokenRevoked reports whether jti has been revoked.
func (s *RevocationStore) IsTokenRevoked(jti string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.tokens[jti]
	return ok
}

// IsWorkloadRevoked reports whether spiffeID has been revoked.
func (s *RevocationStore) IsWorkloadRevoked(spiffeID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.workloads[spiffeID]
	return ok
}

// CheckDelegation verifies that neither the token nor any ancestor (root session,
// root grant, or intermediate actor in the act chain) has been revoked.
func (s *RevocationStore) CheckDelegation(claims DelegationClaims) error {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, ok := s.tokens[claims.JTI]; ok {
		return fmt.Errorf("%w: token jti %s", ErrTokenRevoked, claims.JTI)
	}
	if _, ok := s.rootSessions[claims.RootSessionID]; ok {
		return fmt.Errorf("%w: root_session_id %s", ErrTokenRevoked, claims.RootSessionID)
	}
	if _, ok := s.rootGrants[claims.RootGrantID]; ok {
		return fmt.Errorf("%w: root_grant_id %s", ErrTokenRevoked, claims.RootGrantID)
	}
	for cur := claims.Act; cur != nil; cur = cur.Act {
		if _, ok := s.workloads[cur.Sub]; ok {
			return fmt.Errorf("%w: actor %s", ErrTokenRevoked, cur.Sub)
		}
	}
	return nil
}

func (s *RevocationStore) record(kind RevocationKind, target string) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return fmt.Errorf("revocation %s target is empty", kind)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.alreadyPresentLocked(kind, target) {
		return nil
	}

	entry := RevocationEntry{
		Kind:      kind,
		Target:    target,
		RevokedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	s.applyEntryLocked(entry)

	if s.path != "" {
		if err := s.persistAtomicLocked(); err != nil {
			return err
		}
	}
	return nil
}

func (s *RevocationStore) alreadyPresentLocked(kind RevocationKind, target string) bool {
	switch kind {
	case RevocationRootSession:
		_, ok := s.rootSessions[target]
		return ok
	case RevocationRootGrant:
		_, ok := s.rootGrants[target]
		return ok
	case RevocationToken:
		_, ok := s.tokens[target]
		return ok
	case RevocationWorkload:
		_, ok := s.workloads[target]
		return ok
	default:
		return false
	}
}

func (s *RevocationStore) applyEntryLocked(entry RevocationEntry) {
	switch entry.Kind {
	case RevocationRootSession:
		s.rootSessions[entry.Target] = struct{}{}
	case RevocationRootGrant:
		s.rootGrants[entry.Target] = struct{}{}
	case RevocationToken:
		s.tokens[entry.Target] = struct{}{}
	case RevocationWorkload:
		s.workloads[entry.Target] = struct{}{}
	}
	s.entries = append(s.entries, entry)
}

func (s *RevocationStore) persistAtomicLocked() error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create revocation dir %s: %w", dir, err)
	}
	var buf bytes.Buffer
	for _, entry := range s.entries {
		line, err := json.Marshal(entry)
		if err != nil {
			return fmt.Errorf("marshal revocation entry: %w", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}

	tmp, err := os.CreateTemp(dir, ".revocations-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp revocation file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp revocation file: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp revocation file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp revocation file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp revocation file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("rename revocation file: %w", err)
	}
	cleanup = false
	return nil
}
