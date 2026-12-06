package mobileauth

import (
	"context"
	"sync"
	"time"
)

// Store defines the persistence contract for mobile PKCE authorization codes and bearer sessions.
type Store interface {
	SaveAuthCode(ctx context.Context, code *AuthCode) error
	FindAuthCodeByHash(ctx context.Context, codeHash string) (*AuthCode, error)
	// ConsumeAuthCode atomically deletes an unexpired code by ID.
	// Returns false if already consumed or expired.
	ConsumeAuthCode(ctx context.Context, codeID string, now time.Time) (bool, error)

	// ExchangeAuthCode atomically verifies redirectURI + PKCE S256 challenge,
	// consumes the unexpired auth code, and persists session in one atomic operation.
	// Returns the matched userID, or ErrInvalidCode without burning the code on mismatch.
	ExchangeAuthCode(
		ctx context.Context,
		codeHash, redirectURI, computedChallenge string,
		now time.Time,
		session *Session,
	) (userID string, err error)

	SaveSession(ctx context.Context, session *Session) error
	FindSessionByHash(ctx context.Context, tokenHash string) (*Session, error)
	RenewSession(ctx context.Context, sessionID string, prevUpdatedAt, nextExpiresAt, now time.Time) (bool, error)
	DeleteSessionByHash(ctx context.Context, tokenHash string) (bool, error)
	DeleteSessionByID(ctx context.Context, sessionID string) (bool, error)
	DeleteAllForUser(ctx context.Context, userID string) (int64, error)
	PruneExpired(ctx context.Context, now time.Time) (prunedCodes int64, prunedSessions int64, err error)
}

// MemoryStore is a thread-safe in-memory implementation of Store.
type MemoryStore struct {
	mu             sync.RWMutex
	codesByID      map[string]*AuthCode
	codesByHash    map[string]string
	sessionsByID   map[string]*Session
	sessionsByHash map[string]string
}

// NewMemoryStore creates an initialized MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		codesByID:      make(map[string]*AuthCode),
		codesByHash:    make(map[string]string),
		sessionsByID:   make(map[string]*Session),
		sessionsByHash: make(map[string]string),
	}
}

func cloneAuthCode(c *AuthCode) *AuthCode {
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

func cloneSession(s *Session) *Session {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

func (m *MemoryStore) SaveAuthCode(_ context.Context, code *AuthCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := cloneAuthCode(code)
	m.codesByID[cp.ID] = cp
	m.codesByHash[cp.CodeHash] = cp.ID
	return nil
}

func (m *MemoryStore) FindAuthCodeByHash(_ context.Context, codeHash string) (*AuthCode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	id, ok := m.codesByHash[codeHash]
	if !ok {
		return nil, ErrNotFound
	}
	code, ok := m.codesByID[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneAuthCode(code), nil
}

func (m *MemoryStore) ConsumeAuthCode(_ context.Context, codeID string, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	code, ok := m.codesByID[codeID]
	if !ok {
		return false, nil
	}
	if !now.Before(code.ExpiresAt) {
		delete(m.codesByHash, code.CodeHash)
		delete(m.codesByID, codeID)
		return false, nil
	}
	delete(m.codesByHash, code.CodeHash)
	delete(m.codesByID, codeID)
	return true, nil
}

func (m *MemoryStore) ExchangeAuthCode(
	_ context.Context,
	codeHash, redirectURI, computedChallenge string,
	now time.Time,
	session *Session,
) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	id, ok := m.codesByHash[codeHash]
	if !ok {
		return "", ErrInvalidCode
	}
	code, ok := m.codesByID[id]
	if !ok {
		return "", ErrInvalidCode
	}

	if !now.Before(code.ExpiresAt) || code.RedirectURI != redirectURI {
		return "", ErrInvalidCode
	}
	if !constantTimeEqual(computedChallenge, code.CodeChallenge) {
		// Wrong verifier fails without burning the pending code.
		return "", ErrInvalidCode
	}

	// Atomically consume the auth code and insert the session.
	delete(m.codesByHash, code.CodeHash)
	delete(m.codesByID, code.ID)

	cp := cloneSession(session)
	cp.UserID = code.UserID
	m.sessionsByID[cp.ID] = cp
	m.sessionsByHash[cp.TokenHash] = cp.ID

	return code.UserID, nil
}

func (m *MemoryStore) SaveSession(_ context.Context, session *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := cloneSession(session)
	m.sessionsByID[cp.ID] = cp
	m.sessionsByHash[cp.TokenHash] = cp.ID
	return nil
}

func (m *MemoryStore) FindSessionByHash(_ context.Context, tokenHash string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	id, ok := m.sessionsByHash[tokenHash]
	if !ok {
		return nil, ErrNotFound
	}
	sess, ok := m.sessionsByID[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneSession(sess), nil
}

func (m *MemoryStore) RenewSession(_ context.Context, sessionID string, prevUpdatedAt, nextExpiresAt, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sess, ok := m.sessionsByID[sessionID]
	if !ok || !now.Before(sess.ExpiresAt) || !sess.UpdatedAt.Equal(prevUpdatedAt) {
		return false, nil
	}
	sess.ExpiresAt = nextExpiresAt.UTC()
	sess.UpdatedAt = now.UTC()
	return true, nil
}

func (m *MemoryStore) DeleteSessionByHash(_ context.Context, tokenHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	id, ok := m.sessionsByHash[tokenHash]
	if !ok {
		return false, nil
	}
	delete(m.sessionsByHash, tokenHash)
	delete(m.sessionsByID, id)
	return true, nil
}

func (m *MemoryStore) DeleteSessionByID(_ context.Context, sessionID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sess, ok := m.sessionsByID[sessionID]
	if !ok {
		return false, nil
	}
	delete(m.sessionsByHash, sess.TokenHash)
	delete(m.sessionsByID, sessionID)
	return true, nil
}

func (m *MemoryStore) DeleteAllForUser(_ context.Context, userID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var deleted int64
	for id, code := range m.codesByID {
		if code.UserID == userID {
			delete(m.codesByHash, code.CodeHash)
			delete(m.codesByID, id)
			deleted++
		}
	}
	for id, sess := range m.sessionsByID {
		if sess.UserID == userID {
			delete(m.sessionsByHash, sess.TokenHash)
			delete(m.sessionsByID, id)
			deleted++
		}
	}
	return deleted, nil
}

func (m *MemoryStore) PruneExpired(_ context.Context, now time.Time) (int64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var prunedCodes, prunedSessions int64
	for id, code := range m.codesByID {
		if !now.Before(code.ExpiresAt) {
			delete(m.codesByHash, code.CodeHash)
			delete(m.codesByID, id)
			prunedCodes++
		}
	}
	for id, sess := range m.sessionsByID {
		if !now.Before(sess.ExpiresAt) {
			delete(m.sessionsByHash, sess.TokenHash)
			delete(m.sessionsByID, id)
			prunedSessions++
		}
	}
	return prunedCodes, prunedSessions, nil
}
