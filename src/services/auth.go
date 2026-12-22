package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

// AuthError refuses a session; its text is the 401 answer.
type AuthError string

func (e AuthError) Error() string { return string(e) }

const (
	ErrNoToken      AuthError = "Authorization header required"
	ErrBadFormat    AuthError = "Format must be Bearer <token>"
	ErrInvalidToken AuthError = "Invalid or expired session"
)

// AuthService authenticates accounts: key hashes and session tokens.
type AuthService struct {
	db *sql.DB
}

func NewAuthService(db *sql.DB) *AuthService {
	return &AuthService{db: db}
}

// Keys are 32 random bytes; base64 keeps them under bcrypt's 72-byte input limit.
func encodeKey(key []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(key))
}

func (s *AuthService) HashKey(key []byte) (string, error) {
	hash, err := bcrypt.GenerateFromPassword(encodeKey(key), bcrypt.DefaultCost)
	return string(hash), err
}

func (s *AuthService) CheckKey(key []byte, hash string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), encodeKey(key)) == nil
}

var dummyHash = sync.OnceValue(func() []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte("lumaely-dummy-key"), bcrypt.DefaultCost)
	return hash
})

// BurnTime runs one bcrypt compare so unknown accounts cost as much as known ones.
func (s *AuthService) BurnTime(key []byte) {
	_ = bcrypt.CompareHashAndPassword(dummyHash(), encodeKey(key))
}

// NewSessionToken returns a token for the client and the hash to store.
func (s *AuthService) NewSessionToken() (token, hash string) {
	token = RandomHex(32)
	return token, SHA256Hex([]byte(token))
}

// LookupSession resolves an Authorization header to its user and session and refreshes its last_seen_at.
// A refused header gives an AuthError.
func (s *AuthService) LookupSession(ctx context.Context, header string) (userID, sessionID string, err error) {
	if header == "" {
		return "", "", ErrNoToken
	}
	parts := strings.Split(header, " ")
	if len(parts) != 2 || parts[0] != "Bearer" {
		return "", "", ErrBadFormat
	}

	// One round trip; the UPDATE writes only when last_seen_at is over 5 minutes old.
	query := `WITH s AS (SELECT user_id, session_id, last_seen_at FROM user_sessions WHERE token_hash = $1 AND (expires_at IS NULL OR expires_at > NOW())),
		touched AS (UPDATE user_sessions u SET last_seen_at = NOW() FROM s WHERE u.session_id = s.session_id AND s.last_seen_at < NOW() - INTERVAL '5 minutes')
		SELECT user_id, session_id FROM s`
	err = s.db.QueryRowContext(ctx, query, SHA256Hex([]byte(parts[1]))).Scan(&userID, &sessionID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrInvalidToken
	}
	return userID, sessionID, err
}

func RandomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func RandomHex(n int) string { return hex.EncodeToString(RandomBytes(n)) }

func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
