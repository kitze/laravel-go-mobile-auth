package mobileauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const (
	// randomTokenBytes yields 43 unpadded base64url chars (256 bits of CSPRNG entropy).
	randomTokenBytes   = 32
	randomTokenLen     = 43
	maxUserIDBytes     = 128
	maxDeviceNameChars = 100
	maxLabelChars      = 240
)

var (
	ErrInvalidConfig      = errors.New("mobileauth: invalid configuration")
	ErrInvalidRedirectURI = errors.New("mobileauth: redirect_uri is not registered")
	ErrInvalidUserID      = errors.New("mobileauth: invalid user_id")
	ErrInvalidPlatform    = errors.New("mobileauth: invalid platform")
	ErrInvalidChallenge   = errors.New("mobileauth: invalid PKCE code_challenge")
	ErrInvalidVerifier    = errors.New("mobileauth: invalid PKCE code_verifier")
	ErrInvalidCode        = errors.New("mobileauth: sign-in code is invalid or expired")
	ErrNotFound           = errors.New("mobileauth: not found")
)

// Platform identifies a supported native mobile OS.
type Platform string

const (
	PlatformIOS     Platform = "ios"
	PlatformAndroid Platform = "android"
)

// ParsePlatform parses "ios" or "android" case-insensitively.
func ParsePlatform(raw string) (Platform, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ios":
		return PlatformIOS, true
	case "android":
		return PlatformAndroid, true
	default:
		return "", false
	}
}

// AuthCode represents a short-lived, single-use PKCE authorization code persisted in Store.
type AuthCode struct {
	ID            string    `json:"id"`
	CodeHash      string    `json:"-"`
	UserID        string    `json:"user_id"`
	RedirectURI   string    `json:"redirect_uri"`
	CodeChallenge string    `json:"code_challenge"`
	ExpiresAt     time.Time `json:"expires_at"`
	CreatedAt     time.Time `json:"created_at"`
}

// Session represents a persisted mobile bearer session. TokenHash is omitted from JSON.
type Session struct {
	ID         string    `json:"id"`
	TokenHash  string    `json:"-"`
	UserID     string    `json:"user_id"`
	Platform   Platform  `json:"platform"`
	DeviceName string    `json:"device_name,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// IssuedSession is returned once when a mobile session is minted.
// String/GoString intentionally redact Token.
type IssuedSession struct {
	SessionID string    `json:"session_id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s IssuedSession) String() string {
	return fmt.Sprintf("IssuedSession{SessionID:%q, ExpiresAt:%s, Token:[REDACTED]}", s.SessionID, s.ExpiresAt.Format(time.RFC3339))
}

func (s IssuedSession) GoString() string {
	return s.String()
}

// ResolvedSession carries authenticated mobile session metadata. Deliberately omits the raw token.
type ResolvedSession struct {
	SessionID  string    `json:"session_id"`
	UserID     string    `json:"user_id"`
	Platform   Platform  `json:"platform"`
	DeviceName string    `json:"device_name,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// AuthStatus classifies the result of authenticating an HTTP request.
type AuthStatus int

const (
	StatusMissing AuthStatus = iota
	StatusInvalid
	StatusValid
)

// AuthOutcome contains the request authentication status and optional ResolvedSession.
type AuthOutcome struct {
	Status  AuthStatus
	Session *ResolvedSession
}

// SHA256Base64URL computes unpadded base64url(SHA-256(value)) per RFC 7636 S256.
func SHA256Base64URL(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// HashCode computes the domain-separated at-rest hash for a mobile authorization code.
func HashCode(rawCode string) string {
	return "mobile-code:" + SHA256Base64URL(rawCode)
}

// HashToken computes the domain-separated at-rest hash for a mobile bearer token.
func HashToken(rawToken string) string {
	return "mobile:" + SHA256Base64URL(rawToken)
}

// IsValidPKCEVerifier validates RFC 7636 code_verifier syntax (43..=128 unreserved ASCII chars).
func IsValidPKCEVerifier(verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		b := verifier[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlphaNum && b != '-' && b != '.' && b != '_' && b != '~' {
			return false
		}
	}
	return true
}

// IsValidPKCEChallenge validates a canonical 32-byte unpadded base64url SHA-256 challenge.
func IsValidPKCEChallenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil || len(decoded) != 32 {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(decoded) == challenge
}

func constantTimeEqual(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomSecret43() (string, error) {
	buf := make([]byte, randomTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func sanitizeRunes(raw string, maxChars int) string {
	var b strings.Builder
	count := 0
	for _, r := range raw {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return ""
	}
	var out strings.Builder
	for _, r := range cleaned {
		if count >= maxChars {
			break
		}
		out.WriteRune(r)
		count++
	}
	return out.String()
}
