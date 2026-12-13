// Package mobileauth implements PKCE S256 mobile authorization code exchange
// and SHA-256 hashed opaque bearer sessions for native iOS/Android apps on Laravel Go.
package mobileauth

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/web"
)

const (
	DefaultTokenPrefix        = "zts_mob_"
	DefaultCodeTTL            = 5 * time.Minute
	DefaultSessionTTL         = 60 * 24 * time.Hour
	DefaultSessionMaxLifetime = 180 * 24 * time.Hour
	DefaultRenewAfter         = 24 * time.Hour
	DefaultAppName            = "laravel-app"

	DefaultCodePath     = "/mobile/auth/code"
	DefaultExchangePath = "/api/mobile/auth/exchange"
	DefaultMePath       = "/api/mobile/auth/me"
	DefaultLogoutPath   = "/api/mobile/auth/logout"

	MaxTokenPrefixBytes = 24
	MaxRedirectURIBytes = 255
)

// Config holds settings for the mobileauth package.
type Config struct {
	// TokenPrefix is prepended to opaque bearer tokens (1..=24 printable non-whitespace ASCII).
	// Read from MOBILE_AUTH_TOKEN_PREFIX (default "zts_mob_").
	TokenPrefix string

	// AllowedRedirectURIs is the strict exact allowlist of native redirect URIs
	// (e.g. "com.example.app:/callback", "myapp://auth/callback").
	// Empty denies ALL authorization code issuance (fail-closed).
	// Read from MOBILE_AUTH_REDIRECT_URIS (comma-separated).
	AllowedRedirectURIs []string

	// CodeTTL is the lifetime of single-use PKCE auth codes (30s..=3600s, default 5m).
	// Read from MOBILE_AUTH_CODE_TTL_SECS.
	CodeTTL time.Duration

	// SessionTTL is the sliding idle session lifetime (>= 60s, default 60d).
	// Read from MOBILE_AUTH_SESSION_TTL_SECS.
	SessionTTL time.Duration

	// SessionMaxLifetime is the hard absolute lifetime anchored to CreatedAt (>= SessionTTL, default 180d).
	// Read from MOBILE_AUTH_SESSION_MAX_LIFETIME_SECS.
	SessionMaxLifetime time.Duration

	// RenewAfter is the minimum interval between sliding-expiry updates (> 0 and < SessionTTL, default 24h).
	// Read from MOBILE_AUTH_RENEW_AFTER_SECS.
	RenewAfter time.Duration

	// AppName is embedded in generated session UserAgent labels. Read from APP_NAME.
	AppName string

	// Route paths mounted when MountRoutes is true.
	CodePath     string
	ExchangePath string
	MePath       string
	LogoutPath   string
	MountRoutes  bool

	// UserResolver identifies the authenticated user requesting a mobile auth code on CodePath.
	// If nil or returning an empty userID, CodePath fails closed with 401 Unauthorized.
	UserResolver func(r *web.Request) (userID string, err error)

	// UserLoader optionally loads additional user payload returned by GET MePath.
	UserLoader func(ctx context.Context, session *ResolvedSession) (any, error)

	// Store persists auth codes and mobile sessions. Defaults to NewMemoryStore().
	Store Store

	// Now returns the current time. Defaults to time.Now().UTC().
	Now func() time.Time
}

// DefaultConfig returns a Config initialized with secure defaults.
func DefaultConfig() Config {
	return Config{
		TokenPrefix:        DefaultTokenPrefix,
		CodeTTL:            DefaultCodeTTL,
		SessionTTL:         DefaultSessionTTL,
		SessionMaxLifetime: DefaultSessionMaxLifetime,
		RenewAfter:         DefaultRenewAfter,
		AppName:            DefaultAppName,
		CodePath:           DefaultCodePath,
		ExchangePath:       DefaultExchangePath,
		MePath:             DefaultMePath,
		LogoutPath:         DefaultLogoutPath,
		MountRoutes:        true,
	}
}

const (
	maxDurationSeconds = int64(math.MaxInt64 / time.Second)
	minDurationSeconds = int64(math.MinInt64 / time.Second)
)

func durationFromSeconds(name string, secs int) (time.Duration, error) {
	s := int64(secs)
	if s > maxDurationSeconds || s < minDurationSeconds {
		return 0, fmt.Errorf("%w: %s value %d overflows duration", ErrInvalidConfig, name, secs)
	}
	return time.Duration(s) * time.Second, nil
}

func readEnvDuration(env *config.Env, name string, fallback time.Duration) (time.Duration, error) {
	beforeErr := env.Err()
	secs := env.Int(name, int(fallback/time.Second))
	if beforeErr == nil && env.Err() != nil {
		return 0, fmt.Errorf("%w: invalid %s: %v", ErrInvalidConfig, name, env.Err())
	}
	return durationFromSeconds(name, secs)
}

func configFromEnv(env *config.Env) (Config, error) {
	cfg := DefaultConfig()
	if env == nil {
		return cfg, nil
	}

	cfg.TokenPrefix = env.String("MOBILE_AUTH_TOKEN_PREFIX", DefaultTokenPrefix)
	if raw := env.String("MOBILE_AUTH_REDIRECT_URIS", ""); raw != "" {
		for part := range strings.SplitSeq(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				cfg.AllowedRedirectURIs = append(cfg.AllowedRedirectURIs, trimmed)
			}
		}
	}

	var err error
	if cfg.CodeTTL, err = readEnvDuration(env, "MOBILE_AUTH_CODE_TTL_SECS", DefaultCodeTTL); err != nil {
		return cfg, err
	}
	if cfg.SessionTTL, err = readEnvDuration(env, "MOBILE_AUTH_SESSION_TTL_SECS", DefaultSessionTTL); err != nil {
		return cfg, err
	}
	if cfg.SessionMaxLifetime, err = readEnvDuration(env, "MOBILE_AUTH_SESSION_MAX_LIFETIME_SECS", DefaultSessionMaxLifetime); err != nil {
		return cfg, err
	}
	if cfg.RenewAfter, err = readEnvDuration(env, "MOBILE_AUTH_RENEW_AFTER_SECS", DefaultRenewAfter); err != nil {
		return cfg, err
	}
	cfg.AppName = env.String("APP_NAME", DefaultAppName)
	return cfg, nil
}

// Validate checks configuration invariants and returns the deduplicated allowlisted redirect URIs.
func (c Config) Validate() ([]string, error) {
	if len(c.TokenPrefix) == 0 || len(c.TokenPrefix) > MaxTokenPrefixBytes {
		return nil, fmt.Errorf("%w: token prefix must be 1..=%d printable non-whitespace ASCII bytes", ErrInvalidConfig, MaxTokenPrefixBytes)
	}
	for i := 0; i < len(c.TokenPrefix); i++ {
		b := c.TokenPrefix[i]
		if b <= 0x20 || b >= 0x7f {
			return nil, fmt.Errorf("%w: token prefix must be printable non-whitespace ASCII", ErrInvalidConfig)
		}
	}

	if c.CodeTTL < 30*time.Second || c.CodeTTL > time.Hour {
		return nil, fmt.Errorf("%w: code TTL must be between 30s and 3600s", ErrInvalidConfig)
	}
	if c.SessionTTL < time.Minute {
		return nil, fmt.Errorf("%w: session TTL must be at least 60s", ErrInvalidConfig)
	}
	if c.SessionMaxLifetime < c.SessionTTL {
		return nil, fmt.Errorf("%w: session max lifetime must be >= session TTL", ErrInvalidConfig)
	}
	if c.RenewAfter <= 0 || c.RenewAfter >= c.SessionTTL {
		return nil, fmt.Errorf("%w: renew_after must be > 0 and < session TTL", ErrInvalidConfig)
	}

	uris := make([]string, 0, len(c.AllowedRedirectURIs))
	for _, raw := range c.AllowedRedirectURIs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if len(trimmed) > MaxRedirectURIBytes {
			return nil, fmt.Errorf("%w: redirect URI exceeds %d bytes", ErrInvalidConfig, MaxRedirectURIBytes)
		}
		if strings.Contains(trimmed, "#") {
			return nil, fmt.Errorf("%w: redirect URI must not contain fragments: %s", ErrInvalidConfig, trimmed)
		}
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Scheme == "" {
			return nil, fmt.Errorf("%w: invalid redirect URI: %s", ErrInvalidConfig, trimmed)
		}
		if parsed.User != nil || parsed.Fragment != "" {
			return nil, fmt.Errorf("%w: redirect URI must not contain userinfo or fragments: %s", ErrInvalidConfig, trimmed)
		}
		if parsed.RawQuery != "" {
			if _, err := url.ParseQuery(parsed.RawQuery); err != nil {
				return nil, fmt.Errorf("%w: invalid redirect URI query: %s", ErrInvalidConfig, trimmed)
			}
		}
		if !slices.Contains(uris, trimmed) {
			uris = append(uris, trimmed)
		}
	}

	return uris, nil
}

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}
