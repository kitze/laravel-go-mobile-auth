package mobileauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/google/uuid"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

const maxRequestBodyBytes = 1 << 20 // 1 MiB

var errBodyTooLarge = errors.New("request body too large")

type sessionContextKey struct{}

// WithSession returns a context carrying the authenticated mobile session.
func WithSession(ctx context.Context, session *ResolvedSession) context.Context {
	return context.WithValue(ctx, sessionContextKey{}, session)
}

// SessionFromContext returns the authenticated mobile session attached by Middleware.
func SessionFromContext(ctx context.Context) (*ResolvedSession, bool) {
	sess, ok := ctx.Value(sessionContextKey{}).(*ResolvedSession)
	return sess, ok && sess != nil
}

type configOverrides struct {
	tokenPrefix         bool
	allowedRedirectURIs bool
	codeTTL             bool
	sessionTTL          bool
	sessionMaxLifetime  bool
	renewAfter          bool
	appName             bool
}

func diffConfigOverrides(base, cfg Config) configOverrides {
	return configOverrides{
		tokenPrefix:         cfg.TokenPrefix != base.TokenPrefix,
		allowedRedirectURIs: !slices.Equal(cfg.AllowedRedirectURIs, base.AllowedRedirectURIs),
		codeTTL:             cfg.CodeTTL != base.CodeTTL,
		sessionTTL:          cfg.SessionTTL != base.SessionTTL,
		sessionMaxLifetime:  cfg.SessionMaxLifetime != base.SessionMaxLifetime,
		renewAfter:          cfg.RenewAfter != base.RenewAfter,
		appName:             cfg.AppName != base.AppName,
	}
}

func applyDefaultPaths(cfg *Config) {
	if cfg.CodePath == "" {
		cfg.CodePath = DefaultCodePath
	}
	if cfg.ExchangePath == "" {
		cfg.ExchangePath = DefaultExchangePath
	}
	if cfg.MePath == "" {
		cfg.MePath = DefaultMePath
	}
	if cfg.LogoutPath == "" {
		cfg.LogoutPath = DefaultLogoutPath
	}
}

// Service manages mobile PKCE auth codes, bearer sessions, HTTP handlers, and middleware.
// It implements laravel.Package.
type Service struct {
	configure []func(*Config)

	initMu      sync.Mutex
	initialized bool
	overrides   configOverrides

	mu          sync.RWMutex
	cfg         Config
	allowedURIs []string
	configErr   error
	store       Store
}

// New creates a new mobileauth Service and laravel.Package.
func New(configure ...func(*Config)) *Service {
	return &Service{configure: configure}
}

func (s *Service) ensureInitialized() {
	s.mu.RLock()
	if s.initialized {
		s.mu.RUnlock()
		return
	}
	s.mu.RUnlock()

	s.initMu.Lock()
	defer s.initMu.Unlock()

	s.mu.RLock()
	if s.initialized {
		s.mu.RUnlock()
		return
	}
	s.mu.RUnlock()

	base := DefaultConfig()
	cfg := base
	for _, fn := range s.configure {
		if fn != nil {
			fn(&cfg)
		}
	}
	overrides := diffConfigOverrides(base, cfg)
	applyDefaultPaths(&cfg)
	uris, err := cfg.Validate()

	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.Store != nil {
		s.store = cfg.Store
	} else if s.store == nil {
		s.store = NewMemoryStore()
	}
	s.cfg = cfg
	s.allowedURIs = uris
	s.configErr = err
	s.overrides = overrides
	s.initialized = true
}

// Register installs the mobileauth service and mounts its HTTP endpoints on a Laravel app.
func (s *Service) Register(app *laravel.Registrar) error {
	envCfg, envErr := configFromEnv(app.Env())

	s.initMu.Lock()
	s.mu.RLock()
	alreadyInit := s.initialized
	s.mu.RUnlock()

	if !alreadyInit {
		cfg := envCfg
		for _, fn := range s.configure {
			if fn != nil {
				fn(&cfg)
			}
		}
		overrides := diffConfigOverrides(envCfg, cfg)
		applyDefaultPaths(&cfg)
		uris, valErr := cfg.Validate()
		cfgErr := envErr
		if cfgErr == nil {
			cfgErr = valErr
		}

		s.mu.Lock()
		if cfg.Store != nil {
			s.store = cfg.Store
		} else if s.store == nil {
			s.store = NewMemoryStore()
		}
		s.cfg = cfg
		s.allowedURIs = uris
		s.configErr = cfgErr
		s.overrides = overrides
		s.initialized = true
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		cfg := s.cfg
		ov := s.overrides
		if !ov.tokenPrefix {
			cfg.TokenPrefix = envCfg.TokenPrefix
		}
		if !ov.allowedRedirectURIs {
			cfg.AllowedRedirectURIs = slices.Clone(envCfg.AllowedRedirectURIs)
		}
		if !ov.codeTTL {
			cfg.CodeTTL = envCfg.CodeTTL
		}
		if !ov.sessionTTL {
			cfg.SessionTTL = envCfg.SessionTTL
		}
		if !ov.sessionMaxLifetime {
			cfg.SessionMaxLifetime = envCfg.SessionMaxLifetime
		}
		if !ov.renewAfter {
			cfg.RenewAfter = envCfg.RenewAfter
		}
		if !ov.appName {
			cfg.AppName = envCfg.AppName
		}
		applyDefaultPaths(&cfg)
		uris, valErr := cfg.Validate()
		cfgErr := envErr
		if cfgErr == nil {
			cfgErr = valErr
		}
		s.cfg = cfg
		s.allowedURIs = uris
		s.configErr = cfgErr
		s.mu.Unlock()
	}
	s.initMu.Unlock()

	s.mu.RLock()
	cfgErr := s.configErr
	cfg := s.cfg
	s.mu.RUnlock()

	if cfgErr != nil {
		return cfgErr
	}

	app.Services(s)

	if cfg.MountRoutes {
		preserve := web.MiddlewareFunc(preserveWebRequest)
		app.Bare(func(route *routing.Router, _ *config.Config) {
			route.Get(cfg.CodePath, s.handleIssueCode).Name("mobileauth.code.get")
			route.Handle("POST "+cfg.CodePath, rawHandler(s.handleIssueCode)).Middleware(preserve).Name("mobileauth.code.post")
			route.Handle("POST "+cfg.ExchangePath, rawHandler(s.handleExchange)).Middleware(preserve).Name("mobileauth.exchange")
			route.Get(cfg.MePath, s.handleMe).Middleware(Middleware{Service: s}).Name("mobileauth.me")
			route.Handle("POST "+cfg.LogoutPath, rawHandler(s.handleLogout)).Middleware(preserve, Middleware{Service: s}).Name("mobileauth.logout")
		})
	}

	return nil
}

// From returns the mobileauth Service registered on ctx's Laravel application.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

// Config returns a copy of the active service configuration.
func (s *Service) Config() Config {
	s.ensureInitialized()
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.AllowedRedirectURIs = slices.Clone(s.cfg.AllowedRedirectURIs)
	return cp
}

// Store returns the backing Store.
func (s *Service) Store() Store {
	s.ensureInitialized()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.store
}

func (s *Service) state() (Config, []string, Store, error) {
	s.ensureInitialized()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg, s.allowedURIs, s.store, s.configErr
}

// IsAllowedRedirectURI checks exact membership in the configured allowlist.
// An empty allowlist ALWAYS denies (fail-closed).
func (s *Service) IsAllowedRedirectURI(uri string) bool {
	_, uris, _, cfgErr := s.state()
	if cfgErr != nil || uri == "" || len(uri) > MaxRedirectURIBytes || len(uris) == 0 {
		return false
	}
	return slices.Contains(uris, uri)
}

func (s *Service) isPlausibleBearer(prefix, token string) bool {
	if len(token) != len(prefix)+randomTokenLen {
		return false
	}
	if !strings.HasPrefix(token, prefix) {
		return false
	}
	rest := token[len(prefix):]
	for i := 0; i < len(rest); i++ {
		b := rest[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlphaNum && b != '-' && b != '_' {
			return false
		}
	}
	return true
}

// ParseBearer case-insensitively extracts a bearer token matching the configured prefix and shape.
func (s *Service) ParseBearer(r *web.Request) (string, bool) {
	cfg, _, _, cfgErr := s.state()
	if cfgErr != nil || r == nil {
		return "", false
	}
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) < 7 || !strings.EqualFold(header[:7], "bearer ") {
		return "", false
	}
	token := strings.TrimSpace(header[7:])
	if s.isPlausibleBearer(cfg.TokenPrefix, token) {
		return token, true
	}
	return "", false
}

// IssueAuthCode mints and stores a single-use, short-lived PKCE S256 authorization code.
func (s *Service) IssueAuthCode(ctx context.Context, userID, redirectURI, codeChallenge string) (string, error) {
	cfg, _, store, cfgErr := s.state()
	if cfgErr != nil {
		return "", cfgErr
	}
	if strings.TrimSpace(userID) == "" || len(userID) > maxUserIDBytes {
		return "", ErrInvalidUserID
	}
	if !s.IsAllowedRedirectURI(redirectURI) {
		return "", ErrInvalidRedirectURI
	}
	if !IsValidPKCEChallenge(codeChallenge) {
		return "", ErrInvalidChallenge
	}

	rawCode, err := randomSecret43()
	if err != nil {
		return "", err
	}
	now := cfg.now()
	record := &AuthCode{
		ID:            uuid.NewString(),
		CodeHash:      HashCode(rawCode),
		UserID:        userID,
		RedirectURI:   redirectURI,
		CodeChallenge: codeChallenge,
		CreatedAt:     now,
		ExpiresAt:     now.Add(cfg.CodeTTL),
	}
	if err := store.SaveAuthCode(ctx, record); err != nil {
		return "", err
	}
	return rawCode, nil
}

// RedeemAuthCode verifies redirect_uri and PKCE S256 bindings before atomically consuming the code.
func (s *Service) RedeemAuthCode(ctx context.Context, code, redirectURI, codeVerifier string) (string, error) {
	cfg, _, store, cfgErr := s.state()
	if cfgErr != nil {
		return "", cfgErr
	}
	if !IsValidPKCEVerifier(codeVerifier) {
		return "", ErrInvalidVerifier
	}
	if len(code) != randomTokenLen {
		return "", ErrInvalidCode
	}

	row, err := store.FindAuthCodeByHash(ctx, HashCode(code))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", ErrInvalidCode
		}
		return "", err
	}

	now := cfg.now()
	if !now.Before(row.ExpiresAt) || row.RedirectURI != redirectURI {
		return "", ErrInvalidCode
	}
	if !constantTimeEqual(SHA256Base64URL(codeVerifier), row.CodeChallenge) {
		return "", ErrInvalidCode
	}

	consumed, err := store.ConsumeAuthCode(ctx, row.ID, now)
	if err != nil {
		return "", err
	}
	if !consumed {
		return "", ErrInvalidCode
	}
	return row.UserID, nil
}

func (s *Service) buildSessionLabel(cfg Config, platform Platform, device string) string {
	raw := fmt.Sprintf("%s %s", cfg.AppName, platform)
	if device != "" {
		raw = fmt.Sprintf("%s %s (%s)", cfg.AppName, platform, device)
	}
	return sanitizeRunes(raw, maxLabelChars)
}

// ExchangeCodeForSession atomically verifies and consumes an authorization code
// and creates a hashed opaque bearer session.
func (s *Service) ExchangeCodeForSession(
	ctx context.Context,
	code, redirectURI, codeVerifier string,
	platform Platform,
	deviceName string,
) (string, *IssuedSession, error) {
	cfg, _, store, cfgErr := s.state()
	if cfgErr != nil {
		return "", nil, cfgErr
	}
	if !IsValidPKCEVerifier(codeVerifier) {
		return "", nil, ErrInvalidVerifier
	}
	if len(code) != randomTokenLen {
		return "", nil, ErrInvalidCode
	}
	normalizedPlatform, ok := ParsePlatform(string(platform))
	if !ok {
		return "", nil, ErrInvalidPlatform
	}
	platform = normalizedPlatform

	secret, err := randomSecret43()
	if err != nil {
		return "", nil, err
	}
	token := cfg.TokenPrefix + secret
	now := cfg.now()
	expiresAt := now.Add(cfg.SessionTTL)
	cleanDevice := sanitizeRunes(deviceName, maxDeviceNameChars)

	sess := &Session{
		ID:         uuid.NewString(),
		TokenHash:  HashToken(token),
		Platform:   platform,
		DeviceName: cleanDevice,
		UserAgent:  s.buildSessionLabel(cfg, platform, cleanDevice),
		ExpiresAt:  expiresAt,
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	userID, err := store.ExchangeAuthCode(
		ctx,
		HashCode(code),
		redirectURI,
		SHA256Base64URL(codeVerifier),
		now,
		sess,
	)
	if err != nil {
		return "", nil, err
	}
	if strings.TrimSpace(userID) == "" {
		_, _ = store.DeleteSessionByID(ctx, sess.ID)
		return "", nil, ErrInvalidUserID
	}

	return userID, &IssuedSession{
		SessionID: sess.ID,
		Token:     token,
		ExpiresAt: expiresAt,
	}, nil
}

// CreateSession directly mints a mobile bearer session for userID without an auth code.
func (s *Service) CreateSession(ctx context.Context, userID string, platform Platform, deviceName string) (*IssuedSession, error) {
	cfg, _, store, cfgErr := s.state()
	if cfgErr != nil {
		return nil, cfgErr
	}
	if strings.TrimSpace(userID) == "" || len(userID) > maxUserIDBytes {
		return nil, ErrInvalidUserID
	}
	normalizedPlatform, ok := ParsePlatform(string(platform))
	if !ok {
		return nil, ErrInvalidPlatform
	}
	platform = normalizedPlatform

	secret, err := randomSecret43()
	if err != nil {
		return nil, err
	}
	token := cfg.TokenPrefix + secret
	now := cfg.now()
	expiresAt := now.Add(cfg.SessionTTL)
	cleanDevice := sanitizeRunes(deviceName, maxDeviceNameChars)

	sess := &Session{
		ID:         uuid.NewString(),
		TokenHash:  HashToken(token),
		UserID:     userID,
		Platform:   platform,
		DeviceName: cleanDevice,
		UserAgent:  s.buildSessionLabel(cfg, platform, cleanDevice),
		ExpiresAt:  expiresAt,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := store.SaveSession(ctx, sess); err != nil {
		return nil, err
	}
	return &IssuedSession{
		SessionID: sess.ID,
		Token:     token,
		ExpiresAt: expiresAt,
	}, nil
}

// ResolveSession validates a bearer token, enforcing both idle expiry and hard absolute
// lifetime (CreatedAt + SessionMaxLifetime), with conditional sliding renewal.
func (s *Service) ResolveSession(ctx context.Context, token string) (*ResolvedSession, error) {
	cfg, _, store, cfgErr := s.state()
	if cfgErr != nil || !s.isPlausibleBearer(cfg.TokenPrefix, token) {
		return nil, nil
	}

	sess, err := store.FindSessionByHash(ctx, HashToken(token))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}

	if strings.TrimSpace(sess.UserID) == "" {
		return nil, nil
	}

	now := cfg.now()
	maxExpiresAt := sess.CreatedAt.Add(cfg.SessionMaxLifetime)
	if !now.Before(maxExpiresAt) {
		_, _ = store.DeleteSessionByID(ctx, sess.ID)
		return nil, nil
	}
	if !now.Before(sess.ExpiresAt) {
		// Do not unconditionally delete on idle expiry here: a concurrent
		// request may have renewed the session since our snapshot read.
		return nil, nil
	}

	platform, ok := ParsePlatform(string(sess.Platform))
	if !ok {
		return nil, nil
	}

	effectiveExpiresAt := sess.ExpiresAt
	if effectiveExpiresAt.After(maxExpiresAt) {
		effectiveExpiresAt = maxExpiresAt
	}
	if now.Sub(sess.UpdatedAt) > cfg.RenewAfter {
		desired := now.Add(cfg.SessionTTL)
		if desired.After(maxExpiresAt) {
			desired = maxExpiresAt
		}
		if desired.After(sess.ExpiresAt) {
			renewed, err := store.RenewSession(ctx, sess.ID, sess.UpdatedAt, desired, now)
			if err != nil {
				slog.ErrorContext(ctx, "mobileauth: session renewal failed", "session_id", sess.ID, "err", err)
			} else if renewed {
				effectiveExpiresAt = desired
			}
		}
	}

	return &ResolvedSession{
		SessionID:  sess.ID,
		UserID:     sess.UserID,
		Platform:   platform,
		DeviceName: sess.DeviceName,
		ExpiresAt:  effectiveExpiresAt,
	}, nil
}

// AuthenticateRequest classifies an HTTP request's mobile Bearer token.
func (s *Service) AuthenticateRequest(r *web.Request) (*AuthOutcome, error) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if header == "" {
		return &AuthOutcome{Status: StatusMissing}, nil
	}
	token, ok := s.ParseBearer(r)
	if !ok {
		return &AuthOutcome{Status: StatusInvalid}, nil
	}
	resolved, err := s.ResolveSession(r.Context(), token)
	if err != nil {
		return nil, err
	}
	if resolved == nil {
		return &AuthOutcome{Status: StatusInvalid}, nil
	}
	return &AuthOutcome{Status: StatusValid, Session: resolved}, nil
}

// RevokeSession revokes a mobile session by raw bearer token.
func (s *Service) RevokeSession(ctx context.Context, token string) (bool, error) {
	_, _, store, _ := s.state()
	return store.DeleteSessionByHash(ctx, HashToken(token))
}

// RevokeSessionByID revokes a mobile session by its ID without needing the raw token.
func (s *Service) RevokeSessionByID(ctx context.Context, sessionID string) (bool, error) {
	_, _, store, _ := s.state()
	return store.DeleteSessionByID(ctx, sessionID)
}

// RevokeAllForUser revokes BOTH active mobile sessions and pending auth codes for userID.
func (s *Service) RevokeAllForUser(ctx context.Context, userID string) (int64, error) {
	_, _, store, _ := s.state()
	return store.DeleteAllForUser(ctx, userID)
}

// PruneExpired removes expired authorization codes and expired sessions.
func (s *Service) PruneExpired(ctx context.Context) (prunedCodes int64, prunedSessions int64, err error) {
	cfg, _, store, _ := s.state()
	return store.PruneExpired(ctx, cfg.now())
}

// Middleware authenticates incoming requests via mobile Bearer tokens and attaches
// *ResolvedSession to the request context (retrievable via SessionFromContext).
type Middleware struct {
	// Service to authenticate against. If nil, resolved from context via From(r).
	Service *Service
	// Optional allows requests without an Authorization header to continue unauthenticated.
	Optional bool
}

// Handle implements web.Middleware.
func (m Middleware) Handle(r *web.Request, next web.Next) *web.Response {
	svc := m.Service
	if svc == nil {
		svc = From(r)
	}

	outcome, err := svc.AuthenticateRequest(r)
	if err != nil {
		return web.Fail(err)
	}

	switch outcome.Status {
	case StatusMissing:
		if m.Optional {
			return next(r)
		}
		return web.JSON(map[string]any{
			"error":   "unauthenticated",
			"message": "Mobile bearer token required.",
		}).WithStatus(http.StatusUnauthorized).
			WithHeader("WWW-Authenticate", "Bearer").
			WithHeader("Cache-Control", "no-store")
	case StatusInvalid:
		return web.JSON(map[string]any{
			"error":   "invalid_token",
			"message": "Invalid or expired mobile session token.",
		}).WithStatus(http.StatusUnauthorized).
			WithHeader("WWW-Authenticate", `Bearer error="invalid_token"`).
			WithHeader("Cache-Control", "no-store")
	case StatusValid:
		return next(r.WithContext(WithSession(r.Context(), outcome.Session)))
	default:
		return web.Abort(http.StatusUnauthorized)
	}
}

func (s *Service) handleIssueCode(r *web.Request) *web.Response {
	cfg := s.Config()
	if cfg.UserResolver == nil {
		return web.JSON(map[string]any{
			"error":   "unauthenticated",
			"message": "Authentication required.",
		}).WithStatus(http.StatusUnauthorized).WithHeader("Cache-Control", "no-store")
	}
	userID, err := cfg.UserResolver(r)
	if err != nil {
		return web.Fail(err)
	}
	if strings.TrimSpace(userID) == "" {
		return web.JSON(map[string]any{
			"error":   "unauthenticated",
			"message": "Authentication required.",
		}).WithStatus(http.StatusUnauthorized).WithHeader("Cache-Control", "no-store")
	}

	var redirectURI, codeChallenge, method, state, responseMode string
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		redirectURI = q.Get("redirect_uri")
		codeChallenge = q.Get("code_challenge")
		method = q.Get("code_challenge_method")
		state = q.Get("state")
		responseMode = q.Get("response_mode")
	} else {
		var body struct {
			RedirectURI         string `json:"redirect_uri"`
			CodeChallenge       string `json:"code_challenge"`
			CodeChallengeMethod string `json:"code_challenge_method"`
			State               string `json:"state"`
			ResponseMode        string `json:"response_mode"`
		}
		flat, err := parseBodyFormOrJSON(r, &body)
		if err != nil {
			return bodyErrorResponse(err, "Malformed request body.")
		}
		if flat != nil {
			redirectURI = flat["redirect_uri"]
			codeChallenge = flat["code_challenge"]
			method = flat["code_challenge_method"]
			state = flat["state"]
			responseMode = flat["response_mode"]
		} else {
			redirectURI = body.RedirectURI
			codeChallenge = body.CodeChallenge
			method = body.CodeChallengeMethod
			state = body.State
			responseMode = body.ResponseMode
		}
	}

	if method != "" && method != "S256" {
		return web.JSON(map[string]any{
			"error":   "invalid_request",
			"message": "Only PKCE code_challenge_method=S256 is supported.",
		}).WithStatus(http.StatusBadRequest).WithHeader("Cache-Control", "no-store")
	}

	code, err := s.IssueAuthCode(r.Context(), userID, redirectURI, codeChallenge)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidRedirectURI):
			return web.JSON(map[string]any{"error": "invalid_redirect_uri", "message": err.Error()}).
				WithStatus(http.StatusBadRequest).WithHeader("Cache-Control", "no-store")
		case errors.Is(err, ErrInvalidChallenge):
			return web.JSON(map[string]any{"error": "invalid_challenge", "message": err.Error()}).
				WithStatus(http.StatusBadRequest).WithHeader("Cache-Control", "no-store")
		case errors.Is(err, ErrInvalidUserID):
			return web.JSON(map[string]any{"error": "invalid_request", "message": err.Error()}).
				WithStatus(http.StatusBadRequest).WithHeader("Cache-Control", "no-store")
		default:
			return web.Fail(err)
		}
	}

	if r.Method == http.MethodGet && responseMode != "json" && !r.WantsJSON() {
		target, err := buildRedirectURL(redirectURI, code, state)
		if err != nil {
			return web.Abort(http.StatusBadRequest)
		}
		return web.Redirect(target).
			WithHeader("Cache-Control", "no-store").
			WithHeader("Referrer-Policy", "no-referrer")
	}

	resp := map[string]any{
		"code":         code,
		"redirect_uri": redirectURI,
		"expires_in":   int64(cfg.CodeTTL.Seconds()),
	}
	if state != "" {
		resp["state"] = state
	}
	return web.JSON(resp).WithHeader("Cache-Control", "no-store")
}

func (s *Service) handleExchange(r *web.Request) *web.Response {
	var body struct {
		Code         string `json:"code"`
		RedirectURI  string `json:"redirect_uri"`
		CodeVerifier string `json:"code_verifier"`
		Platform     string `json:"platform"`
		DeviceName   string `json:"device_name"`
	}
	flat, err := parseBodyFormOrJSON(r, &body)
	if err != nil {
		return bodyErrorResponse(err, "Malformed request body.")
	}
	if flat != nil {
		body.Code = flat["code"]
		body.RedirectURI = flat["redirect_uri"]
		body.CodeVerifier = flat["code_verifier"]
		body.Platform = flat["platform"]
		body.DeviceName = flat["device_name"]
	}

	platform, ok := ParsePlatform(body.Platform)
	if !ok {
		return web.JSON(map[string]any{
			"error":   "invalid_platform",
			"message": "platform must be 'ios' or 'android'.",
		}).WithStatus(http.StatusBadRequest).WithHeader("Cache-Control", "no-store")
	}

	userID, issued, err := s.ExchangeCodeForSession(
		r.Context(),
		body.Code,
		body.RedirectURI,
		body.CodeVerifier,
		platform,
		body.DeviceName,
	)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidVerifier):
			return web.JSON(map[string]any{"error": "invalid_verifier", "message": err.Error()}).
				WithStatus(http.StatusBadRequest).WithHeader("Cache-Control", "no-store")
		case errors.Is(err, ErrInvalidCode):
			return web.JSON(map[string]any{"error": "invalid_code", "message": err.Error()}).
				WithStatus(http.StatusUnauthorized).WithHeader("Cache-Control", "no-store")
		default:
			return web.Fail(err)
		}
	}

	return web.JSON(map[string]any{
		"session_id": issued.SessionID,
		"user_id":    userID,
		"token":      issued.Token,
		"token_type": "Bearer",
		"platform":   platform,
		"expires_at": issued.ExpiresAt,
	}).WithHeader("Cache-Control", "no-store")
}

func (s *Service) handleMe(r *web.Request) *web.Response {
	session, ok := SessionFromContext(r)
	if !ok {
		return web.Abort(http.StatusUnauthorized)
	}
	cfg := s.Config()
	if cfg.UserLoader != nil {
		user, err := cfg.UserLoader(r.Context(), session)
		if err != nil {
			return web.Fail(err)
		}
		return web.JSON(map[string]any{
			"session": session,
			"user":    user,
		}).WithHeader("Cache-Control", "no-store")
	}
	return web.JSON(session).WithHeader("Cache-Control", "no-store")
}

func (s *Service) handleLogout(r *web.Request) *web.Response {
	session, ok := SessionFromContext(r)
	if !ok {
		return web.Abort(http.StatusUnauthorized)
	}

	var body struct {
		AllDevices bool `json:"all_devices"`
	}
	flat, err := parseBodyFormOrJSON(r, &body)
	if err != nil {
		return bodyErrorResponse(err, "Malformed logout request body.")
	}
	allDevices := body.AllDevices
	if flat != nil && strings.EqualFold(flat["all_devices"], "true") {
		allDevices = true
	}

	if allDevices {
		revokedCount, err := s.RevokeAllForUser(r.Context(), session.UserID)
		if err != nil {
			return web.Fail(err)
		}
		return web.JSON(map[string]any{
			"revoked":       true,
			"revoked_count": revokedCount,
		}).WithHeader("Cache-Control", "no-store")
	}

	revoked, err := s.RevokeSessionByID(r.Context(), session.SessionID)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(map[string]any{
		"revoked": revoked,
	}).WithHeader("Cache-Control", "no-store")
}

func parseBodyFormOrJSON(r *web.Request, dst any) (map[string]string, error) {
	if r.Body == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxRequestBodyBytes {
		return nil, errBodyTooLarge
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") ||
		(mediaType == "" && strings.HasPrefix(strings.TrimSpace(string(raw)), "{")) {
		if err := json.Unmarshal(raw, dst); err != nil {
			return nil, err
		}
		return nil, nil
	}
	values, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, err
	}
	flat := make(map[string]string, len(values))
	for k, v := range values {
		if len(v) > 0 {
			flat[k] = v[0]
		}
	}
	return flat, nil
}

func bodyErrorResponse(err error, malformedMsg string) *web.Response {
	if errors.Is(err, errBodyTooLarge) {
		return web.JSON(map[string]any{
			"error":   "payload_too_large",
			"message": "Request body too large.",
		}).WithStatus(http.StatusRequestEntityTooLarge).WithHeader("Cache-Control", "no-store")
	}
	return web.JSON(map[string]any{
		"error":   "invalid_request",
		"message": malformedMsg,
	}).WithStatus(http.StatusBadRequest).WithHeader("Cache-Control", "no-store")
}

func buildRedirectURL(redirectURI, code, state string) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	if u.RawQuery != "" {
		if _, err := url.ParseQuery(u.RawQuery); err != nil {
			return "", err
		}
	}
	var parts []string
	if u.RawQuery != "" {
		for part := range strings.SplitSeq(u.RawQuery, "&") {
			if part == "" {
				continue
			}
			keyPart, _, _ := strings.Cut(part, "=")
			key, err := url.QueryUnescape(keyPart)
			if err != nil {
				return "", err
			}
			if key == "code" || (state != "" && key == "state") {
				continue
			}
			parts = append(parts, part)
		}
	}
	parts = append(parts, "code="+url.QueryEscape(code))
	if state != "" {
		parts = append(parts, "state="+url.QueryEscape(state))
	}
	u.ForceQuery = false
	u.RawQuery = strings.Join(parts, "&")
	return u.String(), nil
}

type origWebRequestKey struct{}

func preserveWebRequest(r *web.Request, next web.Next) *web.Response {
	return next(r.WithContext(context.WithValue(r.Context(), origWebRequestKey{}, r)))
}

func rawHandler(h web.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origCtx := r.Context()
		var req *web.Request
		if orig, ok := origCtx.Value(origWebRequestKey{}).(*web.Request); ok && orig != nil {
			req = orig.WithHTTP(r)
		} else {
			req = web.NewRequest(r).WithContext(origCtx)
		}
		res := h(req)
		if res == nil {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"server_error","message":"Internal server error."}`))
			return
		}
		if res.Header != nil {
			maps.Copy(w.Header(), res.Header)
		}
		status := res.Status
		if cause := res.Cause(); cause != nil {
			if status == 0 || status == http.StatusOK {
				status = http.StatusInternalServerError
			}
			if status >= 500 {
				slog.ErrorContext(origCtx, "mobileauth: handler error", "err", cause)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(status)
			errCode := "request_error"
			errMsg := http.StatusText(status)
			if status >= 500 {
				errCode = "server_error"
				errMsg = "Internal server error."
			}
			if payload, err := json.Marshal(map[string]any{"error": errCode, "message": errMsg}); err == nil {
				_, _ = w.Write(payload)
			}
			return
		}
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		if len(res.Body) > 0 {
			_, _ = w.Write(res.Body)
		}
	}
}
