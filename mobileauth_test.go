package mobileauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-mobile-auth"
)

func newTestApp(t testing.TB, svc *mobileauth.Service, envVars map[string]string) *laravel.App {
	t.Helper()

	vars := map[string]string{
		"APP_ENV":  "testing",
		"APP_KEY":  crypt.GenerateKey(crypt.AES256CBC),
		"APP_NAME": "ZeroToShipped",
	}
	for k, v := range envVars {
		vars[k] = v
	}
	env := config.NewEnv(vars)

	app, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(env),
		Env:      env,
		Packages: []laravel.Package{svc},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

func doJSON(t testing.TB, app http.Handler, method, target string, payload any, headers map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var bodyBytes []byte
	if payload != nil {
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
	}
	req := httptest.NewRequest(method, target, bytes.NewReader(bodyBytes))
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	var out map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec, out
}

func TestRFC7636GoldenVectorAndCanonicalChallenge(t *testing.T) {
	t.Parallel()

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	expected := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := mobileauth.SHA256Base64URL(verifier); got != expected {
		t.Fatalf("SHA256Base64URL = %q, want %q", got, expected)
	}
	if !mobileauth.IsValidPKCEVerifier(verifier) {
		t.Fatalf("expected valid verifier")
	}
	if !mobileauth.IsValidPKCEChallenge(expected) {
		t.Fatalf("expected valid canonical challenge")
	}
	// Non-canonical trailing bits must be rejected.
	if mobileauth.IsValidPKCEChallenge("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB") {
		t.Fatalf("non-canonical challenge must be rejected")
	}
	if mobileauth.IsValidPKCEVerifier("too-short") {
		t.Fatalf("short verifier must be rejected")
	}
}

func TestEmptyRedirectAllowlistFailsClosed(t *testing.T) {
	t.Parallel()

	svc := mobileauth.New()
	app := newTestApp(t, svc, map[string]string{
		"MOBILE_AUTH_REDIRECT_URIS": "",
	})
	ctx := app.Context(context.Background())

	challenge := mobileauth.SHA256Base64URL("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if svc.IsAllowedRedirectURI("https://evil.example/cb") || svc.IsAllowedRedirectURI("myapp://auth/callback") {
		t.Fatalf("empty allowlist must fail closed")
	}
	if _, err := svc.IssueAuthCode(ctx, "42", "https://evil.example/cb", challenge); !errors.Is(err, mobileauth.ErrInvalidRedirectURI) {
		t.Fatalf("expected ErrInvalidRedirectURI, got %v", err)
	}
}

func TestFullHTTPPKCEFlowReplayRejectionLogoutAndSlidingExpiry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	svc := mobileauth.New(func(cfg *mobileauth.Config) {
		cfg.Now = clock
		cfg.SessionTTL = 10 * 24 * time.Hour
		cfg.SessionMaxLifetime = 25 * 24 * time.Hour
		cfg.RenewAfter = 24 * time.Hour
		cfg.UserResolver = func(r *web.Request) (string, error) {
			return r.Header.Get("X-Test-User"), nil
		}
		cfg.UserLoader = func(_ context.Context, sess *mobileauth.ResolvedSession) (any, error) {
			return map[string]any{"id": sess.UserID, "name": "Kitze"}, nil
		}
	})

	app := newTestApp(t, svc, map[string]string{
		"MOBILE_AUTH_REDIRECT_URIS": "so.gifs.app://auth/callback,com.example.app:/cb",
	})

	if mobileauth.From(app.Context(context.Background())) != svc {
		t.Fatalf("mobileauth.From did not return registered package")
	}

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mobileauth.SHA256Base64URL(verifier)

	// Unauthenticated /mobile/auth/code fails with 401.
	rec, _ := doJSON(t, app, http.MethodPost, "/mobile/auth/code", map[string]any{
		"redirect_uri":   "com.example.app:/cb",
		"code_challenge": challenge,
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /mobile/auth/code: status=%d, want 401", rec.Code)
	}

	// Reject plain challenge method.
	rec, _ = doJSON(t, app, http.MethodPost, "/mobile/auth/code", map[string]any{
		"redirect_uri":          "com.example.app:/cb",
		"code_challenge":        challenge,
		"code_challenge_method": "plain",
	}, map[string]string{"X-Test-User": "42"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("plain method should be 400, got %d", rec.Code)
	}

	// Reject unregistered redirect_uri.
	rec, body := doJSON(t, app, http.MethodPost, "/mobile/auth/code", map[string]any{
		"redirect_uri":   "https://evil.example/cb",
		"code_challenge": challenge,
	}, map[string]string{"X-Test-User": "42"})
	if rec.Code != http.StatusBadRequest || body["error"] != "invalid_redirect_uri" {
		t.Fatalf("unregistered redirect_uri: status=%d body=%v", rec.Code, body)
	}

	// Browser GET /mobile/auth/code redirects to RFC 8252 single-slash URI with code & state.
	getURL := "/mobile/auth/code?redirect_uri=" + url.QueryEscape("com.example.app:/cb") +
		"&code_challenge=" + url.QueryEscape(challenge) +
		"&code_challenge_method=S256&state=abc"
	req := httptest.NewRequest(http.MethodGet, getURL, nil)
	req.Header.Set("X-Test-User", "42")
	req.Header.Set("Accept", "text/html")
	getRec := httptest.NewRecorder()
	app.ServeHTTP(getRec, req)
	if getRec.Code != http.StatusFound {
		t.Fatalf("GET /mobile/auth/code status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	parsedLoc, err := url.Parse(getRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("invalid redirect Location: %v", err)
	}
	code := parsedLoc.Query().Get("code")
	if code == "" || parsedLoc.Query().Get("state") != "abc" {
		t.Fatalf("unexpected redirect location: %s", parsedLoc.String())
	}

	// Wrong verifier fails (401 invalid_code) WITHOUT burning the legitimate code!
	wrongRec, wrongBody := doJSON(t, app, http.MethodPost, "/api/mobile/auth/exchange", map[string]any{
		"code":          code,
		"redirect_uri":  "com.example.app:/cb",
		"code_verifier": "wrong-verifier-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
		"platform":      "ios",
	}, nil)
	if wrongRec.Code != http.StatusUnauthorized || wrongBody["error"] != "invalid_code" {
		t.Fatalf("wrong verifier: status=%d body=%v", wrongRec.Code, wrongBody)
	}

	// Valid exchange atomically consumes code and issues zts_mob_ bearer session.
	exchRec, exchBody := doJSON(t, app, http.MethodPost, "/api/mobile/auth/exchange", map[string]any{
		"code":          code,
		"redirect_uri":  "com.example.app:/cb",
		"code_verifier": verifier,
		"platform":      "ios",
		"device_name":   "iPhone 17\x00Pro",
	}, nil)
	if exchRec.Code != http.StatusOK {
		t.Fatalf("exchange failed: status=%d body=%s", exchRec.Code, exchRec.Body.String())
	}
	token, _ := exchBody["token"].(string)
	if !strings.HasPrefix(token, "zts_mob_") || exchBody["user_id"] != "42" || exchBody["platform"] != "ios" {
		t.Fatalf("unexpected exchange response: %v", exchBody)
	}

	// Replay of consumed code MUST fail with 401 invalid_code!
	replayRec, replayBody := doJSON(t, app, http.MethodPost, "/api/mobile/auth/exchange", map[string]any{
		"code":          code,
		"redirect_uri":  "com.example.app:/cb",
		"code_verifier": verifier,
		"platform":      "ios",
	}, nil)
	if replayRec.Code != http.StatusUnauthorized || replayBody["error"] != "invalid_code" {
		t.Fatalf("replay should fail with 401 invalid_code, got status=%d body=%v", replayRec.Code, replayBody)
	}

	// GET /api/mobile/auth/me without token -> 401 + WWW-Authenticate: Bearer.
	noTokRec, _ := doJSON(t, app, http.MethodGet, "/api/mobile/auth/me", nil, nil)
	if noTokRec.Code != http.StatusUnauthorized || !strings.Contains(noTokRec.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("unauth /me: status=%d hdr=%v", noTokRec.Code, noTokRec.Header())
	}

	// GET /api/mobile/auth/me with valid bearer token returns sanitized session + user.
	meRec, meBody := doJSON(t, app, http.MethodGet, "/api/mobile/auth/me", nil, map[string]string{
		"Authorization": "bearer " + token,
	})
	if meRec.Code != http.StatusOK {
		t.Fatalf("/me failed: status=%d body=%s", meRec.Code, meRec.Body.String())
	}
	sessMap := meBody["session"].(map[string]any)
	if sessMap["user_id"] != "42" || sessMap["device_name"] != "iPhone 17Pro" {
		t.Fatalf("unexpected /me session: %v", sessMap)
	}
	if meBody["user"].(map[string]any)["name"] != "Kitze" {
		t.Fatalf("unexpected /me user: %v", meBody["user"])
	}
	// Never leak raw token in /me response.
	if strings.Contains(meRec.Body.String(), token) {
		t.Fatalf("/me response leaked raw bearer token")
	}

	// Sliding renewal: advance 3 days (> RenewAfter=1d, < SessionTTL=10d) -> session extends!
	advance(3 * 24 * time.Hour)
	meRec2, meBody2 := doJSON(t, app, http.MethodGet, "/api/mobile/auth/me", nil, map[string]string{
		"Authorization": "Bearer " + token,
	})
	if meRec2.Code != http.StatusOK {
		t.Fatalf("/me after 3d failed: status=%d", meRec2.Code)
	}
	expStr := meBody2["session"].(map[string]any)["expires_at"].(string)
	parsedExp, err := time.Parse(time.RFC3339, expStr)
	if err != nil {
		t.Fatalf("parse expires_at: %v", err)
	}
	wantExp := clock().Add(10 * 24 * time.Hour)
	if !parsedExp.Equal(wantExp) {
		t.Fatalf("sliding renewal expires_at = %v, want %v", parsedExp, wantExp)
	}

	// Hard absolute lifetime clamp: advance 23 more days (total 26d > SessionMaxLifetime=25d) -> expired even if renewed earlier!
	advance(8 * 24 * time.Hour) // day 11 -> renews to day 21
	doJSON(t, app, http.MethodGet, "/api/mobile/auth/me", nil, map[string]string{"Authorization": "Bearer " + token})
	advance(8 * 24 * time.Hour) // day 19 -> renews clamped to day 25
	doJSON(t, app, http.MethodGet, "/api/mobile/auth/me", nil, map[string]string{"Authorization": "Bearer " + token})
	advance(7 * 24 * time.Hour) // day 26 -> past hard SessionMaxLifetime=25d -> 401!
	hardExpRec, _ := doJSON(t, app, http.MethodGet, "/api/mobile/auth/me", nil, map[string]string{
		"Authorization": "Bearer " + token,
	})
	if hardExpRec.Code != http.StatusUnauthorized {
		t.Fatalf("session past SessionMaxLifetime should return 401, got %d", hardExpRec.Code)
	}

	// Logout single device and all_devices revocation.
	ctx := app.Context(context.Background())
	s1, err := svc.CreateSession(ctx, "42", mobileauth.PlatformIOS, "Phone 1")
	if err != nil {
		t.Fatalf("CreateSession s1: %v", err)
	}
	s2, err := svc.CreateSession(ctx, "42", mobileauth.PlatformAndroid, "Phone 2")
	if err != nil {
		t.Fatalf("CreateSession s2: %v", err)
	}
	pendingCode, err := svc.IssueAuthCode(ctx, "42", "so.gifs.app://auth/callback", challenge)
	if err != nil {
		t.Fatalf("IssueAuthCode pending: %v", err)
	}
	// IssuedSession String/GoString redacts token.
	if strings.Contains(fmt.Sprintf("%v %#v", s1, s1), s1.Token) {
		t.Fatalf("IssuedSession leaked raw token")
	}

	// Single-device logout revokes s1 only.
	lo1, _ := doJSON(t, app, http.MethodPost, "/api/mobile/auth/logout", nil, map[string]string{
		"Authorization": "Bearer " + s1.Token,
	})
	if lo1.Code != http.StatusOK {
		t.Fatalf("logout s1 status=%d", lo1.Code)
	}
	r1, _ := doJSON(t, app, http.MethodGet, "/api/mobile/auth/me", nil, map[string]string{"Authorization": "Bearer " + s1.Token})
	r2, _ := doJSON(t, app, http.MethodGet, "/api/mobile/auth/me", nil, map[string]string{"Authorization": "Bearer " + s2.Token})
	if r1.Code != http.StatusUnauthorized || r2.Code != http.StatusOK {
		t.Fatalf("expected s1=401 s2=200, got s1=%d s2=%d", r1.Code, r2.Code)
	}

	// all_devices logout revokes s2 AND pendingCode!
	loAll, loAllBody := doJSON(t, app, http.MethodPost, "/api/mobile/auth/logout", map[string]any{"all_devices": true}, map[string]string{
		"Authorization": "Bearer " + s2.Token,
	})
	if loAll.Code != http.StatusOK || loAllBody["revoked_count"] != float64(2) {
		t.Fatalf("all_devices logout: status=%d body=%v", loAll.Code, loAllBody)
	}
	if _, err := svc.RedeemAuthCode(ctx, pendingCode, "so.gifs.app://auth/callback", verifier); !errors.Is(err, mobileauth.ErrInvalidCode) {
		t.Fatalf("pending code should be revoked after all_devices logout, got %v", err)
	}
}

func TestConcurrentSingleUseCodeExchangeAndPrune(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	svc := mobileauth.New(func(cfg *mobileauth.Config) {
		cfg.Now = clock
		cfg.AllowedRedirectURIs = []string{"com.example.app:/cb"}
	})

	ctx := context.Background()
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mobileauth.SHA256Base64URL(verifier)
	code, err := svc.IssueAuthCode(ctx, "user-1", "com.example.app:/cb", challenge)
	if err != nil {
		t.Fatalf("IssueAuthCode: %v", err)
	}

	var winners atomic.Int64
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := svc.ExchangeCodeForSession(ctx, code, "com.example.app:/cb", verifier, mobileauth.PlatformIOS, ""); err == nil {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("concurrent exchange winners = %d, want exact 1", got)
	}

	// Expire a pending code and prune.
	_, err = svc.IssueAuthCode(ctx, "user-2", "com.example.app:/cb", challenge)
	if err != nil {
		t.Fatalf("IssueAuthCode user-2: %v", err)
	}
	mu.Lock()
	now = now.Add(10 * time.Minute)
	mu.Unlock()

	prunedCodes, prunedSessions, err := svc.PruneExpired(ctx)
	if err != nil || prunedCodes != 1 || prunedSessions != 0 {
		t.Fatalf("PruneExpired = (%d, %d, %v), want (1, 0, nil)", prunedCodes, prunedSessions, err)
	}
}

func TestRawHandlerPreservesLaravelContext(t *testing.T) {
	t.Parallel()

	var resolverSawService, loaderSawService bool
	svc := mobileauth.New(func(cfg *mobileauth.Config) {
		cfg.AllowedRedirectURIs = []string{"com.example.app:/cb"}
		cfg.UserResolver = func(r *web.Request) (string, error) {
			if mobileauth.From(r.Context()) != nil {
				resolverSawService = true
			}
			return "user-ctx", nil
		}
		cfg.UserLoader = func(ctx context.Context, session *mobileauth.ResolvedSession) (any, error) {
			if mobileauth.From(ctx) != nil {
				loaderSawService = true
			}
			return map[string]string{"id": session.UserID}, nil
		}
	})
	app := newTestApp(t, svc, nil)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mobileauth.SHA256Base64URL(verifier)

	// POST /mobile/auth/code runs through rawHandler and calls UserResolver(r)
	codeBody, _ := json.Marshal(map[string]string{
		"redirect_uri":          "com.example.app:/cb",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	})
	reqCode := httptest.NewRequest(http.MethodPost, "http://localhost/mobile/auth/code", bytes.NewReader(codeBody))
	reqCode.Header.Set("Content-Type", "application/json")
	recCode := httptest.NewRecorder()
	app.ServeHTTP(recCode, reqCode)
	if recCode.Code != http.StatusCreated && recCode.Code != http.StatusOK && recCode.Code != http.StatusFound {
		t.Fatalf("code status=%d body=%s", recCode.Code, recCode.Body.String())
	}
	if !resolverSawService {
		t.Fatalf("expected Laravel services context preserved inside UserResolver during rawHandler POST /mobile/auth/code")
	}

	// Issue + exchange + /me
	code, err := svc.IssueAuthCode(context.Background(), "user-ctx", "com.example.app:/cb", challenge)
	if err != nil {
		t.Fatalf("IssueAuthCode: %v", err)
	}
	bodyBytes, _ := json.Marshal(map[string]string{
		"code":          code,
		"redirect_uri":  "com.example.app:/cb",
		"code_verifier": verifier,
		"platform":      "ios",
	})
	req := httptest.NewRequest(http.MethodPost, "http://localhost/api/mobile/auth/exchange", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("exchange status=%d body=%s", rec.Code, rec.Body.String())
	}
	var exResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &exResp); err != nil {
		t.Fatal(err)
	}
	tok, _ := exResp["token"].(string)
	reqMe := httptest.NewRequest(http.MethodGet, "http://localhost/api/mobile/auth/me", nil)
	reqMe.Header.Set("Authorization", "Bearer "+tok)
	recMe := httptest.NewRecorder()
	app.ServeHTTP(recMe, reqMe)
	if recMe.Code != http.StatusOK || !loaderSawService {
		t.Fatalf("me status=%d loaderSawService=%v body=%s", recMe.Code, loaderSawService, recMe.Body.String())
	}
}

func TestMobileAuthHardeningFixes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	setClock := func(t2 time.Time) {
		mu.Lock()
		defer mu.Unlock()
		now = t2
	}

	var postReqID string
	var failResolver atomic.Bool
	svc := mobileauth.New(func(cfg *mobileauth.Config) {
		cfg.Now = clock
		cfg.AllowedRedirectURIs = []string{"com.example.app:/cb"}
		cfg.UserResolver = func(r *web.Request) (string, error) {
			if failResolver.Load() {
				return "", errors.New("resolver db failure")
			}
			postReqID = r.ID()
			return "user-1", nil
		}
	})
	app := newTestApp(t, svc, nil)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mobileauth.SHA256Base64URL(verifier)

	// 1. Real browser Accept header containing */* must redirect (302), not return JSON.
	getURL := "/mobile/auth/code?redirect_uri=" + url.QueryEscape("com.example.app:/cb") +
		"&code_challenge=" + url.QueryEscape(challenge) +
		"&code_challenge_method=S256&state=s1"
	browserReq := httptest.NewRequest(http.MethodGet, getURL, nil)
	browserReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	browserRec := httptest.NewRecorder()
	app.ServeHTTP(browserRec, browserReq)
	if browserRec.Code != http.StatusFound || !strings.HasPrefix(browserRec.Header().Get("Location"), "com.example.app:/cb?") {
		t.Fatalf("browser Accept redirect failed: status=%d loc=%q body=%s", browserRec.Code, browserRec.Header().Get("Location"), browserRec.Body.String())
	}

	// Explicit Accept: application/json still returns JSON.
	jsonReq := httptest.NewRequest(http.MethodGet, getURL, nil)
	jsonReq.Header.Set("Accept", "application/json")
	jsonRec := httptest.NewRecorder()
	app.ServeHTTP(jsonRec, jsonReq)
	if jsonRec.Code != http.StatusOK || !strings.Contains(jsonRec.Body.String(), `"code"`) {
		t.Fatalf("json Accept failed: status=%d body=%s", jsonRec.Code, jsonRec.Body.String())
	}

	// 2. POST /mobile/auth/code preserves original Laravel *web.Request state (non-empty request ID matching header).
	postRec, _ := doJSON(t, app, http.MethodPost, "/mobile/auth/code", map[string]any{
		"redirect_uri":          "com.example.app:/cb",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	}, nil)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /mobile/auth/code status=%d body=%s", postRec.Code, postRec.Body.String())
	}
	if postReqID == "" {
		t.Fatal("expected preserved Laravel *web.Request ID inside POST UserResolver")
	}

	// 3. rawHandler renders JSON error body on web.Fail instead of bodyless 500.
	failResolver.Store(true)
	errRec, errBody := doJSON(t, app, http.MethodPost, "/mobile/auth/code", map[string]any{
		"redirect_uri":   "com.example.app:/cb",
		"code_challenge": challenge,
	}, nil)
	failResolver.Store(false)
	if errRec.Code != http.StatusInternalServerError || errBody["error"] != "server_error" {
		t.Fatalf("rawHandler Fail error: status=%d body=%s", errRec.Code, errRec.Body.String())
	}

	// 4. Malformed logout body ({"all_devices":"true"}) returns 400 and does NOT revoke session.
	issued, err := svc.CreateSession(ctx, "user-1", mobileauth.PlatformIOS, "Phone")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	badLogoutRec, badLogoutBody := doJSON(t, app, http.MethodPost, "/api/mobile/auth/logout", map[string]any{
		"all_devices": "true",
	}, map[string]string{"Authorization": "Bearer " + issued.Token})
	if badLogoutRec.Code != http.StatusBadRequest || badLogoutBody["error"] != "invalid_request" {
		t.Fatalf("malformed logout: status=%d body=%v", badLogoutRec.Code, badLogoutBody)
	}
	// Session must still be valid!
	stillValid, err := svc.ResolveSession(ctx, issued.Token)
	if err != nil || stillValid == nil {
		t.Fatalf("session was revoked despite malformed logout body: sess=%v err=%v", stillValid, err)
	}

	// 5. Replacing a session ID with a new token hash must invalidate the old token hash.
	store := mobileauth.NewMemoryStore()
	oldTok := "zts_mob_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	newTok := "zts_mob_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := store.SaveSession(ctx, &mobileauth.Session{
		ID: "s-rot", TokenHash: mobileauth.HashToken(oldTok), UserID: "u1", Platform: mobileauth.PlatformIOS,
		CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveSession old: %v", err)
	}
	if err := store.SaveSession(ctx, &mobileauth.Session{
		ID: "s-rot", TokenHash: mobileauth.HashToken(newTok), UserID: "u1", Platform: mobileauth.PlatformIOS,
		CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveSession new: %v", err)
	}
	if _, err := store.FindSessionByHash(ctx, mobileauth.HashToken(oldTok)); !errors.Is(err, mobileauth.ErrNotFound) {
		t.Fatalf("old token hash remained valid after replacement: err=%v", err)
	}
	if s, err := store.FindSessionByHash(ctx, mobileauth.HashToken(newTok)); err != nil || s.ID != "s-rot" {
		t.Fatalf("new token hash lookup failed: s=%+v err=%v", s, err)
	}

	// 6. Idle-expired ResolveSession snapshot must NOT unconditionally delete a session from store.
	idleSvc := mobileauth.New(func(cfg *mobileauth.Config) {
		cfg.Now = clock
		cfg.SessionTTL = 10 * time.Minute
		cfg.SessionMaxLifetime = time.Hour
		cfg.RenewAfter = time.Minute
		cfg.Store = store
	})
	sessIssued, err := idleSvc.CreateSession(ctx, "u-idle", mobileauth.PlatformIOS, "iPhone")
	if err != nil {
		t.Fatalf("CreateSession idle: %v", err)
	}
	setClock(now.Add(11 * time.Minute)) // past idle TTL (10m), before max lifetime (1h)
	if res, err := idleSvc.ResolveSession(ctx, sessIssued.Token); err != nil || res != nil {
		t.Fatalf("expected nil for idle-expired session, got (%+v, %v)", res, err)
	}
	// Record should still exist in store (avoiding race against concurrent renewal) until PruneExpired runs.
	if _, err := store.FindSessionByHash(ctx, mobileauth.HashToken(sessIssued.Token)); err != nil {
		t.Fatalf("idle expiry should not unconditionally delete session on stale read: %v", err)
	}

	// 7. Opportunistic expiration pruning prevents unbounded MemoryStore growth.
	for i := range 300 {
		tIssue := now.Add(time.Duration(i) * 10 * time.Minute)
		setClock(tIssue)
		if _, err := svc.IssueAuthCode(ctx, "user-prune", "com.example.app:/cb", challenge); err != nil {
			t.Fatalf("IssueAuthCode %d: %v", i, err)
		}
	}
	// After 300 issues spaced 10m apart (CodeTTL=5m), opportunistic sweep should have pruned earlier expired codes.
	remCodes, _, err := svc.PruneExpired(ctx)
	if err != nil {
		t.Fatalf("PruneExpired: %v", err)
	}
	if remCodes >= 256 {
		t.Fatalf("expected opportunistic sweep to bound expired codes, still had %d unpruned", remCodes)
	}
}
