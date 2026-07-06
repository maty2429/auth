package middleware

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"auth-service/internal/domain"
	"auth-service/internal/platform"
	"auth-service/internal/service"

	"github.com/redis/go-redis/v9"
)

// ─────────────────────────────────────────────
// Helpers de test
// ─────────────────────────────────────────────

func generateTestKeys(t *testing.T) *platform.RSAKeys {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generar clave RSA: %v", err)
	}
	return &platform.RSAKeys{
		PrivateKey: priv,
		PublicKey:  &priv.PublicKey,
		KID:        "test-key",
	}
}

func newTestTokenSvc(t *testing.T) *service.TokenService {
	t.Helper()
	return service.NewTokenService(generateTestKeys(t), 900)
}

// newTestRedis conecta a Redis local (DB=2 para tests de middleware).
func newTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{
		Addr:     "localhost:6379",
		Password: "redis_password_dev",
		DB:       2,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Skip("Redis no disponible para middleware tests")
	}
	t.Cleanup(func() {
		_ = rdb.FlushDB(context.Background())
		rdb.Close()
	})
	return rdb
}

// issueToken emite un JWT válido para los tests.
func issueToken(t *testing.T, tokenSvc *service.TokenService, userID, clientID string) string {
	t.Helper()
	tok, err := tokenSvc.IssueAccessToken(context.Background(), service.AccessTokenParams{
		UserID:    userID,
		SessionID: "sess-123",
		ClientID:  clientID,
	})
	if err != nil {
		t.Fatalf("emitir token: %v", err)
	}
	return tok
}

// nextHandler es un handler simple que verifica que los claims llegaron en el context.
func nextHandler(t *testing.T, gotClaims **domain.AccessTokenClaims) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*gotClaims = ClaimsFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})
}

// ─────────────────────────────────────────────
// Tests del middleware Auth
// ─────────────────────────────────────────────

func TestAuth_ValidToken_PassesThrough(t *testing.T) {
	tokenSvc := newTestTokenSvc(t)
	rdb := newTestRedis(t)

	tok := issueToken(t, tokenSvc, "user-123", "mobile_app")

	var gotClaims *domain.AccessTokenClaims
	handler := Chain(nextHandler(t, &gotClaims), Auth(tokenSvc, rdb))

	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("esperaba 200, got %d", w.Code)
	}
	if gotClaims == nil {
		t.Fatal("claims no inyectados en el context")
	}
	if gotClaims.Subject != "user-123" {
		t.Errorf("Subject incorrecto: %s", gotClaims.Subject)
	}
}

func TestAuth_MissingToken_Returns401(t *testing.T) {
	tokenSvc := newTestTokenSvc(t)
	rdb := newTestRedis(t)

	var gotClaims *domain.AccessTokenClaims
	handler := Chain(nextHandler(t, &gotClaims), Auth(tokenSvc, rdb))

	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("esperaba 401, got %d", w.Code)
	}
	if gotClaims != nil {
		t.Error("claims no debería estar en el context")
	}
}

func TestAuth_InvalidToken_Returns401(t *testing.T) {
	tokenSvc := newTestTokenSvc(t)
	rdb := newTestRedis(t)

	var gotClaims *domain.AccessTokenClaims
	handler := Chain(nextHandler(t, &gotClaims), Auth(tokenSvc, rdb))

	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	req.Header.Set("Authorization", "Bearer not.a.valid.jwt")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("esperaba 401, got %d", w.Code)
	}
}

func TestAuth_UserInvalidated_BeforeIat_Returns401(t *testing.T) {
	tokenSvc := newTestTokenSvc(t)
	rdb := newTestRedis(t)

	userID := "user-to-invalidate"
	tok := issueToken(t, tokenSvc, userID, "mobile_app")

	// Escribir user_invalidated con timestamp DESPUÉS de la emisión del token
	// (simulando que el token fue emitido ANTES del evento de invalidación)
	futureMs := strconv.FormatInt(time.Now().Add(1*time.Second).UnixMilli(), 10)
	_ = rdb.Set(context.Background(), platform.Keys.UserInvalidated(userID), futureMs, 15*time.Minute)

	var gotClaims *domain.AccessTokenClaims
	handler := Chain(nextHandler(t, &gotClaims), Auth(tokenSvc, rdb))

	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("esperaba 401 (token invalidado), got %d", w.Code)
	}
}

func TestAuth_UserInvalidated_AfterIat_PassesThrough(t *testing.T) {
	tokenSvc := newTestTokenSvc(t)
	rdb := newTestRedis(t)

	userID := "user-relogged"

	// Escribir user_invalidated con timestamp ANTES de la emisión del token
	// (simulando que el usuario ya volvió a loguear después del evento)
	pastMs := strconv.FormatInt(time.Now().Add(-1*time.Minute).UnixMilli(), 10)
	_ = rdb.Set(context.Background(), platform.Keys.UserInvalidated(userID), pastMs, 15*time.Minute)

	// Emitir el token DESPUÉS del evento (iat > invalidTimestamp)
	tok := issueToken(t, tokenSvc, userID, "mobile_app")

	var gotClaims *domain.AccessTokenClaims
	handler := Chain(nextHandler(t, &gotClaims), Auth(tokenSvc, rdb))

	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("esperaba 200 (token válido post-invalidación), got %d", w.Code)
	}
	if gotClaims == nil {
		t.Error("claims deben estar en el context")
	}
}

func TestAuth_LimitedToken_BlockedByRequireAuth(t *testing.T) {
	tokenSvc := newTestTokenSvc(t)
	rdb := newTestRedis(t)

	// Emitir token limitado (aud = "password-change")
	tok, err := tokenSvc.IssueLimitedToken(context.Background(), "user-pending", "sess-x")
	if err != nil {
		t.Fatalf("emitir token limitado: %v", err)
	}

	var gotClaims *domain.AccessTokenClaims
	handler := Chain(nextHandler(t, &gotClaims), RequireAuth(tokenSvc, rdb))

	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("esperaba 403 (token limitado rechazado), got %d", w.Code)
	}
}

// ─────────────────────────────────────────────
// Tests del middleware Logging y Recover
// ─────────────────────────────────────────────

func TestLogging_DoesNotBreakHandler(t *testing.T) {
	handler := Chain(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTeapot)
		}),
		Logging(),
	)

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusTeapot {
		t.Errorf("esperaba 418, got %d", w.Code)
	}
}

func TestRecover_CatchesPanic(t *testing.T) {
	handler := Chain(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic("error de prueba")
		}),
		Recover(),
	)

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("esperaba 500 tras panic, got %d", w.Code)
	}
}
