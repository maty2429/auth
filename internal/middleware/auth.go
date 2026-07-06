package middleware

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"auth-service/internal/domain"
	"auth-service/internal/platform"
	"auth-service/internal/service"

	"github.com/redis/go-redis/v9"
)

// ─────────────────────────────────────────────
// Context key para los claims
// ─────────────────────────────────────────────

// ctxKey es un tipo privado para evitar colisiones en el context.
type ctxKey string

const claimsKey ctxKey = "auth_claims"

type AuthOption func(*authConfig)

type authConfig struct {
	audiences []string
}

func WithAudience(audiences ...string) AuthOption {
	return func(cfg *authConfig) {
		cfg.audiences = append(cfg.audiences, audiences...)
	}
}

// ClaimsFromContext extrae los claims del context.
// Devuelve nil si el middleware no corrió o el token era inválido.
func ClaimsFromContext(ctx context.Context) *domain.AccessTokenClaims {
	v, _ := ctx.Value(claimsKey).(*domain.AccessTokenClaims)
	return v
}

// ─────────────────────────────────────────────
// Auth middleware
// ─────────────────────────────────────────────

// Auth devuelve un middleware que:
//  1. Extrae el JWT del header Authorization: Bearer <token>.
//  2. Valida firma RSA, expiración y audiencia localmente (sin red).
//  3. Hace un único GET a Redis: user_invalidated:{sub}.
//     - Si la clave existe y el iat del token < timestamp almacenado → 401.
//     - Si no existe (caso normal, ~99.9%) → pasa.
//  4. Inyecta los claims en el context para los handlers.
func Auth(tokenSvc *service.TokenService, rdb *redis.Client) Middleware {
	return AuthWithOptions(tokenSvc, rdb)
}

func AuthWithOptions(tokenSvc *service.TokenService, rdb *redis.Client, opts ...AuthOption) Middleware {
	rdbKeys := platform.Keys
	cfg := authConfig{}
	for _, opt := range opts {
		opt(&cfg)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 1. Extraer token del header
			tokenStr := bearerToken(r)
			if tokenStr == "" {
				respondAuthError(w, http.StatusUnauthorized, "MISSING_TOKEN", "token requerido")
				return
			}

			// 2. Validar JWT localmente (firma + exp + aud)
			claims, err := tokenSvc.VerifyAccessTokenForAudience(tokenStr, cfg.audiences...)
			if err != nil {
				respondAuthError(w, http.StatusUnauthorized, "TOKEN_INVALID", "token inválido o expirado")
				return
			}

			// 3. Consultar user_invalidated en Redis (un solo GET por request)
			invalidKey := rdbKeys.UserInvalidated(claims.Subject)
			val, redisErr := rdb.Get(r.Context(), invalidKey).Result()
			if redisErr == nil {
				// La clave existe → verificar si el token fue emitido antes del evento
				invalidTimestampMs, parseErr := strconv.ParseInt(val, 10, 64)
				if parseErr == nil {
					tokenIatMs := claims.IssuedAt.UnixMilli()
					if tokenIatMs < invalidTimestampMs {
						// Token emitido antes del evento de invalidación → rechazar
						respondAuthError(w, http.StatusUnauthorized, "TOKEN_INVALIDATED",
							"sesión inválida, inicia sesión nuevamente")
						return
					}
					// tokenIatMs >= invalidTimestampMs → token emitido DESPUÉS del evento → OK
				}
				// Si el parse falla, se ignora la clave (fail-open para no bloquear usuarios)
			}
			// Si Redis falla (redisErr != nil y != nil es redis.Nil), pasamos igualmente.
			// Preferimos disponibilidad sobre seguridad en fallas de Redis.
			// El TTL de los tokens (15 min) ya limita la ventana de riesgo.

			// 4. Inyectar claims en el context
			ctx := context.WithValue(r.Context(), claimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireAuth es igual a Auth pero además verifica que el token NO sea un token limitado
// (aud = "password-change"). Úsalo en rutas que requieren una sesión completa.
func RequireAuth(tokenSvc *service.TokenService, rdb *redis.Client) Middleware {
	return RequireAuthWithOptions(tokenSvc, rdb)
}

func RequireAuthWithOptions(tokenSvc *service.TokenService, rdb *redis.Client, opts ...AuthOption) Middleware {
	base := AuthWithOptions(tokenSvc, rdb, opts...)
	return func(next http.Handler) http.Handler {
		return base(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := ClaimsFromContext(r.Context())
			if claims == nil {
				respondAuthError(w, http.StatusUnauthorized, "MISSING_TOKEN", "token requerido")
				return
			}
			for _, aud := range claims.Audience {
				if aud == "password-change" {
					respondAuthError(w, http.StatusForbidden, "LIMITED_TOKEN",
						"este token solo permite cambiar la contraseña")
					return
				}
			}
			next.ServeHTTP(w, r)
		}))
	}
}

// ─────────────────────────────────────────────
// Helpers internos
// ─────────────────────────────────────────────

// bearerToken extrae el token del header Authorization: Bearer <token>.
func bearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if len(auth) < 8 || auth[:7] != "Bearer " {
		return ""
	}
	return auth[7:]
}

// respondAuthError escribe una respuesta JSON de error de autenticación.
func respondAuthError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + code + `","message":"` + message + `"}`))
}

// UserInvalidatedTTL es el TTL de la clave user_invalidated en Redis.
// Debe coincidir con la vida máxima del access token.
const UserInvalidatedTTL = 15 * time.Minute
