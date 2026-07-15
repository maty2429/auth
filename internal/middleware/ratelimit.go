package middleware

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// RateLimiter struct holds Redis connection and rate limit configs.
type RateLimiter struct {
	rdb *redis.Client
}

// NewRateLimiter creates a RateLimiter.
func NewRateLimiter(rdb *redis.Client) *RateLimiter {
	return &RateLimiter{rdb: rdb}
}

// LimitByIP returns a middleware that limits requests by the client's IP address.
func (rl *RateLimiter) LimitByIP(limit int, window time.Duration, prefix string) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := getClientIP(r)
			ipHash := hashString(ip)

			key := "rate_limit:" + prefix + ":ip:" + ipHash
			if rl.isLimitExceeded(r.Context(), key, limit, window) {
				respondAuthError(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "demasiadas solicitudes desde esta dirección IP, intenta más tarde")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// IsLimitExceeded LimitByParam returns a middleware that limits requests by a specific parameter extractor (e.g. email in request body or path value).
// Since reading request body drains it, for POST bodies we can handle it directly in the handlers,
// but for header/query/IP params we can do it in the middleware, or we can parse the JSON once.
// To keep handlers clean and request body readable, we can also perform rate limiting directly inside the HTTP Handlers for body-based fields (like email).
// Let's expose a simple helper to check rate limit in handlers directly!
func (rl *RateLimiter) IsLimitExceeded(r *http.Request, key string, limit int, window time.Duration) bool {
	return rl.isLimitExceeded(r.Context(), key, limit, window)
}

func (rl *RateLimiter) isLimitExceeded(ctx any, key string, limit int, window time.Duration) bool {
	// If Redis is nil or disconnected, fail-open to ensure service availability
	if rl.rdb == nil {
		return false
	}

	goCtx, ok := ctx.(interface {
		Deadline() (time.Time, bool)
		Done() <-chan struct{}
		Err() error
		Value(any) any
	})
	if !ok {
		return false
	}

	val, err := rl.rdb.Incr(goCtx, key).Result()
	if err != nil {
		// Redis error -> fail open
		return false
	}

	if val == 1 {
		rl.rdb.Expire(goCtx, key, window)
	}

	return val > int64(limit)
}

// getClientIP extracts client IP address, handling proxy headers.
func getClientIP(r *http.Request) string {
	remote := r.RemoteAddr
	host, _, err := net.SplitHostPort(remote)
	if err == nil {
		remote = host
	}
	remoteIP := net.ParseIP(remote)
	if remoteIP != nil && remoteIP.IsLoopback() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[0])
		}
		if xri := r.Header.Get("X-Real-IP"); xri != "" {
			return xri
		}
	}
	return remote
}

// hashString hashes strings (like IP) to protect privacy.
func hashString(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
