package platform

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/redis/go-redis/v9"
)

// NewRedis crea un cliente Redis y verifica la conectividad con PING.
// Termina el proceso si no puede conectarse (fail-closed al arranque).
func NewRedis(cfg Config) *redis.Client {
	rdb := redis.NewClient(&redis.Options{
		Addr:     cfg.RedisAddr,
		Password: cfg.RedisPassword,
		DB:       cfg.RedisDB,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := rdb.Ping(ctx).Err(); err != nil {
		slog.Error("Redis no responde al ping", "addr", cfg.RedisAddr, "error", err)
		os.Exit(1)
	}

	slog.Info("Redis conectado", "addr", cfg.RedisAddr)
	return rdb
}

// RedisKey es un helper para construir claves Redis con prefijos consistentes.
type RedisKey struct{}

func (RedisKey) UserInvalidated(userID string) string {
	return fmt.Sprintf("user_invalidated:%s", userID)
}

func (RedisKey) RateLimitLogin(ipHash string) string {
	return fmt.Sprintf("rate_limit:login:%s", ipHash)
}

func (RedisKey) LoginFailUser(userID string) string {
	return fmt.Sprintf("login_fail:user:%s", userID)
}

func (RedisKey) LoginFailIP(ipHash string) string {
	return fmt.Sprintf("login_fail:ip:%s", ipHash)
}

func (RedisKey) LockUser(userID string) string {
	return fmt.Sprintf("lock:user:%s", userID)
}

// Keys es la instancia global de RedisKey para usar en los servicios.
var Keys = RedisKey{}
