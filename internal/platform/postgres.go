package platform

import (
	"context"
	"log/slog"
	"net/url"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// NewPostgres crea un pool de conexiones a PostgreSQL con los límites definidos
// en la configuración y verifica la conectividad.
// Termina el proceso si no puede conectarse (fail-closed al arranque).
func NewPostgres(cfg Config) *pgxpool.Pool {
	poolCfg, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		slog.Error("DATABASE_URL inválida", "error", err)
		os.Exit(1)
	}

	poolCfg.MaxConns = cfg.DBPoolMaxConns
	poolCfg.MinConns = cfg.DBPoolMinConns
	poolCfg.MaxConnLifetime = cfg.DBPoolMaxConnLifetime
	// Jitter para que las conexiones no expiren todas al mismo tiempo
	// (evita reconexiones en avalancha contra Postgres).
	poolCfg.MaxConnLifetimeJitter = time.Minute
	poolCfg.MaxConnIdleTime = cfg.DBPoolMaxConnIdleTime
	poolCfg.HealthCheckPeriod = time.Minute
	poolCfg.ConnConfig.ConnectTimeout = 5 * time.Second

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		slog.Error("no se pudo crear el pool de PostgreSQL", "error", err)
		os.Exit(1)
	}

	if err := pool.Ping(ctx); err != nil {
		slog.Error("PostgreSQL no responde al ping", "error", err)
		os.Exit(1)
	}

	slog.Info("PostgreSQL conectado",
		"url", sanitizeURL(cfg.DatabaseURL),
		"max_conns", poolCfg.MaxConns,
		"min_conns", poolCfg.MinConns,
		"max_conn_lifetime", poolCfg.MaxConnLifetime.String(),
		"max_conn_idle_time", poolCfg.MaxConnIdleTime.String(),
	)
	return pool
}

// sanitizeURL oculta la contraseña de la URL para el logging.
func sanitizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "***"
	}
	return u.Redacted()
}
