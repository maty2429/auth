package platform

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// NewPostgres crea un pool de conexiones a PostgreSQL y verifica la conectividad.
// Termina el proceso si no puede conectarse (fail-closed al arranque).
func NewPostgres(cfg Config) *pgxpool.Pool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		slog.Error("no se pudo crear el pool de PostgreSQL", "error", err)
		os.Exit(1)
	}

	if err := pool.Ping(ctx); err != nil {
		slog.Error("PostgreSQL no responde al ping", "error", err)
		os.Exit(1)
	}

	slog.Info("PostgreSQL conectado", "url", sanitizeURL(cfg.DatabaseURL))
	return pool
}

// sanitizeURL oculta la contraseña de la URL para el logging.
func sanitizeURL(url string) string {
	// Ocultar credenciales de forma simple para logs.
	// En producción se podría usar net/url para parsear correctamente.
	if len(url) > 40 {
		return url[:20] + "***"
	}
	return "***"
}
