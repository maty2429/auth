package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type migration struct {
	version  int64
	name     string
	upPath   string
	downPath string
}

func main() {
	direction := flag.String("direction", "up", "up, down, status or baseline")
	directory := flag.String("path", "./migrations", "migration directory")
	flag.Parse()

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		fatal("DATABASE_URL no está definido")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, err := openPool(ctx, databaseURL)
	if err != nil {
		fatal("conectar a PostgreSQL: %v", err)
	}
	defer pool.Close()
	if err := ensureHistory(ctx, pool); err != nil {
		fatal("crear historial de migraciones: %v", err)
	}
	migrations, err := discoverMigrations(*directory)
	if err != nil {
		fatal("leer migraciones: %v", err)
	}

	switch *direction {
	case "up":
		err = migrateUp(ctx, pool, migrations)
	case "down":
		err = migrateDown(ctx, pool, migrations)
	case "status":
		err = printStatus(ctx, pool, migrations)
	case "baseline":
		if os.Getenv("APP_ENV") == "production" {
			fatal("baseline está prohibido en producción")
		}
		err = baseline(ctx, pool, migrations)
	default:
		fatal("dirección desconocida %q", *direction)
	}
	if err != nil {
		fatal("migración %s: %v", *direction, err)
	}
}

func openPool(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, err
	}
	config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, err
	}
	var pingErr error
	for attempt := 0; attempt < 30; attempt++ {
		if pingErr = pool.Ping(ctx); pingErr == nil {
			return pool, nil
		}
		select {
		case <-ctx.Done():
			pool.Close()
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	pool.Close()
	return nil, pingErr
}

func ensureHistory(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
        version BIGINT PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )`)
	return err
}

func discoverMigrations(directory string) ([]migration, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	byVersion := make(map[int64]*migration)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		direction := ""
		switch {
		case strings.HasSuffix(name, ".up.sql"):
			direction = "up"
		case strings.HasSuffix(name, ".down.sql"):
			direction = "down"
		default:
			continue
		}
		prefix, _, ok := strings.Cut(name, "_")
		if !ok {
			return nil, fmt.Errorf("nombre inválido %q", name)
		}
		version, err := strconv.ParseInt(prefix, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("versión inválida en %q", name)
		}
		item := byVersion[version]
		if item == nil {
			item = &migration{version: version, name: strings.TrimSuffix(strings.TrimSuffix(name, ".up.sql"), ".down.sql")}
			byVersion[version] = item
		}
		if direction == "up" {
			item.upPath = filepath.Join(directory, name)
		} else {
			item.downPath = filepath.Join(directory, name)
		}
	}
	result := make([]migration, 0, len(byVersion))
	for _, item := range byVersion {
		if item.upPath == "" {
			return nil, fmt.Errorf("migración %d no tiene archivo up", item.version)
		}
		result = append(result, *item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].version < result[j].version })
	return result, nil
}

func migrateUp(ctx context.Context, pool *pgxpool.Pool, migrations []migration) error {
	applied, err := appliedVersions(ctx, pool)
	if err != nil {
		return err
	}
	if len(applied) == 0 {
		var existingSchema bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass('public.users') IS NOT NULL`).Scan(&existingSchema); err != nil {
			return err
		}
		if existingSchema {
			return errors.New("el esquema ya existe sin historial; ejecuta `make migrate-baseline` una sola vez")
		}
	}
	appliedCount := 0
	for _, item := range migrations {
		if applied[item.version] {
			continue
		}
		sql, err := os.ReadFile(item.upPath)
		if err != nil {
			return err
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, string(sql)); err == nil {
			_, err = tx.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, item.version, item.name)
		}
		if err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("%04d %s: %w", item.version, item.name, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		fmt.Printf("✓ aplicada %04d %s\n", item.version, item.name)
		appliedCount++
	}
	if appliedCount == 0 {
		fmt.Println("✓ base de datos al día")
	}
	return nil
}

func migrateDown(ctx context.Context, pool *pgxpool.Pool, migrations []migration) error {
	applied, err := appliedVersions(ctx, pool)
	if err != nil {
		return err
	}
	for i := len(migrations) - 1; i >= 0; i-- {
		item := migrations[i]
		if !applied[item.version] {
			continue
		}
		if item.downPath == "" {
			return fmt.Errorf("migración %d no tiene archivo down", item.version)
		}
		sql, err := os.ReadFile(item.downPath)
		if err != nil {
			return err
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, string(sql)); err == nil {
			_, err = tx.Exec(ctx, `DELETE FROM schema_migrations WHERE version=$1`, item.version)
		}
		if err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("%04d %s: %w", item.version, item.name, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		fmt.Printf("✓ revertida %04d %s\n", item.version, item.name)
		return nil
	}
	fmt.Println("✓ no hay migraciones para revertir")
	return nil
}

func baseline(ctx context.Context, pool *pgxpool.Pool, migrations []migration) error {
	var existingSchema bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('public.users') IS NOT NULL`).Scan(&existingSchema); err != nil {
		return err
	}
	if !existingSchema {
		return errors.New("no existe un esquema que adoptar; ejecuta `make migrate-up`")
	}
	for _, item := range migrations {
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1,$2) ON CONFLICT (version) DO NOTHING`, item.version, item.name); err != nil {
			return err
		}
		fmt.Printf("✓ baseline %04d %s\n", item.version, item.name)
	}
	return nil
}

func printStatus(ctx context.Context, pool *pgxpool.Pool, migrations []migration) error {
	applied, err := appliedVersions(ctx, pool)
	if err != nil {
		return err
	}
	for _, item := range migrations {
		mark := "pendiente"
		if applied[item.version] {
			mark = "aplicada"
		}
		fmt.Printf("%-10s %04d %s\n", mark, item.version, item.name)
	}
	return nil
}

func appliedVersions(ctx context.Context, pool *pgxpool.Pool) (map[int64]bool, error) {
	rows, err := pool.Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[int64]bool)
	for rows.Next() {
		var version int64
		if err := rows.Scan(&version); err != nil {
			return nil, err
		}
		result[version] = true
	}
	return result, rows.Err()
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "✗ "+format+"\n", args...)
	os.Exit(1)
}
