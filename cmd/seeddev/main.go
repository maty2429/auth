package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"auth-service/internal/service"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	if os.Getenv("APP_ENV") == "production" {
		fatal("seed-dev está prohibido en producción")
	}
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		fatal("DATABASE_URL no está definido")
	}
	email := envOr("DEV_SEED_EMAIL", "admin@demo.local")
	password := envOr("DEV_SEED_PASSWORD", "Admin1234!")
	farmaciaSecret := envOr("DEV_FARMACIA_CLIENT_SECRET", "farmacia-dev-secret-change-me")
	bodegaSecret := envOr("DEV_BODEGA_CLIENT_SECRET", "bodega-dev-secret-change-me")
	adminSecret := envOr("DEV_ADMIN_CLIENT_SECRET", "admin-dev-secret-change-me")
	name := envOr("DEV_SEED_NAME", "Administrador Demo")
	if len(password) < 8 {
		fatal("DEV_SEED_PASSWORD debe tener al menos 8 caracteres")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		fatal("DATABASE_URL inválido: %v", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		fatal("conectar a PostgreSQL: %v", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		fatal("PostgreSQL no disponible: %v", err)
	}

	passwordHash, err := service.HashPassword(password)
	if err != nil {
		fatal("hashear password: %v", err)
	}
	clientHashes := make(map[string]string)
	for id, secret := range map[string]string{"farmacia_web": farmaciaSecret, "bodega_web": bodegaSecret, "admin_web": adminSecret} {
		clientHashes[id], err = service.HashPassword(secret)
		if err != nil {
			fatal("hashear secreto %s: %v", id, err)
		}
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		fatal("iniciar transacción: %v", err)
	}
	defer tx.Rollback(ctx)

	var userID string
	err = tx.QueryRow(ctx, `
        INSERT INTO users (email, name, rut, phone, status)
        VALUES ($1, $2, '11111111-1', '+56911111111', 'ACTIVE')
        ON CONFLICT (email) DO UPDATE SET
            name=EXCLUDED.name, rut=EXCLUDED.rut, phone=EXCLUDED.phone,
            status='ACTIVE', updated_at=now()
        RETURNING id::text`, strings.ToLower(strings.TrimSpace(email)), name).Scan(&userID)
	if err != nil {
		fatal("crear usuario: %v", err)
	}

	_, err = tx.Exec(ctx, `
        INSERT INTO credentials (user_id, password_hash, password_algo, password_params, password_changed_at, must_change_password, temporary_password_expires_at)
        VALUES ($1::uuid, $2, 'argon2id', '{"m":65536,"t":3,"p":2}'::jsonb, now(), false, NULL)
        ON CONFLICT (user_id) DO UPDATE SET
            password_hash=EXCLUDED.password_hash, password_algo='argon2id',
            password_params=EXCLUDED.password_params, password_changed_at=now(),
            must_change_password=false, temporary_password_expires_at=NULL`, userID, passwordHash)
	if err != nil {
		fatal("crear credenciales: %v", err)
	}

	_, err = tx.Exec(ctx, `
        INSERT INTO user_security_state (user_id, failed_login_count, locked_until)
        VALUES ($1::uuid, 0, NULL)
        ON CONFLICT (user_id) DO UPDATE SET failed_login_count=0, locked_until=NULL, updated_at=now()`, userID)
	if err != nil {
		fatal("crear estado de seguridad: %v", err)
	}

	for _, projectID := range []int32{10, 20} {
		_, err = tx.Exec(ctx, `
            INSERT INTO user_project_roles (user_id, project_id, role_id, assigned_by)
            VALUES ($1::uuid, $2, 1, $1::uuid)
            ON CONFLICT (user_id, project_id) DO UPDATE SET
                role_id=1, status='ACTIVE', assigned_at=now(), assigned_by=EXCLUDED.assigned_by`, userID, projectID)
		if err != nil {
			fatal("asignar rol al proyecto %d: %v", projectID, err)
		}
	}
	if _, err = tx.Exec(ctx, `INSERT INTO user_global_roles(user_id,role_id,assigned_by) VALUES($1::uuid,1,$1::uuid) ON CONFLICT(user_id,role_id) DO UPDATE SET status='ACTIVE',assigned_at=now(),assigned_by=EXCLUDED.assigned_by`, userID); err != nil {
		fatal("asignar super_admin global: %v", err)
	}
	for id, hash := range clientHashes {
		if _, err = tx.Exec(ctx, `UPDATE clients SET client_secret_hash=$2 WHERE id=$1`, id, hash); err != nil {
			fatal("configurar secreto %s: %v", id, err)
		}
	}

	// A seed is a deterministic reset for local testing. Existing sessions are
	// removed so old refresh tokens cannot influence the next login test.
	if _, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1::uuid`, userID); err != nil {
		fatal("limpiar sesiones: %v", err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO auth_security_events (event_type, user_id, actor_id, metadata) VALUES ('DEV_USER_SEEDED', $1::uuid, $1::uuid, '{"source":"make seed-dev"}'::jsonb)`, userID); err != nil {
		fatal("registrar evento: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		fatal("confirmar seed: %v", err)
	}

	fmt.Println("✓ Usuario de desarrollo listo")
	fmt.Printf("  id:       %s\n", userID)
	fmt.Printf("  email:    %s\n", email)
	fmt.Printf("  password: %s\n", password)
	fmt.Println("  rol:      super_admin (Farmacia + Bodega)")
	fmt.Printf("  farmacia client_secret: %s\n", farmaciaSecret)
	fmt.Printf("  bodega client_secret:   %s\n", bodegaSecret)
	fmt.Printf("  admin client_secret:    %s\n", adminSecret)
	fmt.Println("  clientes: mobile_app, farmacia_web, bodega_web, admin_web")
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "✗ "+format+"\n", args...)
	os.Exit(1)
}
