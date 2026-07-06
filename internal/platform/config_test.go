package platform

import (
	"strings"
	"testing"
	"time"
)

// setRequiredEnv define las variables mínimas para que Load() no termine el proceso.
func setRequiredEnv(t *testing.T) {
	t.Helper()
	t.Setenv("DATABASE_URL", "postgres://u:p@localhost:5432/db")
	t.Setenv("REDIS_ADDR", "localhost:6379")
	t.Setenv("JWT_PRIVATE_KEY_PATH", "certs/private.pem")
	t.Setenv("JWT_PUBLIC_KEY_PATH", "certs/public.pem")
}

func TestLoadPoolDefaults(t *testing.T) {
	setRequiredEnv(t)

	cfg := Load()

	if cfg.DBPoolMaxConns != 20 {
		t.Errorf("DBPoolMaxConns = %d, esperaba 20", cfg.DBPoolMaxConns)
	}
	if cfg.DBPoolMinConns != 2 {
		t.Errorf("DBPoolMinConns = %d, esperaba 2", cfg.DBPoolMinConns)
	}
	if cfg.DBPoolMaxConnLifetime != 30*time.Minute {
		t.Errorf("DBPoolMaxConnLifetime = %s, esperaba 30m", cfg.DBPoolMaxConnLifetime)
	}
	if cfg.DBPoolMaxConnIdleTime != 5*time.Minute {
		t.Errorf("DBPoolMaxConnIdleTime = %s, esperaba 5m", cfg.DBPoolMaxConnIdleTime)
	}
}

func TestLoadPoolFromEnv(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("DB_POOL_MAX_CONNS", "50")
	t.Setenv("DB_POOL_MIN_CONNS", "5")
	t.Setenv("DB_POOL_MAX_CONN_LIFETIME", "1h")
	t.Setenv("DB_POOL_MAX_CONN_IDLE_TIME", "90s")

	cfg := Load()

	if cfg.DBPoolMaxConns != 50 {
		t.Errorf("DBPoolMaxConns = %d, esperaba 50", cfg.DBPoolMaxConns)
	}
	if cfg.DBPoolMinConns != 5 {
		t.Errorf("DBPoolMinConns = %d, esperaba 5", cfg.DBPoolMinConns)
	}
	if cfg.DBPoolMaxConnLifetime != time.Hour {
		t.Errorf("DBPoolMaxConnLifetime = %s, esperaba 1h", cfg.DBPoolMaxConnLifetime)
	}
	if cfg.DBPoolMaxConnIdleTime != 90*time.Second {
		t.Errorf("DBPoolMaxConnIdleTime = %s, esperaba 90s", cfg.DBPoolMaxConnIdleTime)
	}
}

func TestEnvDurationInvalidUsesDefault(t *testing.T) {
	t.Setenv("TEST_DURATION", "no-es-duracion")
	if got := envDuration("TEST_DURATION", 10*time.Minute); got != 10*time.Minute {
		t.Errorf("envDuration = %s, esperaba el default 10m", got)
	}
}

func TestResolveTempPasswordModeFailClosed(t *testing.T) {
	cases := map[string]string{
		"":           "SECURE_RANDOM",
		"DEV_FIXED":  "DEV_FIXED",
		"dev_fixed":  "SECURE_RANDOM", // valor no reconocido → fail-closed
		"CUALQUIERA": "SECURE_RANDOM",
	}
	for value, want := range cases {
		t.Setenv("AUTH_TEMP_PASSWORD_MODE", value)
		if got := resolveTempPasswordMode(); got != want {
			t.Errorf("AUTH_TEMP_PASSWORD_MODE=%q → %s, esperaba %s", value, got, want)
		}
	}
}

func TestSanitizeURLRedactsPassword(t *testing.T) {
	got := sanitizeURL("postgres://auth_user:super_secreto@localhost:5432/auth_db")
	if got == "" || got == "***" {
		t.Fatalf("sanitizeURL devolvió %q, esperaba URL redactada", got)
	}
	if strings.Contains(got, "super_secreto") {
		t.Errorf("sanitizeURL filtró la contraseña: %s", got)
	}
	if !strings.Contains(got, "auth_user") || !strings.Contains(got, "localhost:5432") {
		t.Errorf("sanitizeURL perdió información útil: %s", got)
	}
}
