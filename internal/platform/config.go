// Package platform contiene la infraestructura técnica del servicio:
// configuración, conexiones a base de datos, Redis, claves RSA y correo.
package platform

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"
)

// Config agrupa toda la configuración del servicio leída desde variables de entorno.
// mustEnv() hace panic si falta una variable crítica (fail-closed).
type Config struct {
	// Entorno
	Env string // "development" | "production"

	// HTTP
	HTTPPort     string
	GRPCAddr     string
	AuthLoginURL string

	// gRPC transport. Production requires mutual TLS and validates the
	// gateway certificate against GRPCTLSClientSAN.
	GRPCTLSCertFile  string
	GRPCTLSKeyFile   string
	GRPCTLSCAFile    string
	GRPCTLSClientSAN string

	// PostgreSQL
	DatabaseURL string

	// PostgreSQL — pool de conexiones (pgxpool)
	DBPoolMaxConns        int32
	DBPoolMinConns        int32
	DBPoolMaxConnLifetime time.Duration
	DBPoolMaxConnIdleTime time.Duration

	// Redis
	RedisAddr     string
	RedisPassword string
	RedisDB       int

	// JWT / RSA
	JWTPrivateKeyPath  string
	JWTPublicKeyPath   string
	AccessTokenTTLSecs int

	// Modo contraseña temporal
	TempPasswordMode string // "SECURE_RANDOM" | "DEV_FIXED"

	// Correo
	MailerFrom string
	SMTPHost   string
	SMTPPort   int
	SMTPUser   string
	SMTPPass   string
}

// Load lee todas las variables de entorno y devuelve un Config.
// Llama a os.Exit(1) si alguna variable crítica falta o si la combinación
// APP_ENV=production + AUTH_TEMP_PASSWORD_MODE=DEV_FIXED se detecta (fail-closed).
func Load() Config {
	cfg := Config{
		Env:          envOrDefault("APP_ENV", "development"),
		HTTPPort:     envOrDefault("HTTP_PORT", "8081"),
		GRPCAddr:     envOrDefault("GRPC_ADDR", ":50051"),
		AuthLoginURL: envOrDefault("AUTH_LOGIN_URL", "http://localhost:3003/login"),

		DatabaseURL: mustEnv("DATABASE_URL"),

		DBPoolMaxConns:        int32(envInt("DB_POOL_MAX_CONNS", 20)),
		DBPoolMinConns:        int32(envInt("DB_POOL_MIN_CONNS", 2)),
		DBPoolMaxConnLifetime: envDuration("DB_POOL_MAX_CONN_LIFETIME", 30*time.Minute),
		DBPoolMaxConnIdleTime: envDuration("DB_POOL_MAX_CONN_IDLE_TIME", 5*time.Minute),

		RedisAddr:     mustEnv("REDIS_ADDR"),
		RedisPassword: os.Getenv("REDIS_PASSWORD"),
		RedisDB:       envInt("REDIS_DB", 0),

		JWTPrivateKeyPath:  mustEnv("JWT_PRIVATE_KEY_PATH"),
		JWTPublicKeyPath:   mustEnv("JWT_PUBLIC_KEY_PATH"),
		AccessTokenTTLSecs: envInt("ACCESS_TOKEN_TTL_SECONDS", 900),

		TempPasswordMode: resolveTempPasswordMode(),

		MailerFrom: envOrDefault("MAILER_FROM", "no-reply@localhost"),
		SMTPHost:   os.Getenv("SMTP_HOST"),
		SMTPPort:   envInt("SMTP_PORT", 587),
		SMTPUser:   os.Getenv("SMTP_USER"),
		SMTPPass:   os.Getenv("SMTP_PASS"),
	}

	if cfg.Env == "production" {
		cfg.GRPCTLSCertFile = mustEnv("GRPC_TLS_CERT_FILE")
		cfg.GRPCTLSKeyFile = mustEnv("GRPC_TLS_KEY_FILE")
		cfg.GRPCTLSCAFile = mustEnv("GRPC_TLS_CA_FILE")
		cfg.GRPCTLSClientSAN = mustEnv("GRPC_TLS_CLIENT_SAN")
	} else {
		cfg.GRPCTLSCertFile = os.Getenv("GRPC_TLS_CERT_FILE")
		cfg.GRPCTLSKeyFile = os.Getenv("GRPC_TLS_KEY_FILE")
		cfg.GRPCTLSCAFile = os.Getenv("GRPC_TLS_CA_FILE")
		cfg.GRPCTLSClientSAN = os.Getenv("GRPC_TLS_CLIENT_SAN")
	}

	// Fail-closed: no arrancar en producción con modo DEV_FIXED.
	if cfg.Env == "production" && cfg.TempPasswordMode == "DEV_FIXED" {
		slog.Error("fail-closed: AUTH_TEMP_PASSWORD_MODE=DEV_FIXED está prohibido en producción")
		os.Exit(1)
	}

	return cfg
}

// resolveTempPasswordMode implementa la lógica fail-closed del modo de contraseña temporal.
// Si el valor no existe, está vacío, o no es reconocido → SECURE_RANDOM.
func resolveTempPasswordMode() string {
	mode := os.Getenv("AUTH_TEMP_PASSWORD_MODE")
	if mode == "DEV_FIXED" {
		return "DEV_FIXED"
	}
	return "SECURE_RANDOM"
}

// mustEnv devuelve el valor de la variable de entorno o termina el proceso si está vacía.
func mustEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		slog.Error("variable de entorno requerida no definida", "key", key)
		os.Exit(1)
	}
	return v
}

// envOrDefault devuelve la variable de entorno o el valor por defecto si está vacía.
func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envDuration devuelve la variable de entorno como duración Go ("30m", "1h") o el valor por defecto.
func envDuration(key string, def time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		slog.Warn(fmt.Sprintf("variable %s no es una duración válida, usando %s", key, def))
		return def
	}
	return d
}

// envInt devuelve la variable de entorno como entero o el valor por defecto.
func envInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		slog.Warn(fmt.Sprintf("variable %s no es un entero válido, usando %d", key, def))
		return def
	}
	return n
}
