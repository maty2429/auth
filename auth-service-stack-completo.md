# Auth Service — Stack Técnico Completo

Complemento del diseño funcional (`auth-service-diseno-final.md`) y del schema (`auth-service-schema.sql`).

---

## 1. Stack (resumen ejecutivo)

| Capa | Elección | Notas |
|---|---|---|
| Lenguaje | **Go 1.26+** | El mux nativo con métodos y path params requiere 1.22+; `go.mod` fija 1.26.4 |
| HTTP | **net/http** (stdlib) | `mux.HandleFunc("POST /auth/login", ...)`, `r.PathValue("id")`. Sin chi, sin gin. |
| Base de datos | **PostgreSQL 14+** | Fuente de verdad persistente |
| Driver DB | **pgx v5** + **pgxpool** | Sin database/sql, sin sqlx |
| Queries | **sqlc** (`sql_package: pgx/v5`) | Herramienta de build, cero dependencia en runtime |
| Cache/temporal | **Redis** vía `github.com/redis/go-redis/v9` | Rate limit, locks, `user_invalidated:{user_id}` |
| JWT | `github.com/golang-jwt/jwt/v5` | RS256, `kid` en header |
| Hashing | `golang.org/x/crypto/argon2` | Argon2id |
| Logging | **log/slog** (stdlib) | Estructurado, JSON en producción |
| Config | `os.Getenv` + `mustEnv()` | Panic al arrancar si falta algo crítico (fail-closed) |
| Migraciones | Archivos SQL numerados + golang-migrate (o embed propio) | sqlc lee el schema desde aquí |
| Shutdown | `signal.NotifyContext` + `server.Shutdown` | Graceful, requests en vuelo terminan |

**Dependencias externas en runtime: 4** (pgx, golang-jwt, go-redis, x/crypto).
sqlc y golang-migrate son herramientas de desarrollo/deploy, no viven en el binario.

---

## 2. Base de datos

### Tablas (schema completo en `auth-service-schema.sql`)

| Tabla | Propósito | Claves de diseño |
|---|---|---|
| `users` | Identidad y estado | UUID pk, email `citext` unique, status con CHECK |
| `credentials` | Password (1:1 con users) | Argon2id, params en JSONB, `must_change_password` |
| `projects` | Catálogo de proyectos | IDs manuales (10=farmacia, 20=bodega), sin serial |
| `roles` | Catálogo **global** de roles | SMALLINT pk; 1-99 globales, 100+ específicos futuros |
| `user_project_roles` | Usuario↔proyecto↔rol | **PK (user_id, project_id)** = un rol por proyecto |
| `clients` | Apps consumidoras | `allowed_redirect_uris` para web |
| `sessions` | Sesión por login | Índice parcial `WHERE revoked_at IS NULL` |
| `refresh_tokens` | Tokens opacos hasheados | `family_id` (revocación en cadena), `rotated_at` (grace period) |
| `service_accounts` | Identidad de microservicios | `allowed_services`, `allowed_actions` |
| `user_security_state` | Estado reciente in-place | Sin historial, solo último estado |
| `auth_security_events` | Historial de eventos importantes | JSONB metadata, índices por user y por tipo |
| `password_recovery_tokens` | Recovery de un solo uso | Hasheado, `used_at`, 15-30 min |
| `signing_keys` | Metadata claves RSA / JWKS | Solo la pública; la privada en Vault/KMS |

### Redis (claves)

```
user_invalidated:{user_id}      TTL 15 min — revocación inmediata
rate_limit:login:{ip_hash}
login_fail:user:{user_id}
login_fail:ip:{ip_hash}
lock:user:{user_id}
challenges de login / cambio de password
```

Regla: Postgres = verdad persistente. Redis = rápido y temporal. Sin blacklist por `jti`.

---

## 3. sqlc — configuración

`sqlc.yaml`:

```yaml
version: "2"
sql:
  - engine: "postgresql"
    schema: "migrations/"
    queries: "queries/"
    gen:
      go:
        package: "db"
        out: "internal/db"
        sql_package: "pgx/v5"
        emit_pointers_for_null_types: true
```

Estructura de queries por dominio:

```
queries/
  users.sql          -- GetUserByEmail, CreateUser, UpdateUserStatus...
  sessions.sql       -- CreateSession, RevokeSession, RevokeAllUserSessions...
  refresh_tokens.sql -- CreateRefreshToken, GetByHash, RotateRefreshToken, RevokeFamily...
  roles.sql          -- AssignRole, RemoveRole, GetUserProjectRoles...
  events.sql         -- InsertSecurityEvent, ListSecurityEvents...
  service_accounts.sql
  recovery.sql
```

Ejemplo:

```sql
-- name: GetUserByEmail :one
SELECT u.id, u.email, u.name, u.status,
       c.password_hash, c.must_change_password, c.temporary_password_expires_at
FROM users u
JOIN credentials c ON c.user_id = u.id
WHERE u.email = $1;

-- name: RevokeRefreshFamily :exec
UPDATE refresh_tokens
SET status = 'REVOKED', revoked_at = now()
WHERE family_id = $1 AND status != 'REVOKED';
```

Queries dinámicas (ej. `GET /admin/users` con filtros): parámetros nullables dentro de sqlc:

```sql
-- name: ListUsers :many
SELECT * FROM users
WHERE ($1::text IS NULL OR status = $1)
  AND ($2::text IS NULL OR name ILIKE '%' || $2 || '%')
ORDER BY created_at DESC
LIMIT $3 OFFSET $4;
```

Si algún filtro se vuelve muy dinámico: esa query puntual se escribe a mano con pgx. 95% sqlc, 5% artesanal está bien.

CI: `sqlc generate` en Makefile/`go:generate` + check de que el código generado está al día (regenerar y `git diff --exit-code`).

---

## 4. Estructura del proyecto

```
auth-service/
├── cmd/
│   └── authservice/
│       └── main.go            # wiring: config → pool → redis → queries → services → handlers → mux
├── internal/
│   ├── domain/                # structs puros + errores sentinela (sin deps de HTTP ni SQL)
│   │   ├── user.go
│   │   ├── token.go
│   │   └── errors.go          # ErrInvalidCredentials, ErrAccountLocked, ErrTokenReused...
│   ├── db/                    # ← GENERADO por sqlc, no se edita a mano
│   ├── service/               # lógica de negocio
│   │   ├── login.go
│   │   ├── token.go           # emisión JWT, rotación refresh, grace period, detección reuso
│   │   ├── password.go        # cambio, recovery, temporal
│   │   ├── admin.go           # usuarios, roles (con invalidación inmediata)
│   │   └── serviceaccount.go
│   ├── handler/               # HTTP puro: parse → service → respuesta
│   │   ├── auth.go
│   │   ├── admin.go
│   │   └── respond.go         # helpers JSON + mapeo error→status
│   ├── middleware/
│   │   ├── auth.go            # valida JWT + GET user_invalidated:{sub} + claims al context
│   │   ├── ratelimit.go
│   │   ├── logging.go
│   │   └── recover.go
│   └── platform/
│       ├── config.go          # mustEnv(), fail-closed del modo dev
│       ├── postgres.go        # pgxpool
│       ├── redis.go
│       ├── keys.go            # carga clave privada (Vault/KMS), arma JWKS
│       └── mailer.go          # correo transaccional
├── migrations/                # 0001_init.sql, 0002_..., leídas por sqlc y golang-migrate
├── queries/                   # .sql fuente de sqlc
├── sqlc.yaml
├── Makefile                   # generate, migrate, test, run
└── go.mod
```

Regla de dependencias (una sola dirección):

```
handler → service → db (sqlc) / redis
handler → domain          service → domain
NUNCA: domain → nada      NUNCA: db → service      NUNCA: service → handler
```

---

## 5. Patrones de diseño aplicados

### DI por constructor (sin framework)

`main.go` construye todo a mano, se lee de arriba a abajo:

```go
pool    := platform.NewPostgres(cfg)
rdb     := platform.NewRedis(cfg)
queries := db.New(pool)
keys    := platform.LoadKeys(cfg)

tokenSvc := service.NewTokenService(queries, rdb, keys)
loginSvc := service.NewLoginService(queries, rdb, tokenSvc)
adminSvc := service.NewAdminService(pool, queries, rdb, mailer)

mux := handler.NewRouter(loginSvc, adminSvc, tokenSvc, middlewares...)
```

Sin wire, sin fx. Explícito es idiomático en Go.

### Interfaces definidas donde se consumen

El service declara la interfaz mínima que necesita; el `*db.Queries` generado la satisface solo:

```go
// en service/login.go
type loginStore interface {
    GetUserByEmail(ctx context.Context, email string) (db.GetUserByEmailRow, error)
    CreateSession(ctx context.Context, arg db.CreateSessionParams) (db.Session, error)
}
```

Tests con mocks triviales, sin librería de mocking.

### Transacciones en el service, Redis post-commit

Flujo "quitar rol" (el caso crítico):

```go
tx, err := s.pool.Begin(ctx)
defer tx.Rollback(ctx)
qtx := s.queries.WithTx(tx)

qtx.RemoveUserRole(ctx, ...)          // 1. quitar rol
qtx.RevokeAllUserSessions(ctx, ...)   // 2. revocar sesiones
qtx.RevokeUserRefreshTokens(ctx, ...) // 3. revocar refresh tokens
qtx.InsertSecurityEvent(ctx, ...)     // 4. evento ROLE_REMOVED

if err := tx.Commit(ctx); err != nil { return err }

// 5. SOLO después del commit → invalidación inmediata
s.rdb.Set(ctx, "user_invalidated:"+userID, now, 15*time.Minute)
```

Si Redis falla: reintento + log crítico. Nunca al revés (Redis antes del commit dejaría al usuario fuera con roles intactos si la tx falla).

### Middleware como cadena

```go
type Middleware func(http.Handler) http.Handler

func Chain(h http.Handler, mws ...Middleware) http.Handler {
    for i := len(mws) - 1; i >= 0; i-- { h = mws[i](h) }
    return h
}
// orden: recover → logging → ratelimit → auth
```

El middleware de auth: valida firma/exp/aud localmente → `GET user_invalidated:{sub}` (un solo lookup) → claims al `context.Context`.

### Errores sentinela del dominio

```go
// domain/errors.go
var (
    ErrInvalidCredentials = errors.New("invalid credentials")
    ErrAccountLocked      = errors.New("account locked")
    ErrPasswordChangeRequired = errors.New("password change required")
    ErrTokenReused        = errors.New("refresh token reuse detected")
    ErrAccessDenied       = errors.New("access denied")
)
```

El handler mapea con `errors.Is` a status + **mensaje genérico** ("usuario o contraseña incorrectos" siempre igual — nunca se filtra cuál falló ni si la cuenta existe).

### Fail-closed en config

```go
mode := os.Getenv("AUTH_TEMP_PASSWORD_MODE")
if cfg.Env == "production" && mode == "DEV_FIXED" {
    log.Fatal("DEV_FIXED prohibido en producción")   // no arranca
}
if mode != "DEV_FIXED" {
    mode = "SECURE_RANDOM"   // cualquier valor raro/ausente → modo seguro
}
```

---

## 6. Orden de implementación recomendado

1. **Infra base**: config fail-closed, pgxpool, redis, migración 0001 (el schema), sqlc configurado.
2. **Vertical de login completo**: handler → service → queries → emisión JWT + refresh. Ejercita todas las capas; valida la arquitectura antes de replicar.
3. **Refresh con rotación**: grace period, detección de reuso, revocación de familia.
4. **Middleware de auth** + invalidación por usuario (`user_invalidated`).
5. **Admin**: crear usuario + contraseña temporal + correo; quitar rol (el flujo transaccional crítico).
6. **Recovery de contraseña**.
7. **Service accounts** + `POST /auth/service-token`.
8. **Rate limiting** y bloqueo por intentos fallidos.
9. **JWKS endpoint** + rotación de claves.

---

## 7. Referencia rápida de decisiones

| Tema | Decisión |
|---|---|
| Router | net/http mux nativo (Go 1.22+) |
| Acceso a datos | sqlc generando código pgx v5 — SQL puro, tipado, validado contra schema |
| Repository | El código generado *es* el repo; interfaces delgadas en el service para testear |
| Transacciones | En el service con `WithTx`; Redis siempre post-commit |
| DI | Constructores a mano en main.go |
| Logging | slog, JSON en producción |
| Deps runtime | pgx, golang-jwt, go-redis, x/crypto — nada más |
| Queries dinámicas | Parámetros nullables en sqlc; pgx a mano solo si se complica |
