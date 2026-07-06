-- name: GetUserByID :one
SELECT id, email, name, rut, phone, status, created_at, updated_at
FROM users
WHERE id = $1;

-- name: GetUserByEmail :one
SELECT
    u.id, u.email, u.name, u.rut, u.phone, u.status, u.created_at, u.updated_at,
    c.password_hash, c.password_algo, c.password_params,
    c.password_changed_at, c.temporary_password_expires_at, c.must_change_password
FROM users u
JOIN credentials c ON c.user_id = u.id
WHERE u.email = $1;

-- name: CreateUser :one
INSERT INTO users (email, name, rut, phone, status)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: UpdateUserStatus :one
UPDATE users
SET status = $2, updated_at = now()
WHERE id = $1
RETURNING *;

-- name: UpdateUser :one
UPDATE users
SET name = $2,
    rut = $3,
    phone = $4,
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: ListUsers :many
SELECT id, email, name, rut, phone, status, created_at, updated_at
FROM users
WHERE (sqlc.narg('status')::text IS NULL OR status = sqlc.narg('status'))
  AND (sqlc.narg('name')::text IS NULL OR name ILIKE '%' || sqlc.narg('name') || '%')
ORDER BY created_at DESC
LIMIT sqlc.arg('limit') OFFSET sqlc.arg('offset');

-- name: CreateCredentials :exec
INSERT INTO credentials (user_id, password_hash, password_algo, password_params, must_change_password, temporary_password_expires_at)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: UpdateCredentials :exec
UPDATE credentials
SET password_hash = $2,
    password_algo = $3,
    password_params = $4,
    password_changed_at = now(),
    must_change_password = $5,
    temporary_password_expires_at = $6,
    updated_at = now()
WHERE user_id = $1;

-- name: GetCredentialsByUserID :one
SELECT *
FROM credentials
WHERE user_id = $1;

-- name: CreateUserSecurityState :exec
INSERT INTO user_security_state (user_id)
VALUES ($1)
ON CONFLICT (user_id) DO NOTHING;

-- name: GetUserSecurityState :one
SELECT *
FROM user_security_state
WHERE user_id = $1;

-- name: IncrementFailedLogin :exec
UPDATE user_security_state
SET failed_login_count    = failed_login_count + 1,
    last_failed_login_at  = now(),
    updated_at            = now()
WHERE user_id = $1;

-- name: ResetFailedLogin :exec
UPDATE user_security_state
SET failed_login_count   = 0,
    last_login_at        = now(),
    updated_at           = now()
WHERE user_id = $1;

-- name: SetLockedUntil :exec
UPDATE user_security_state
SET locked_until   = $2,
    updated_at     = now()
WHERE user_id = $1;
