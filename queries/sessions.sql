-- name: CreateSession :one
INSERT INTO sessions (user_id, client_id, device_id, device_name, platform, ip_hash, user_agent_hash, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING *;

-- name: GetSessionByID :one
SELECT *
FROM sessions
WHERE id = $1;

-- name: GetActiveSessionsByUserID :many
SELECT *
FROM sessions
WHERE user_id = $1
  AND revoked_at IS NULL
ORDER BY created_at DESC;

-- name: TouchSession :exec
UPDATE sessions
SET last_seen_at = now()
WHERE id = $1;

-- name: RevokeSession :exec
UPDATE sessions
SET revoked_at = now()
WHERE id = $1;

-- name: RevokeAllUserSessions :exec
UPDATE sessions
SET revoked_at = now()
WHERE user_id = $1
  AND revoked_at IS NULL;
