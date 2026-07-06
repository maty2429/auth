-- name: InsertSecurityEvent :exec
INSERT INTO auth_security_events (event_type, user_id, service_account_id, actor_id, session_id, ip_hash, metadata)
VALUES ($1, $2, $3, $4, $5, $6, COALESCE(sqlc.arg('metadata'), '{}'::jsonb));

-- name: ListSecurityEvents :many
SELECT *
FROM auth_security_events
ORDER BY created_at DESC
LIMIT $1 OFFSET $2;

-- name: ListSecurityEventsByUser :many
SELECT *
FROM auth_security_events
WHERE user_id = $1
ORDER BY created_at DESC
LIMIT $2 OFFSET $3;

-- name: ListSecurityEventsByType :many
SELECT *
FROM auth_security_events
WHERE event_type = $1
ORDER BY created_at DESC
LIMIT $2 OFFSET $3;
