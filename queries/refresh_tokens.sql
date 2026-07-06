-- name: CreateRefreshToken :one
INSERT INTO refresh_tokens (session_id, user_id, family_id, token_hash, expires_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: GetRefreshTokenByHash :one
SELECT *
FROM refresh_tokens
WHERE token_hash = $1;

-- name: RotateRefreshToken :execrows
UPDATE refresh_tokens
SET status      = 'ROTATED',
    replaced_by = $2,
    rotated_at  = now()
WHERE id = $1
  AND status = 'ACTIVE';

-- name: RevokeRefreshToken :exec
UPDATE refresh_tokens
SET status     = 'REVOKED',
    revoked_at = now()
WHERE id = $1;

-- name: RevokeRefreshFamily :exec
UPDATE refresh_tokens
SET status     = 'REVOKED',
    revoked_at = now()
WHERE family_id = $1
  AND status != 'REVOKED';

-- name: RevokeAllUserRefreshTokens :exec
UPDATE refresh_tokens
SET status     = 'REVOKED',
    revoked_at = now()
WHERE user_id = $1
  AND status != 'REVOKED';
