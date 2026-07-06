-- name: CreateRecoveryToken :exec
INSERT INTO password_recovery_tokens (user_id, token_hash, expires_at)
VALUES ($1, $2, $3);

-- name: GetRecoveryTokenByHash :one
SELECT *
FROM password_recovery_tokens
WHERE token_hash = $1;

-- name: MarkRecoveryTokenUsed :exec
UPDATE password_recovery_tokens
SET used_at = now()
WHERE id = $1;

-- name: DeleteExpiredRecoveryTokens :exec
DELETE FROM password_recovery_tokens
WHERE expires_at < now()
   OR used_at IS NOT NULL;
