-- name: GetServiceAccount :one
SELECT *
FROM service_accounts
WHERE id = $1;

-- name: ListServiceAccounts :many
SELECT *
FROM service_accounts
ORDER BY id;

-- name: CreateServiceAccount :one
INSERT INTO service_accounts (id, service_name, secret_hash, allowed_services, allowed_actions)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: UpdateServiceAccountStatus :exec
UPDATE service_accounts
SET status = $2
WHERE id = $1;
