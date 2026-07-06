-- name: GetClient :one
SELECT *
FROM clients
WHERE id = $1;

-- name: ListClients :many
SELECT *
FROM clients
ORDER BY id;
