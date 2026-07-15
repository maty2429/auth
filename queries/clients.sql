-- name: GetClient :one
SELECT id, client_type, project_id, allowed_redirect_uris, status, created_at,
       display_name, client_secret_hash, required_global_role_id
FROM clients
WHERE id = $1;

-- name: ListClients :many
SELECT id, client_type, project_id, allowed_redirect_uris, status, created_at,
       display_name, client_secret_hash, required_global_role_id
FROM clients
ORDER BY id;
