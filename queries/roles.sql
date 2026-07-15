-- name: GetAllRoles :many
SELECT *
FROM roles
ORDER BY id;

-- name: GetRoleByID :one
SELECT *
FROM roles
WHERE id = $1;

-- name: AssignUserProjectRole :exec
INSERT INTO user_project_roles (user_id, project_id, role_id, assigned_by)
VALUES ($1, $2, $3, $4)
ON CONFLICT (user_id, project_id)
DO UPDATE SET role_id = EXCLUDED.role_id, status = 'ACTIVE', assigned_at = now(), assigned_by = EXCLUDED.assigned_by;

-- name: RemoveUserProjectRole :exec
UPDATE user_project_roles
SET status = 'DISABLED'
WHERE user_id = $1
  AND project_id = $2
  AND role_id = $3;

-- name: GetUserProjectRoles :many
SELECT upr.project_id, upr.role_id, upr.status, upr.assigned_at,
       p.slug AS project_slug, p.name AS project_name,
       r.name AS role_name
FROM user_project_roles upr
JOIN projects p ON p.id = upr.project_id
JOIN roles r ON r.id = upr.role_id
WHERE upr.user_id = $1
  AND upr.status = 'ACTIVE'
  AND p.status = 'ACTIVE';

-- name: GetUserRoleInProject :one
SELECT upr.role_id, r.name AS role_name
FROM user_project_roles upr
JOIN roles r ON r.id = upr.role_id
WHERE upr.user_id = $1
  AND upr.project_id = $2
  AND upr.status = 'ACTIVE';
