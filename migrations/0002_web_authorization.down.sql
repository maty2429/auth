DROP TABLE IF EXISTS browser_sso_sessions;
DROP TABLE IF EXISTS user_global_roles;
ALTER TABLE clients DROP CONSTRAINT IF EXISTS clients_web_scope_check;
ALTER TABLE clients
    DROP COLUMN IF EXISTS required_global_role_id,
    DROP COLUMN IF EXISTS client_secret_hash,
    DROP COLUMN IF EXISTS display_name;

