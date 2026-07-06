DROP TRIGGER IF EXISTS trg_uss_updated ON user_security_state;
DROP TRIGGER IF EXISTS trg_credentials_updated ON credentials;
DROP TRIGGER IF EXISTS trg_users_updated ON users;
DROP FUNCTION IF EXISTS set_updated_at();

DROP TABLE IF EXISTS signing_keys;
DROP TABLE IF EXISTS password_recovery_tokens;
DROP TABLE IF EXISTS auth_security_events;
DROP TABLE IF EXISTS user_security_state;
DROP TABLE IF EXISTS service_accounts;
DROP TABLE IF EXISTS refresh_tokens;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS clients;
DROP TABLE IF EXISTS user_project_roles;
DROP TABLE IF EXISTS roles;
DROP TABLE IF EXISTS projects;
DROP TABLE IF EXISTS credentials;
DROP TABLE IF EXISTS users;

DROP EXTENSION IF EXISTS pgcrypto;
DROP EXTENSION IF EXISTS citext;
