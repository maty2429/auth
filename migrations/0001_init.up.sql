-- ============================================================
-- 0001_init.up.sql - Auth Service schema inicial
-- Compatible con golang-migrate.
-- ============================================================

CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         CITEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    rut           TEXT UNIQUE,
    phone         TEXT,
    status        TEXT NOT NULL DEFAULT 'PENDING_PASSWORD_CHANGE'
                  CHECK (status IN ('PENDING_PASSWORD_CHANGE','ACTIVE','DISABLED','LOCKED')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE credentials (
    user_id                        UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    password_hash                  TEXT NOT NULL,
    password_algo                  TEXT NOT NULL DEFAULT 'argon2id',
    password_params                JSONB NOT NULL DEFAULT '{}'::jsonb,
    password_changed_at            TIMESTAMPTZ,
    temporary_password_expires_at  TIMESTAMPTZ,
    must_change_password           BOOLEAN NOT NULL DEFAULT true,
    updated_at                     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE projects (
    id          INTEGER PRIMARY KEY,
    slug        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'ACTIVE'
                CHECK (status IN ('ACTIVE','DISABLED')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO projects (id, slug, name) VALUES
    (10, 'farmacia', 'Farmacia'),
    (20, 'bodega',   'Bodega');

CREATE TABLE roles (
    id           SMALLINT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    description  TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO roles (id, name, description) VALUES
    (1, 'super_admin', 'Acceso total'),
    (2, 'admin',       'Administracion del proyecto'),
    (3, 'editor',      'Crear y editar registros'),
    (4, 'lectura',     'Solo lectura'),
    (5, 'vendedor',    'Operaciones de venta'),
    (6, 'bodeguero',   'Operaciones de bodega');

CREATE TABLE user_project_roles (
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id   INTEGER NOT NULL REFERENCES projects(id),
    role_id      SMALLINT NOT NULL REFERENCES roles(id),
    status       TEXT NOT NULL DEFAULT 'ACTIVE'
                 CHECK (status IN ('ACTIVE','DISABLED')),
    assigned_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    assigned_by  UUID REFERENCES users(id),
    PRIMARY KEY (user_id, project_id)
);

CREATE INDEX idx_upr_project ON user_project_roles (project_id);

CREATE TABLE clients (
    id                     TEXT PRIMARY KEY,
    client_type            TEXT NOT NULL CHECK (client_type IN ('mobile','web')),
    project_id             INTEGER REFERENCES projects(id),
    allowed_redirect_uris  TEXT[] NOT NULL DEFAULT '{}',
    status                 TEXT NOT NULL DEFAULT 'ACTIVE'
                           CHECK (status IN ('ACTIVE','DISABLED')),
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO clients (id, client_type, project_id, allowed_redirect_uris) VALUES
    ('mobile_app',   'mobile', NULL, '{}'),
    ('farmacia_web', 'web',    10,   ARRAY['http://localhost:3000/callback']),
    ('bodega_web',   'web',    20,   ARRAY['http://localhost:3001/callback']),
    ('admin_web',    'web',    NULL, ARRAY['http://localhost:3002/callback']);

CREATE TABLE sessions (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id        TEXT NOT NULL REFERENCES clients(id),
    device_id        TEXT,
    device_name      TEXT,
    platform         TEXT,
    ip_hash          TEXT,
    user_agent_hash  TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ
);

CREATE INDEX idx_sessions_user_active ON sessions (user_id) WHERE revoked_at IS NULL;

CREATE TABLE refresh_tokens (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id   UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id    UUID NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    status       TEXT NOT NULL DEFAULT 'ACTIVE'
                 CHECK (status IN ('ACTIVE','ROTATED','REVOKED')),
    replaced_by  UUID REFERENCES refresh_tokens(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    rotated_at   TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);

CREATE INDEX idx_rt_session ON refresh_tokens (session_id);
CREATE INDEX idx_rt_family  ON refresh_tokens (family_id);

CREATE TABLE service_accounts (
    id                TEXT PRIMARY KEY,
    service_name      TEXT NOT NULL,
    secret_hash       TEXT NOT NULL,
    allowed_services  TEXT[] NOT NULL DEFAULT '{}',
    allowed_actions   TEXT[] NOT NULL DEFAULT '{}',
    status            TEXT NOT NULL DEFAULT 'ACTIVE'
                      CHECK (status IN ('ACTIVE','DISABLED')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at        TIMESTAMPTZ
);

CREATE TABLE user_security_state (
    user_id               UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    last_login_at         TIMESTAMPTZ,
    last_failed_login_at  TIMESTAMPTZ,
    failed_login_count    INTEGER NOT NULL DEFAULT 0,
    locked_until          TIMESTAMPTZ,
    last_logout_at        TIMESTAMPTZ,
    last_refresh_at       TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE auth_security_events (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_type          TEXT NOT NULL,
    user_id             UUID REFERENCES users(id) ON DELETE SET NULL,
    service_account_id  TEXT REFERENCES service_accounts(id) ON DELETE SET NULL,
    actor_id            UUID REFERENCES users(id) ON DELETE SET NULL,
    session_id          UUID,
    ip_hash             TEXT,
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_events_user ON auth_security_events (user_id, created_at DESC);
CREATE INDEX idx_events_type ON auth_security_events (event_type, created_at DESC);

CREATE TABLE password_recovery_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ
);

CREATE INDEX idx_recovery_user ON password_recovery_tokens (user_id);

CREATE TABLE signing_keys (
    kid         TEXT PRIMARY KEY,
    public_key  TEXT NOT NULL,
    algorithm   TEXT NOT NULL DEFAULT 'RS256',
    status      TEXT NOT NULL DEFAULT 'ACTIVE'
                CHECK (status IN ('ACTIVE','RETIRING','RETIRED')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at  TIMESTAMPTZ
);

CREATE OR REPLACE FUNCTION set_updated_at() RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_users_updated
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_credentials_updated
    BEFORE UPDATE ON credentials
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_uss_updated
    BEFORE UPDATE ON user_security_state
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
