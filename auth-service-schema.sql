-- ============================================================
-- Auth Service — Esquema PostgreSQL
-- Requiere PostgreSQL 14+
-- ============================================================

CREATE EXTENSION IF NOT EXISTS citext;   -- emails case-insensitive

-- ------------------------------------------------------------
-- 1. USERS
-- ------------------------------------------------------------
CREATE TABLE users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         CITEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    rut           TEXT UNIQUE,                  -- opcional, si lo usas como identificador
    phone         TEXT,
    status        TEXT NOT NULL DEFAULT 'PENDING_PASSWORD_CHANGE'
                  CHECK (status IN ('PENDING_PASSWORD_CHANGE','ACTIVE','DISABLED','LOCKED')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------
-- 2. CREDENTIALS (1:1 con users)
-- ------------------------------------------------------------
CREATE TABLE credentials (
    user_id                        UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    password_hash                  TEXT NOT NULL,
    password_algo                  TEXT NOT NULL DEFAULT 'argon2id',
    password_params                JSONB NOT NULL DEFAULT '{}'::jsonb,  -- memory, iterations, parallelism, salt_len
    password_changed_at            TIMESTAMPTZ,
    temporary_password_expires_at  TIMESTAMPTZ,
    must_change_password           BOOLEAN NOT NULL DEFAULT true,
    updated_at                     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------
-- 3. PROJECTS
--    IDs manuales (10 = farmacia, 20 = bodega) — sin serial a propósito
-- ------------------------------------------------------------
CREATE TABLE projects (
    id          INTEGER PRIMARY KEY,
    slug        TEXT NOT NULL UNIQUE,            -- 'farmacia', 'bodega'
    name        TEXT NOT NULL,                   -- 'Farmacia'
    status      TEXT NOT NULL DEFAULT 'ACTIVE'
                CHECK (status IN ('ACTIVE','DISABLED')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------
-- 4. ROLES — catálogo GLOBAL (sin project_id)
--    1-99 reservados para roles globales; 100+ para roles específicos futuros
-- ------------------------------------------------------------
CREATE TABLE roles (
    id           SMALLINT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,           -- 'super_admin', 'admin', ...
    description  TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO roles (id, name, description) VALUES
    (1, 'super_admin', 'Acceso total'),
    (2, 'admin',       'Administración del proyecto'),
    (3, 'editor',      'Crear y editar registros'),
    (4, 'lectura',     'Solo lectura'),
    (5, 'vendedor',    'Operaciones de venta'),
    (6, 'bodeguero',   'Operaciones de bodega');

-- ------------------------------------------------------------
-- 5. USER_PROJECT_ROLES
--    Un rol por usuario por proyecto (PK compuesta lo garantiza)
-- ------------------------------------------------------------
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

-- ------------------------------------------------------------
-- 6. CLIENTS (aplicaciones que consumen el Auth)
-- ------------------------------------------------------------
CREATE TABLE clients (
    id                     TEXT PRIMARY KEY,     -- 'mobile_app', 'farmacia_web'
    client_type            TEXT NOT NULL CHECK (client_type IN ('mobile','web')),
    project_id             INTEGER REFERENCES projects(id),  -- NULL para mobile multi-proyecto
    allowed_redirect_uris  TEXT[] NOT NULL DEFAULT '{}',     -- obligatorio para web
    status                 TEXT NOT NULL DEFAULT 'ACTIVE'
                           CHECK (status IN ('ACTIVE','DISABLED')),
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------
-- 7. SESSIONS
-- ------------------------------------------------------------
CREATE TABLE sessions (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id        TEXT NOT NULL REFERENCES clients(id),
    device_id        TEXT,
    device_name      TEXT,
    platform         TEXT,                       -- 'android', 'ios', 'web'
    ip_hash          TEXT,
    user_agent_hash  TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ
);

CREATE INDEX idx_sessions_user_active ON sessions (user_id) WHERE revoked_at IS NULL;

-- ------------------------------------------------------------
-- 8. REFRESH_TOKENS
--    family_id agrupa la cadena de rotaciones de una sesión.
--    rotated_at habilita el grace period (30-60 s) en la app.
-- ------------------------------------------------------------
CREATE TABLE refresh_tokens (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id   UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id    UUID NOT NULL,                  -- mismo valor en toda la cadena de rotación
    token_hash   TEXT NOT NULL UNIQUE,           -- SHA-256 del token opaco
    status       TEXT NOT NULL DEFAULT 'ACTIVE'
                 CHECK (status IN ('ACTIVE','ROTATED','REVOKED')),
    replaced_by  UUID REFERENCES refresh_tokens(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    rotated_at   TIMESTAMPTZ,                    -- para el grace period
    revoked_at   TIMESTAMPTZ
);

CREATE INDEX idx_rt_session ON refresh_tokens (session_id);
CREATE INDEX idx_rt_family  ON refresh_tokens (family_id);

-- ------------------------------------------------------------
-- 9. SERVICE_ACCOUNTS
-- ------------------------------------------------------------
CREATE TABLE service_accounts (
    id                TEXT PRIMARY KEY,          -- 'pharmacy-service'
    service_name      TEXT NOT NULL,
    secret_hash       TEXT NOT NULL,             -- Argon2id, igual que passwords
    allowed_services  TEXT[] NOT NULL DEFAULT '{}',   -- a quién puede llamar
    allowed_actions   TEXT[] NOT NULL DEFAULT '{}',   -- 'stock:read', 'stock:reserve'
    status            TEXT NOT NULL DEFAULT 'ACTIVE'
                      CHECK (status IN ('ACTIVE','DISABLED')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at        TIMESTAMPTZ                -- última rotación de secret
);

-- ------------------------------------------------------------
-- 10. USER_SECURITY_STATE (estado reciente, se actualiza in-place)
-- ------------------------------------------------------------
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

-- ------------------------------------------------------------
-- 11. AUTH_SECURITY_EVENTS (historial, solo eventos importantes)
-- ------------------------------------------------------------
CREATE TABLE auth_security_events (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_type          TEXT NOT NULL,           -- 'ROLE_REMOVED', 'ACCOUNT_LOCKED', ...
    user_id             UUID REFERENCES users(id) ON DELETE SET NULL,
    service_account_id  TEXT REFERENCES service_accounts(id) ON DELETE SET NULL,
    actor_id            UUID REFERENCES users(id) ON DELETE SET NULL,  -- quién lo gatilló (admin)
    session_id          UUID,                    -- sin FK: la sesión puede borrarse
    ip_hash             TEXT,
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_events_user  ON auth_security_events (user_id, created_at DESC);
CREATE INDEX idx_events_type  ON auth_security_events (event_type, created_at DESC);

-- ------------------------------------------------------------
-- 12. PASSWORD_RECOVERY_TOKENS
-- ------------------------------------------------------------
CREATE TABLE password_recovery_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,            -- SHA-256, nunca el token plano
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,            -- 15-30 min
    used_at     TIMESTAMPTZ                      -- un solo uso
);

CREATE INDEX idx_recovery_user ON password_recovery_tokens (user_id);

-- ------------------------------------------------------------
-- 13. SIGNING_KEYS (metadata de claves RSA para rotación/JWKS)
--     La clave PRIVADA vive en Vault/KMS — aquí solo la pública y metadata.
-- ------------------------------------------------------------
CREATE TABLE signing_keys (
    kid         TEXT PRIMARY KEY,                -- key id que va en el header JWT
    public_key  TEXT NOT NULL,                   -- PEM público (para armar el JWKS)
    algorithm   TEXT NOT NULL DEFAULT 'RS256',
    status      TEXT NOT NULL DEFAULT 'ACTIVE'
                CHECK (status IN ('ACTIVE','RETIRING','RETIRED')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at  TIMESTAMPTZ
);

-- ------------------------------------------------------------
-- Trigger genérico para updated_at
-- ------------------------------------------------------------
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_users_updated       BEFORE UPDATE ON users               FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_credentials_updated BEFORE UPDATE ON credentials         FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_uss_updated         BEFORE UPDATE ON user_security_state FOR EACH ROW EXECUTE FUNCTION set_updated_at();
