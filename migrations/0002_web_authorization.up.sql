-- Web Authorization Code + PKCE, central SSO and platform administration.

ALTER TABLE clients
    ADD COLUMN display_name TEXT,
    ADD COLUMN client_secret_hash TEXT,
    ADD COLUMN required_global_role_id SMALLINT REFERENCES roles(id);

UPDATE clients SET display_name = CASE id
    WHEN 'mobile_app' THEN 'Aplicación móvil'
    WHEN 'farmacia_web' THEN 'Farmacia'
    WHEN 'bodega_web' THEN 'Bodega'
    WHEN 'admin_web' THEN 'Administración'
    ELSE id
END;
ALTER TABLE clients ALTER COLUMN display_name SET NOT NULL;

UPDATE clients SET required_global_role_id = 1 WHERE id = 'admin_web';

ALTER TABLE clients ADD CONSTRAINT clients_web_scope_check CHECK (
    client_type = 'mobile'
    OR ((project_id IS NOT NULL)::int + (required_global_role_id IS NOT NULL)::int = 1)
);

CREATE TABLE user_global_roles (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id SMALLINT NOT NULL REFERENCES roles(id),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','DISABLED')),
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    assigned_by UUID REFERENCES users(id),
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE browser_sso_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    ip_hash TEXT,
    user_agent_hash TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX idx_browser_sso_user_active
    ON browser_sso_sessions(user_id) WHERE revoked_at IS NULL;

