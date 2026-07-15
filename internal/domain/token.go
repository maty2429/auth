package domain

import (
	"time"

	"github.com/google/uuid"
)

// AccessTokenClaims son los claims del JWT de acceso.
// El campo Projects se usa en el token mobile (multi-proyecto).
// Los campos ProjectID/RoleID se usan en tokens web (un solo proyecto).
type AccessTokenClaims struct {
	// Claims estándar
	Issuer    string    `json:"iss"`
	Subject   string    `json:"sub"` // user_id
	Audience  []string  `json:"aud"`
	ExpiresAt time.Time `json:"exp"`
	IssuedAt  time.Time `json:"iat"`
	JWTID     string    `json:"jti"`

	// Claims propios
	SessionID string `json:"session_id"`
	ClientID  string `json:"client_id"`
	KID       string `json:"-"` // va en el header, no en el payload

	// Mobile: lista de proyectos
	Projects []TokenProject `json:"projects,omitempty"`

	// Web: un solo proyecto
	ProjectID   *int32  `json:"project_id,omitempty"`
	RoleID      *int16  `json:"role_id,omitempty"`
	GlobalRoles []int16 `json:"global_roles,omitempty"`

	// Service Accounts (Fase 6)
	AllowedActions []string `json:"allowed_actions,omitempty"`
	IsService      bool     `json:"is_service,omitempty"`
}

// TokenProject representa un proyecto + rol dentro de un access token mobile.
type TokenProject struct {
	ProjectID int32 `json:"project_id"`
	RoleID    int16 `json:"role_id"`
}

// RefreshTokenInfo contiene los datos de un refresh token (opaco) antes de persistirlo.
type RefreshTokenInfo struct {
	ID        uuid.UUID
	SessionID uuid.UUID
	UserID    uuid.UUID
	FamilyID  uuid.UUID
	// TokenRaw es el valor aleatorio plano — se envía al cliente y NUNCA se persiste.
	TokenRaw string
	// TokenHash es SHA-256 del TokenRaw — esto es lo que va a la base de datos.
	TokenHash string
	ExpiresAt time.Time
}
