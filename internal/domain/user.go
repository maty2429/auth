package domain

import (
	"time"

	"github.com/google/uuid"
)

// UserStatus representa el estado de un usuario en el sistema.
type UserStatus string

const (
	StatusPendingPasswordChange UserStatus = "PENDING_PASSWORD_CHANGE"
	StatusActive                UserStatus = "ACTIVE"
	StatusDisabled              UserStatus = "DISABLED"
	StatusLocked                UserStatus = "LOCKED"
)

// User representa un usuario del sistema (sin credenciales — ver Credentials).
type User struct {
	ID        uuid.UUID
	Email     string
	Name      string
	RUT       *string
	Phone     *string
	Status    UserStatus
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Credentials contiene la información de autenticación de un usuario.
type Credentials struct {
	UserID                     uuid.UUID
	PasswordHash               string
	PasswordAlgo               string
	PasswordParams             map[string]any
	PasswordChangedAt          *time.Time
	TemporaryPasswordExpiresAt *time.Time
	MustChangePassword         bool
}

// ProjectRole asocia un proyecto con su rol para un usuario dado.
type ProjectRole struct {
	ProjectID   int32
	ProjectSlug string
	ProjectName string
	RoleID      int16
	RoleName    string
}

// TempPasswordMode controla el modo de generación de contraseñas temporales.
type TempPasswordMode string

const (
	TempPasswordModeSecureRandom TempPasswordMode = "SECURE_RANDOM"
	TempPasswordModeDevFixed     TempPasswordMode = "DEV_FIXED"
)
