package domain

import "errors"

// Errores sentinela del dominio.
// Los handlers los usan con errors.Is() para mapear a status HTTP + mensaje genérico.
// NUNCA se exponen mensajes internos al cliente — el handler decide qué texto mostrar.

var (
	// Autenticación
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrAccountLocked      = errors.New("account locked")
	ErrAccountDisabled    = errors.New("account disabled")

	// Contraseña
	ErrPasswordChangeRequired  = errors.New("password change required")
	ErrPasswordExpired         = errors.New("temporary password expired")
	ErrWeakPassword            = errors.New("password does not meet requirements")

	// Tokens
	ErrTokenReused    = errors.New("refresh token reuse detected")
	ErrTokenExpired   = errors.New("token expired")
	ErrTokenInvalid   = errors.New("token invalid")
	ErrTokenRevoked   = errors.New("token revoked")

	// Autorización
	ErrAccessDenied    = errors.New("access denied")
	ErrNotFound        = errors.New("resource not found")

	// Negocio
	ErrEmailAlreadyExists = errors.New("email already exists")
	ErrUserNotFound       = errors.New("user not found")
	ErrRoleNotFound       = errors.New("role not found")
	ErrProjectNotFound    = errors.New("project not found")

	// Servicio
	ErrServiceAccountInvalid = errors.New("invalid service account credentials")
)
