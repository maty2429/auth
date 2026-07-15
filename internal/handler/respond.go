package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"auth-service/internal/domain"
)

// ─────────────────────────────────────────────
// Tipos de respuesta de error
// ─────────────────────────────────────────────

// errorResponse es el body JSON de todas las respuestas de error.
type errorResponse struct {
	Error   string `json:"error"`   // código de error en SCREAMING_SNAKE_CASE
	Message string `json:"message"` // mensaje genérico (nunca revela detalles internos)
}

// ─────────────────────────────────────────────
// Helpers de escritura
// ─────────────────────────────────────────────

// JSON escribe v como JSON con el status code dado.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// RespondError mapea un error de dominio al status HTTP + código JSON correspondiente.
// Mensajes SIEMPRE genéricos — nunca filtrar detalles internos.
func RespondError(w http.ResponseWriter, err error) {
	status, code, msg := mapError(err)
	JSON(w, status, errorResponse{Error: code, Message: msg})
}

// RespondErrorCode escribe un error con código y mensaje explícitos (para errores de validación).
func RespondErrorCode(w http.ResponseWriter, status int, code, message string) {
	JSON(w, status, errorResponse{Error: code, Message: message})
}

// ─────────────────────────────────────────────
// Mapeo error → HTTP
// ─────────────────────────────────────────────

// mapError convierte errores de dominio a (status, errorCode, message).
// El mensaje NUNCA revela si fue el email o la contraseña lo que falló.
func mapError(err error) (int, string, string) {
	switch {
	case errors.Is(err, domain.ErrInvalidCredentials):
		return http.StatusUnauthorized, "INVALID_CREDENTIALS", "usuario o contraseña incorrectos"

	case errors.Is(err, domain.ErrAccountLocked):
		return http.StatusForbidden, "ACCOUNT_LOCKED", "cuenta bloqueada, intenta más tarde"

	case errors.Is(err, domain.ErrAccountDisabled):
		return http.StatusForbidden, "ACCOUNT_DISABLED", "cuenta deshabilitada"

	case errors.Is(err, domain.ErrPasswordChangeRequired):
		// No es un error en sentido estricto — el caller decide cómo responder
		return http.StatusOK, "PASSWORD_CHANGE_REQUIRED", "debes cambiar tu contraseña antes de continuar"

	case errors.Is(err, domain.ErrPasswordExpired):
		return http.StatusForbidden, "PASSWORD_EXPIRED", "contraseña temporal expirada"

	case errors.Is(err, domain.ErrWeakPassword):
		return http.StatusBadRequest, "WEAK_PASSWORD", "la contraseña no cumple los requisitos mínimos"

	case errors.Is(err, domain.ErrTokenInvalid):
		return http.StatusUnauthorized, "TOKEN_INVALID", "token inválido"

	case errors.Is(err, domain.ErrTokenExpired):
		return http.StatusUnauthorized, "TOKEN_EXPIRED", "token expirado"

	case errors.Is(err, domain.ErrTokenRevoked):
		return http.StatusUnauthorized, "TOKEN_REVOKED", "token revocado"

	case errors.Is(err, domain.ErrTokenReused):
		return http.StatusUnauthorized, "TOKEN_REUSE_DETECTED", "sesión inválida, inicia sesión nuevamente"

	case errors.Is(err, domain.ErrAccessDenied):
		return http.StatusForbidden, "ACCESS_DENIED", "acceso denegado"

	case errors.Is(err, domain.ErrUserNotFound):
		return http.StatusNotFound, "USER_NOT_FOUND", "usuario no encontrado"
	case errors.Is(err, domain.ErrProjectNotFound):
		return http.StatusNotFound, "PROJECT_NOT_FOUND", "proyecto no encontrado"
	case errors.Is(err, domain.ErrRoleNotFound):
		return http.StatusNotFound, "ROLE_NOT_FOUND", "rol no encontrado"
	case errors.Is(err, domain.ErrNotFound):
		return http.StatusNotFound, "NOT_FOUND", "recurso no encontrado"

	case errors.Is(err, domain.ErrEmailAlreadyExists):
		return http.StatusConflict, "EMAIL_EXISTS", "el email ya está registrado"

	default:
		return http.StatusInternalServerError, "INTERNAL_ERROR", "ocurrió un error interno"
	}
}

// ─────────────────────────────────────────────
// Decode helpers
// ─────────────────────────────────────────────

// DecodeJSON parsea el body JSON de un request en dst.
// Devuelve false y escribe 400 si falla.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		RespondErrorCode(w, http.StatusBadRequest, "INVALID_BODY", "body JSON inválido")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		RespondErrorCode(w, http.StatusBadRequest, "INVALID_BODY", "body JSON inválido")
		return false
	}
	return true
}

// DecodeJSONOptional intenta parsear JSON solo si hay body. No escribe error si
// el body viene vacio, util para endpoints que tambien aceptan cookies/headers.
func DecodeJSONOptional(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil || r.ContentLength == 0 {
		return true
	}
	return DecodeJSON(w, r, dst)
}

// BearerToken extrae el token del header Authorization: Bearer <token>.
// Devuelve "" si no existe o tiene formato incorrecto.
func BearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if len(auth) < 8 || auth[:7] != "Bearer " {
		return ""
	}
	return auth[7:]
}
