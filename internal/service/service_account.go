package service

import (
	"context"
	"fmt"
	"log/slog"

	"auth-service/internal/db"
	"auth-service/internal/domain"
)

// serviceAccountStore define el método de la capa de datos necesario para service accounts.
type serviceAccountStore interface {
	GetServiceAccount(ctx context.Context, id string) (db.ServiceAccount, error)
}

// ServiceAccountService maneja la autenticación de microservicios (client credentials).
type ServiceAccountService struct {
	store    serviceAccountStore
	tokenSvc *TokenService
}

// NewServiceAccountService crea un ServiceAccountService.
func NewServiceAccountService(store serviceAccountStore, tokenSvc *TokenService) *ServiceAccountService {
	return &ServiceAccountService{
		store:    store,
		tokenSvc: tokenSvc,
	}
}

// ServiceTokenResult es la respuesta exitosa para la emisión del token de servicio.
type ServiceTokenResult struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"` // siempre 3600 (1 hora)
}

// AuthenticateService verifica las credenciales del microservicio y emite un token JWT.
func (s *ServiceAccountService) AuthenticateService(ctx context.Context, clientID, clientSecret string) (*ServiceTokenResult, error) {
	if clientID == "" || clientSecret == "" {
		return nil, domain.ErrInvalidCredentials
	}

	// 1. Obtener la cuenta de servicio de la base de datos
	sa, err := s.store.GetServiceAccount(ctx, clientID)
	if err != nil {
		slog.Debug("service account no encontrada", "id", clientID)
		return nil, domain.ErrInvalidCredentials
	}

	// 2. Verificar el estado de la cuenta
	if sa.Status != string(domain.StatusActive) {
		slog.Warn("intento de login en service account inactiva", "id", clientID, "status", sa.Status)
		return nil, domain.ErrAccountDisabled
	}

	// 3. Verificar el secreto usando Argon2id (reutiliza helper interno de login.go)
	if !verifyArgon2id(clientSecret, sa.SecretHash) {
		slog.Warn("secreto de service account incorrecto", "id", clientID)
		return nil, domain.ErrInvalidCredentials
	}

	// 4. Emitir el JWT de corta vida (1 hora)
	accessToken, err := s.tokenSvc.IssueServiceToken(ctx, sa.ID, sa.AllowedServices, sa.AllowedActions)
	if err != nil {
		return nil, fmt.Errorf("emitir service token: %w", err)
	}

	slog.Info("token de servicio emitido exitosamente", "id", clientID)

	return &ServiceTokenResult{
		AccessToken: accessToken,
		ExpiresIn:   3600,
	}, nil
}
