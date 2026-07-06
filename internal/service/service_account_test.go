package service

import (
	"context"
	"errors"
	"testing"

	"auth-service/internal/db"
	"auth-service/internal/domain"
)

// mockServiceAccountStore implementa serviceAccountStore para pruebas.
type mockServiceAccountStore struct {
	sa    db.ServiceAccount
	saErr error
}

func (m *mockServiceAccountStore) GetServiceAccount(_ context.Context, _ string) (db.ServiceAccount, error) {
	return m.sa, m.saErr
}

// buildServiceAccountService crea el service para pruebas.
func buildServiceAccountService(t *testing.T, store serviceAccountStore) *ServiceAccountService {
	t.Helper()
	keys := generateTestKeys(t)
	tokenSvc := NewTokenService(keys, 900)
	return NewServiceAccountService(store, tokenSvc)
}

// ─────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────

func TestAuthenticateService_Success(t *testing.T) {
	secretHash, _ := HashPassword("super-secret-key")

	store := &mockServiceAccountStore{
		sa: db.ServiceAccount{
			ID:              "pharmacy-service",
			ServiceName:     "Pharmacy Service",
			SecretHash:      secretHash,
			AllowedServices: []string{"stock", "sales"},
			AllowedActions:  []string{"view_stock", "reserve_stock"},
			Status:          "ACTIVE",
		},
	}

	svc := buildServiceAccountService(t, store)
	result, err := svc.AuthenticateService(context.Background(), "pharmacy-service", "super-secret-key")

	if err != nil {
		t.Fatalf("AuthenticateService falló: %v", err)
	}

	if result.AccessToken == "" {
		t.Error("esperaba token de servicio generado")
	}
	if result.ExpiresIn != 3600 {
		t.Errorf("esperaba ExpiresIn 3600, got: %d", result.ExpiresIn)
	}
}

func TestAuthenticateService_WrongSecret(t *testing.T) {
	secretHash, _ := HashPassword("super-secret-key")

	store := &mockServiceAccountStore{
		sa: db.ServiceAccount{
			ID:         "pharmacy-service",
			SecretHash: secretHash,
			Status:     "ACTIVE",
		},
	}

	svc := buildServiceAccountService(t, store)
	_, err := svc.AuthenticateService(context.Background(), "pharmacy-service", "wrong-secret")

	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Errorf("esperaba ErrInvalidCredentials, got: %v", err)
	}
}

func TestAuthenticateService_Disabled(t *testing.T) {
	secretHash, _ := HashPassword("super-secret-key")

	store := &mockServiceAccountStore{
		sa: db.ServiceAccount{
			ID:         "pharmacy-service",
			SecretHash: secretHash,
			Status:     "DISABLED",
		},
	}

	svc := buildServiceAccountService(t, store)
	_, err := svc.AuthenticateService(context.Background(), "pharmacy-service", "super-secret-key")

	if !errors.Is(err, domain.ErrAccountDisabled) {
		t.Errorf("esperaba ErrAccountDisabled, got: %v", err)
	}
}

func TestAuthenticateService_NotFound(t *testing.T) {
	store := &mockServiceAccountStore{
		saErr: errors.New("not found"),
	}

	svc := buildServiceAccountService(t, store)
	_, err := svc.AuthenticateService(context.Background(), "unknown-service", "secret")

	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Errorf("esperaba ErrInvalidCredentials, got: %v", err)
	}
}
