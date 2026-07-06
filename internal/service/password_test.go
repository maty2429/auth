package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"auth-service/internal/db"
	"auth-service/internal/domain"
	"auth-service/internal/platform"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/redis/go-redis/v9"
)

// ─────────────────────────────────────────────
// Mock Store
// ─────────────────────────────────────────────

type mockPasswordStore struct {
	userByID               db.User
	userByIDErr            error
	userByEmail            db.GetUserByEmailRow
	userByEmailErr         error
	client                 db.Client
	clientErr              error
	cred                   db.Credential
	credErr                error
	updateCredErr          error
	updateStatusUser       db.User
	updateStatusErr        error
	sessionCreated         db.Session
	sessionErr             error
	rtCreated              db.RefreshToken
	rtErr                  error
	projectRoles           []db.GetUserProjectRolesRow
	projectRolesErr        error
	createRecoveryErr      error
	recoveryTokenByHash    db.PasswordRecoveryToken
	recoveryTokenByHashErr error
	markUsedErr            error
	revokeAllRTErr         error
	revokeAllSessionsErr   error
	insertEventErr         error

	// Verificación de llamadas
	updateCredCalledWith   *db.UpdateCredentialsParams
	updateStatusCalledWith *db.UpdateUserStatusParams
	recoveryTokenCreated   *db.CreateRecoveryTokenParams
	markUsedCalledWith     *pgtype.UUID
	eventInserted          *db.InsertSecurityEventParams
}

func (m *mockPasswordStore) GetUserByID(_ context.Context, _ pgtype.UUID) (db.User, error) {
	return m.userByID, m.userByIDErr
}
func (m *mockPasswordStore) GetUserByEmail(_ context.Context, _ string) (db.GetUserByEmailRow, error) {
	return m.userByEmail, m.userByEmailErr
}
func (m *mockPasswordStore) GetClient(_ context.Context, id string) (db.Client, error) {
	if m.clientErr != nil {
		return db.Client{}, m.clientErr
	}
	if m.client.ID != "" {
		return m.client, nil
	}
	return db.Client{ID: id, ClientType: "mobile", Status: "ACTIVE"}, nil
}
func (m *mockPasswordStore) GetCredentialsByUserID(_ context.Context, _ pgtype.UUID) (db.Credential, error) {
	return m.cred, m.credErr
}
func (m *mockPasswordStore) UpdateCredentials(_ context.Context, arg db.UpdateCredentialsParams) error {
	m.updateCredCalledWith = &arg
	return m.updateCredErr
}
func (m *mockPasswordStore) UpdateUserStatus(_ context.Context, arg db.UpdateUserStatusParams) (db.User, error) {
	m.updateStatusCalledWith = &arg
	return m.updateStatusUser, m.updateStatusErr
}
func (m *mockPasswordStore) CreateSession(_ context.Context, _ db.CreateSessionParams) (db.Session, error) {
	return m.sessionCreated, m.sessionErr
}
func (m *mockPasswordStore) CreateRefreshToken(_ context.Context, _ db.CreateRefreshTokenParams) (db.RefreshToken, error) {
	return m.rtCreated, m.rtErr
}
func (m *mockPasswordStore) GetUserProjectRoles(_ context.Context, _ pgtype.UUID) ([]db.GetUserProjectRolesRow, error) {
	return m.projectRoles, m.projectRolesErr
}
func (m *mockPasswordStore) CreateRecoveryToken(_ context.Context, arg db.CreateRecoveryTokenParams) error {
	m.recoveryTokenCreated = &arg
	return m.createRecoveryErr
}
func (m *mockPasswordStore) GetRecoveryTokenByHash(_ context.Context, _ string) (db.PasswordRecoveryToken, error) {
	return m.recoveryTokenByHash, m.recoveryTokenByHashErr
}
func (m *mockPasswordStore) MarkRecoveryTokenUsed(_ context.Context, id pgtype.UUID) error {
	m.markUsedCalledWith = &id
	return m.markUsedErr
}
func (m *mockPasswordStore) RevokeAllUserRefreshTokens(_ context.Context, _ pgtype.UUID) error {
	return m.revokeAllRTErr
}
func (m *mockPasswordStore) RevokeAllUserSessions(_ context.Context, _ pgtype.UUID) error {
	return m.revokeAllSessionsErr
}
func (m *mockPasswordStore) InsertSecurityEvent(_ context.Context, arg db.InsertSecurityEventParams) error {
	m.eventInserted = &arg
	return m.insertEventErr
}

// ─────────────────────────────────────────────
// Mock Mailer
// ─────────────────────────────────────────────

type mockMailer struct {
	sentResetLink *string
	sentAlert     bool
}

func (m *mockMailer) SendTempPassword(_ context.Context, _, _, _ string) error {
	return nil
}
func (m *mockMailer) SendPasswordResetLink(_ context.Context, _, _, resetLink string) error {
	m.sentResetLink = &resetLink
	return nil
}
func (m *mockMailer) SendPasswordChangedAlert(_ context.Context, _, _ string) error {
	m.sentAlert = true
	return nil
}
func (m *mockMailer) SendAccountLockedAlert(_ context.Context, _, _ string) error {
	return nil
}

// ─────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────

func buildPasswordService(t *testing.T, store passwordStore, mailer platform.Mailer) (*PasswordService, *redis.Client) {
	t.Helper()
	keys := generateTestKeys(t)
	tokenSvc := NewTokenService(keys, 900)
	rdb := redis.NewClient(&redis.Options{Addr: "localhost:19999"}) // mock offline Redis client
	return NewPasswordService(store, rdb, tokenSvc, mailer), rdb
}

// ─────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────

func TestChangePassword_Success(t *testing.T) {
	userID := newTestUID(t)
	oldHash, _ := HashPassword("old-password")

	store := &mockPasswordStore{
		userByID: db.User{ID: userID, Email: "user@example.com", Name: "Test User"},
		cred:     db.Credential{UserID: userID, PasswordHash: oldHash},
	}
	mailer := &mockMailer{}

	svc, rdb := buildPasswordService(t, store, mailer)
	defer rdb.Close()

	err := svc.ChangePassword(context.Background(), pgUUIDToString(userID), "old-password", "new-password")
	if err != nil {
		t.Fatalf("ChangePassword falló inesperadamente: %v", err)
	}

	if store.updateCredCalledWith == nil {
		t.Error("UpdateCredentials no fue llamado")
	}
	if !mailer.sentAlert {
		t.Error("No se envió email de alerta de cambio de contraseña")
	}
}

func TestChangePassword_WrongOldPassword(t *testing.T) {
	userID := newTestUID(t)
	oldHash, _ := HashPassword("old-password")

	store := &mockPasswordStore{
		userByID: db.User{ID: userID, Email: "user@example.com", Name: "Test User"},
		cred:     db.Credential{UserID: userID, PasswordHash: oldHash},
	}
	mailer := &mockMailer{}

	svc, rdb := buildPasswordService(t, store, mailer)
	defer rdb.Close()

	err := svc.ChangePassword(context.Background(), pgUUIDToString(userID), "wrong-password", "new-password")
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Errorf("esperaba ErrInvalidCredentials, got: %v", err)
	}
}

func TestChangePasswordRequired_Success(t *testing.T) {
	userID := newTestUID(t)

	store := &mockPasswordStore{
		userByID: db.User{ID: userID, Email: "user@example.com", Name: "Test User", Status: "PENDING_PASSWORD_CHANGE"},
		sessionCreated: db.Session{
			ID:        newTestUID(t),
			UserID:    userID,
			ClientID:  "mobile_app",
			ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(24 * time.Hour), Valid: true},
		},
		projectRoles: []db.GetUserProjectRolesRow{
			{ProjectID: 10, ProjectSlug: "f", ProjectName: "Farmacia", RoleID: 2, RoleName: "admin"},
		},
	}
	mailer := &mockMailer{}

	svc, rdb := buildPasswordService(t, store, mailer)
	defer rdb.Close()

	result, err := svc.ChangePasswordRequired(context.Background(), pgUUIDToString(userID), "brand-new-pass", "mobile_app")
	if err != nil {
		t.Fatalf("ChangePasswordRequired falló: %v", err)
	}

	if result.AccessToken == "" {
		t.Error("esperaba token de sesión tras cambio obligatorio")
	}
	if store.updateStatusCalledWith == nil || store.updateStatusCalledWith.Status != "ACTIVE" {
		t.Error("No se cambió el estado a ACTIVE")
	}
}

func TestStartRecovery_SilentSuccess(t *testing.T) {
	userID := newTestUID(t)

	store := &mockPasswordStore{
		userByEmail: db.GetUserByEmailRow{
			ID:     userID,
			Email:  "active@example.com",
			Name:   "Active User",
			Status: "ACTIVE",
		},
	}
	mailer := &mockMailer{}

	svc, rdb := buildPasswordService(t, store, mailer)
	defer rdb.Close()

	// Email que existe
	err := svc.StartRecovery(context.Background(), "active@example.com")
	if err != nil {
		t.Errorf("StartRecovery falló: %v", err)
	}
	if mailer.sentResetLink == nil {
		t.Error("No se envió correo de recuperación")
	}

	// Email que NO existe (debe retornar nil para prevenir enumeración)
	store2 := &mockPasswordStore{userByEmailErr: errors.New("not found")}
	mailer2 := &mockMailer{}
	svc2, rdb2 := buildPasswordService(t, store2, mailer2)
	defer rdb2.Close()

	err = svc2.StartRecovery(context.Background(), "missing@example.com")
	if err != nil {
		t.Errorf("StartRecovery para email inexistente debe ser nil, got: %v", err)
	}
	if mailer2.sentResetLink != nil {
		t.Error("Se envió un correo a un email no registrado")
	}
}

func TestConfirmRecovery_Success(t *testing.T) {
	userID := newTestUID(t)
	tokenID := newTestUID(t)

	store := &mockPasswordStore{
		recoveryTokenByHash: db.PasswordRecoveryToken{
			ID:        tokenID,
			UserID:    userID,
			ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(10 * time.Minute), Valid: true},
		},
		userByID: db.User{ID: userID, Email: "user@example.com", Name: "User"},
	}
	mailer := &mockMailer{}

	svc, rdb := buildPasswordService(t, store, mailer)
	defer rdb.Close()

	err := svc.ConfirmRecovery(context.Background(), "recovery-token-123", "new-cool-password")
	if err != nil {
		t.Fatalf("ConfirmRecovery falló: %v", err)
	}

	if store.markUsedCalledWith == nil || pgUUIDToString(*store.markUsedCalledWith) != pgUUIDToString(tokenID) {
		t.Error("No se marcó el token de recuperación como usado")
	}
	if store.eventInserted == nil || store.eventInserted.EventType != "PASSWORD_RESET_COMPLETED" {
		t.Error("No se insertó el evento de seguridad")
	}
}
