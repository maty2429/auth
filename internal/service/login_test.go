package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"auth-service/internal/db"
	"auth-service/internal/domain"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// ─────────────────────────────────────────────
// Mock store
// ─────────────────────────────────────────────

// mockLoginStore implementa loginStore a mano (sin librería de mocking).
type mockLoginStore struct {
	userByEmail            db.GetUserByEmailRow
	userByEmailErr         error
	client                 db.Client
	clientErr              error
	userByID               db.User
	userByIDErr            error
	sessionCreated         db.Session
	sessionErr             error
	rtCreated              db.RefreshToken
	rtErr                  error
	rtByHash               db.RefreshToken
	rtByHashErr            error
	projectRoles           []db.GetUserProjectRolesRow
	projectRolesErr        error
	revokeSessionErr       error
	revokeAllRTErr         error
	revokeAllSessionsErr   error
	revokeRTErr            error
	activeSessions         []db.Session
	userSecState           db.UserSecurityState
	userSecStateErr        error
	setLockedUntilErr      error
	insertSecurityEventErr error
}

func (m *mockLoginStore) GetUserByEmail(_ context.Context, _ string) (db.GetUserByEmailRow, error) {
	return m.userByEmail, m.userByEmailErr
}
func (m *mockLoginStore) GetClient(_ context.Context, id string) (db.Client, error) {
	if m.clientErr != nil {
		return db.Client{}, m.clientErr
	}
	if m.client.ID != "" {
		return m.client, nil
	}
	return db.Client{ID: id, ClientType: "mobile", Status: "ACTIVE"}, nil
}
func (m *mockLoginStore) GetUserByID(_ context.Context, _ pgtype.UUID) (db.User, error) {
	if !m.userByID.ID.Valid && m.userByEmail.ID.Valid {
		return db.User{ID: m.userByEmail.ID, Email: m.userByEmail.Email, Name: m.userByEmail.Name, Status: m.userByEmail.Status}, m.userByIDErr
	}
	return m.userByID, m.userByIDErr
}
func (m *mockLoginStore) CreateSession(_ context.Context, _ db.CreateSessionParams) (db.Session, error) {
	return m.sessionCreated, m.sessionErr
}
func (m *mockLoginStore) CreateRefreshToken(_ context.Context, _ db.CreateRefreshTokenParams) (db.RefreshToken, error) {
	return m.rtCreated, m.rtErr
}
func (m *mockLoginStore) RevokeSession(_ context.Context, _ pgtype.UUID) error {
	return m.revokeSessionErr
}
func (m *mockLoginStore) RevokeAllUserRefreshTokens(_ context.Context, _ pgtype.UUID) error {
	return m.revokeAllRTErr
}
func (m *mockLoginStore) RevokeAllUserSessions(_ context.Context, _ pgtype.UUID) error {
	return m.revokeAllSessionsErr
}
func (m *mockLoginStore) RevokeRefreshToken(_ context.Context, _ pgtype.UUID) error {
	return m.revokeRTErr
}
func (m *mockLoginStore) GetRefreshTokenByHash(_ context.Context, _ string) (db.RefreshToken, error) {
	return m.rtByHash, m.rtByHashErr
}
func (m *mockLoginStore) GetSessionByID(_ context.Context, _ pgtype.UUID) (db.Session, error) {
	return db.Session{}, nil
}
func (m *mockLoginStore) GetActiveSessionsByUserID(_ context.Context, _ pgtype.UUID) ([]db.Session, error) {
	return m.activeSessions, nil
}
func (m *mockLoginStore) GetUserProjectRoles(_ context.Context, _ pgtype.UUID) ([]db.GetUserProjectRolesRow, error) {
	return m.projectRoles, m.projectRolesErr
}
func (m *mockLoginStore) ResetFailedLogin(_ context.Context, _ pgtype.UUID) error        { return nil }
func (m *mockLoginStore) IncrementFailedLogin(_ context.Context, _ pgtype.UUID) error    { return nil }
func (m *mockLoginStore) CreateUserSecurityState(_ context.Context, _ pgtype.UUID) error { return nil }
func (m *mockLoginStore) GetUserSecurityState(_ context.Context, _ pgtype.UUID) (db.UserSecurityState, error) {
	return m.userSecState, m.userSecStateErr
}
func (m *mockLoginStore) SetLockedUntil(_ context.Context, _ db.SetLockedUntilParams) error {
	return m.setLockedUntilErr
}
func (m *mockLoginStore) InsertSecurityEvent(_ context.Context, _ db.InsertSecurityEventParams) error {
	return m.insertSecurityEventErr
}

// ─────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────

// newTestUID crea un pgtype.UUID determinístico para tests.
func newTestUID(t *testing.T) pgtype.UUID {
	t.Helper()
	id := uuid.New()
	return pgtype.UUID{Bytes: id, Valid: true}
}

// newTestSession crea un db.Session mínima para tests.
func newTestSession(t *testing.T, userID pgtype.UUID) db.Session {
	t.Helper()
	sessionID := newTestUID(t)
	return db.Session{
		ID:        sessionID,
		UserID:    userID,
		ClientID:  "mobile_app",
		ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(24 * time.Hour), Valid: true},
	}
}

// buildLoginService construye un LoginService con un store mock y TokenService real (claves de test).
func buildLoginService(t *testing.T, store loginStore) *LoginService {
	t.Helper()
	keys := generateTestKeys(t)
	tokenSvc := NewTokenService(keys, 900)
	return NewLoginService(store, tokenSvc)
}

// ─────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────

func TestLogin_Success(t *testing.T) {
	userID := newTestUID(t)
	hash, err := HashPassword("correct-password")
	if err != nil {
		t.Fatalf("hashear contraseña: %v", err)
	}

	store := &mockLoginStore{
		userByEmail: db.GetUserByEmailRow{
			ID:           userID,
			Email:        "user@example.com",
			Name:         "Test User",
			Status:       "ACTIVE",
			PasswordHash: hash,
		},
		sessionCreated: newTestSession(t, userID),
		projectRoles: []db.GetUserProjectRolesRow{
			{ProjectID: 10, ProjectSlug: "farmacia", ProjectName: "Farmacia", RoleID: 2, RoleName: "admin"},
		},
	}

	svc := buildLoginService(t, store)
	result, err := svc.Login(context.Background(), LoginRequest{
		Email:    "user@example.com",
		Password: "correct-password",
		ClientID: "mobile_app",
	})
	if err != nil {
		t.Fatalf("Login esperaba nil error, got: %v", err)
	}
	if result.AccessToken == "" {
		t.Error("AccessToken vacío")
	}
	if result.RefreshToken == "" {
		t.Error("RefreshToken vacío")
	}
	if result.PasswordChangeRequired {
		t.Error("PasswordChangeRequired debe ser false")
	}
	if len(result.Projects) != 1 {
		t.Errorf("esperaba 1 proyecto, got %d", len(result.Projects))
	}
	claims, verifyErr := svc.tokenSvc.VerifyAccessTokenForAudience(result.AccessToken, "mobile_app")
	if verifyErr != nil || len(claims.Projects) != 1 || claims.Projects[0].ProjectID != 10 || claims.Projects[0].RoleID != 2 {
		t.Fatalf("JWT mobile no contiene proyecto/rol: claims=%+v err=%v", claims, verifyErr)
	}
}

func TestLogin_WrongPassword(t *testing.T) {
	userID := newTestUID(t)
	hash, _ := HashPassword("correct-password")

	store := &mockLoginStore{
		userByEmail: db.GetUserByEmailRow{
			ID:           userID,
			Email:        "user@example.com",
			Status:       "ACTIVE",
			PasswordHash: hash,
		},
	}

	svc := buildLoginService(t, store)
	_, err := svc.Login(context.Background(), LoginRequest{
		Email:    "user@example.com",
		Password: "wrong-password",
		ClientID: "mobile_app",
	})

	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Errorf("esperaba ErrInvalidCredentials, got: %v", err)
	}
}

func TestLogin_UserNotFound(t *testing.T) {
	store := &mockLoginStore{
		userByEmailErr: errors.New("not found"),
	}

	svc := buildLoginService(t, store)
	_, err := svc.Login(context.Background(), LoginRequest{
		Email:    "nobody@example.com",
		Password: "any",
		ClientID: "mobile_app",
	})

	// SIEMPRE debe devolver ErrInvalidCredentials — nunca revelar si el email existe
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Errorf("esperaba ErrInvalidCredentials, got: %v", err)
	}
}

func TestLogin_PendingPasswordChange(t *testing.T) {
	userID := newTestUID(t)
	hash, _ := HashPassword("temp-password")

	store := &mockLoginStore{
		userByEmail: db.GetUserByEmailRow{
			ID:           userID,
			Email:        "newuser@example.com",
			Name:         "New User",
			Status:       "PENDING_PASSWORD_CHANGE",
			PasswordHash: hash,
		},
	}

	svc := buildLoginService(t, store)
	result, err := svc.Login(context.Background(), LoginRequest{
		Email:    "newuser@example.com",
		Password: "temp-password",
		ClientID: "mobile_app",
	})

	if !errors.Is(err, domain.ErrPasswordChangeRequired) {
		t.Errorf("esperaba ErrPasswordChangeRequired, got: %v", err)
	}
	if result == nil {
		t.Fatal("result no debe ser nil en PENDING_PASSWORD_CHANGE")
	}
	if !result.PasswordChangeRequired {
		t.Error("PasswordChangeRequired debe ser true")
	}
	if result.AccessToken == "" {
		t.Error("token limitado no debe estar vacío")
	}
	// El token limitado NO debe ser un token de sesión completo
	if result.RefreshToken != "" {
		t.Error("RefreshToken debe estar vacío en modo PENDING_PASSWORD_CHANGE")
	}
}

func TestLogin_PendingPasswordChangeExpired(t *testing.T) {
	userID := newTestUID(t)
	hash, _ := HashPassword("temp-password")

	store := &mockLoginStore{
		userByEmail: db.GetUserByEmailRow{
			ID:                         userID,
			Email:                      "newuser@example.com",
			Name:                       "New User",
			Status:                     "PENDING_PASSWORD_CHANGE",
			PasswordHash:               hash,
			TemporaryPasswordExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(-1 * time.Minute), Valid: true},
		},
	}

	svc := buildLoginService(t, store)
	_, err := svc.Login(context.Background(), LoginRequest{
		Email:    "newuser@example.com",
		Password: "temp-password",
		ClientID: "mobile_app",
	})

	if !errors.Is(err, domain.ErrPasswordExpired) {
		t.Errorf("esperaba ErrPasswordExpired, got: %v", err)
	}
}

func TestLogin_DisabledAccount(t *testing.T) {
	userID := newTestUID(t)
	hash, _ := HashPassword("password")

	store := &mockLoginStore{
		userByEmail: db.GetUserByEmailRow{
			ID:           userID,
			Email:        "disabled@example.com",
			Status:       "DISABLED",
			PasswordHash: hash,
		},
	}

	svc := buildLoginService(t, store)
	_, err := svc.Login(context.Background(), LoginRequest{
		Email:    "disabled@example.com",
		Password: "password",
		ClientID: "mobile_app",
	})

	if !errors.Is(err, domain.ErrAccountDisabled) {
		t.Errorf("esperaba ErrAccountDisabled, got: %v", err)
	}
}

func TestLogin_LockedAccount(t *testing.T) {
	userID := newTestUID(t)
	hash, _ := HashPassword("password")

	store := &mockLoginStore{
		userByEmail: db.GetUserByEmailRow{
			ID:           userID,
			Email:        "locked@example.com",
			Status:       "LOCKED",
			PasswordHash: hash,
		},
	}

	svc := buildLoginService(t, store)
	_, err := svc.Login(context.Background(), LoginRequest{
		Email:    "locked@example.com",
		Password: "password",
		ClientID: "mobile_app",
	})

	if !errors.Is(err, domain.ErrAccountLocked) {
		t.Errorf("esperaba ErrAccountLocked, got: %v", err)
	}
}

func TestLogout_Success(t *testing.T) {
	userID := newTestUID(t)
	sessionID := newTestUID(t)
	rtID := newTestUID(t)

	rawToken := "fake-opaque-token"
	tokenHash := HashToken(rawToken)

	store := &mockLoginStore{
		rtByHash: db.RefreshToken{
			ID:        rtID,
			SessionID: sessionID,
			UserID:    userID,
			Status:    "ACTIVE",
		},
	}

	svc := buildLoginService(t, store)
	err := svc.Logout(context.Background(), rawToken)
	if err != nil {
		t.Errorf("Logout esperaba nil error, got: %v", err)
	}
	_ = tokenHash // hash computado correctamente
}

func TestLogout_EmptyToken(t *testing.T) {
	store := &mockLoginStore{}
	svc := buildLoginService(t, store)

	// logout sin token → sin error
	err := svc.Logout(context.Background(), "")
	if err != nil {
		t.Errorf("Logout con token vacío esperaba nil, got: %v", err)
	}
}

func TestLogin_TemporarilyLocked(t *testing.T) {
	userID := newTestUID(t)
	hash, _ := HashPassword("password")

	store := &mockLoginStore{
		userByEmail: db.GetUserByEmailRow{
			ID:           userID,
			Email:        "templocked@example.com",
			Status:       "ACTIVE",
			PasswordHash: hash,
		},
		userSecState: db.UserSecurityState{
			UserID:      userID,
			LockedUntil: pgtype.Timestamptz{Time: time.Now().Add(10 * time.Minute), Valid: true},
		},
	}

	svc := buildLoginService(t, store)
	_, err := svc.Login(context.Background(), LoginRequest{
		Email:    "templocked@example.com",
		Password: "password",
		ClientID: "mobile_app",
	})

	if !errors.Is(err, domain.ErrAccountLocked) {
		t.Errorf("esperaba ErrAccountLocked debido a locked_until en el futuro, got: %v", err)
	}
}
