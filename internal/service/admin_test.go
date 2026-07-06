package service

import (
	"context"
	"errors"
	"testing"

	"auth-service/internal/db"
	"auth-service/internal/domain"
	"auth-service/internal/platform"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/redis/go-redis/v9"
)

// mockAdminStore implementa la interfaz adminStore para tests unitarios.
type mockAdminStore struct {
	userByID             db.User
	userByIDErr          error
	userByEmail          db.GetUserByEmailRow
	userByEmailErr       error
	createdUser          db.User
	createUserErr        error
	createCredErr        error
	userSecStateErr      error
	usersList            []db.User
	listUsersErr         error
	updatedUser          db.User
	updateUserErr        error
	updatedStatusUser    db.User
	updateStatusErr      error
	revokeAllRTErr       error
	revokeAllSessionsErr error
	assignRoleErr        error
	removeRoleErr        error
	insertEventErr       error
	eventsList           []db.AuthSecurityEvent
	serviceAccounts      []db.ServiceAccount
	createdSA            db.ServiceAccount

	// Call tracking
	createUserCalledWith   *db.CreateUserParams
	createCredCalledWith   *db.CreateCredentialsParams
	updateUserCalledWith   *db.UpdateUserParams
	updateStatusCalledWith *db.UpdateUserStatusParams
	assignRoleCalledWith   *db.AssignUserProjectRoleParams
	removeRoleCalledWith   *db.RemoveUserProjectRoleParams
	eventInserted          *db.InsertSecurityEventParams
}

func (m *mockAdminStore) GetUserByID(_ context.Context, _ pgtype.UUID) (db.User, error) {
	return m.userByID, m.userByIDErr
}
func (m *mockAdminStore) GetUserByEmail(_ context.Context, _ string) (db.GetUserByEmailRow, error) {
	return m.userByEmail, m.userByEmailErr
}
func (m *mockAdminStore) CreateUser(_ context.Context, arg db.CreateUserParams) (db.User, error) {
	m.createUserCalledWith = &arg
	return m.createdUser, m.createUserErr
}
func (m *mockAdminStore) CreateCredentials(_ context.Context, arg db.CreateCredentialsParams) error {
	m.createCredCalledWith = &arg
	return m.createCredErr
}
func (m *mockAdminStore) CreateUserSecurityState(_ context.Context, _ pgtype.UUID) error {
	return m.userSecStateErr
}
func (m *mockAdminStore) ListUsers(_ context.Context, _ db.ListUsersParams) ([]db.User, error) {
	return m.usersList, m.listUsersErr
}
func (m *mockAdminStore) UpdateUser(_ context.Context, arg db.UpdateUserParams) (db.User, error) {
	m.updateUserCalledWith = &arg
	return m.updatedUser, m.updateUserErr
}
func (m *mockAdminStore) UpdateUserStatus(_ context.Context, arg db.UpdateUserStatusParams) (db.User, error) {
	m.updateStatusCalledWith = &arg
	return m.updatedStatusUser, m.updateStatusErr
}
func (m *mockAdminStore) RevokeAllUserRefreshTokens(_ context.Context, _ pgtype.UUID) error {
	return m.revokeAllRTErr
}
func (m *mockAdminStore) RevokeAllUserSessions(_ context.Context, _ pgtype.UUID) error {
	return m.revokeAllSessionsErr
}
func (m *mockAdminStore) AssignUserProjectRole(_ context.Context, arg db.AssignUserProjectRoleParams) error {
	m.assignRoleCalledWith = &arg
	return m.assignRoleErr
}
func (m *mockAdminStore) RemoveUserProjectRole(_ context.Context, arg db.RemoveUserProjectRoleParams) error {
	m.removeRoleCalledWith = &arg
	return m.removeRoleErr
}
func (m *mockAdminStore) InsertSecurityEvent(_ context.Context, arg db.InsertSecurityEventParams) error {
	m.eventInserted = &arg
	return m.insertEventErr
}
func (m *mockAdminStore) ListSecurityEvents(_ context.Context, _ db.ListSecurityEventsParams) ([]db.AuthSecurityEvent, error) {
	return m.eventsList, nil
}
func (m *mockAdminStore) ListSecurityEventsByUser(_ context.Context, _ db.ListSecurityEventsByUserParams) ([]db.AuthSecurityEvent, error) {
	return m.eventsList, nil
}
func (m *mockAdminStore) ListSecurityEventsByType(_ context.Context, _ db.ListSecurityEventsByTypeParams) ([]db.AuthSecurityEvent, error) {
	return m.eventsList, nil
}
func (m *mockAdminStore) CreateServiceAccount(_ context.Context, arg db.CreateServiceAccountParams) (db.ServiceAccount, error) {
	if m.createdSA.ID != "" {
		return m.createdSA, nil
	}
	return db.ServiceAccount{ID: arg.ID, ServiceName: arg.ServiceName, Status: "ACTIVE"}, nil
}
func (m *mockAdminStore) ListServiceAccounts(_ context.Context) ([]db.ServiceAccount, error) {
	return m.serviceAccounts, nil
}
func (m *mockAdminStore) UpdateServiceAccountStatus(_ context.Context, _ db.UpdateServiceAccountStatusParams) error {
	return nil
}

// buildAdminService construye un AdminService para pruebas.
func buildAdminService(t *testing.T, store adminStore, mode string) (*AdminService, *redis.Client) {
	t.Helper()
	keys := generateTestKeys(t)
	tokenSvc := NewTokenService(keys, 900)
	rdb := redis.NewClient(&redis.Options{Addr: "localhost:19999"}) // mock offline Redis client
	mailer := &mockMailer{}
	cfg := &platform.Config{TempPasswordMode: mode}
	return NewAdminService(store, rdb, tokenSvc, mailer, cfg), rdb
}

// ─────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────

func TestCreateUser_Success_SecureRandom(t *testing.T) {
	store := &mockAdminStore{
		userByEmailErr: errors.New("not found"), // email libre
		createdUser:    db.User{ID: newTestUID(t), Email: "new@example.com", Name: "Admin User", Status: "PENDING_PASSWORD_CHANGE"},
	}

	svc, rdb := buildAdminService(t, store, "SECURE_RANDOM")
	defer rdb.Close()

	result, err := svc.CreateUser(context.Background(), CreateUserParams{
		Email: "new@example.com",
		Name:  "Admin User",
	})

	if err != nil {
		t.Fatalf("CreateUser falló: %v", err)
	}

	if result.TempPassword == "" {
		t.Error("esperaba contraseña temporal generada")
	}
	if len(result.TempPassword) != 12 {
		t.Errorf("esperaba largo 12 en SECURE_RANDOM, got: %d", len(result.TempPassword))
	}
	if store.createUserCalledWith.Status != "PENDING_PASSWORD_CHANGE" {
		t.Errorf("estado incorrecto: %s", store.createUserCalledWith.Status)
	}
}

func TestCreateUser_Success_DevFixed_WithRut(t *testing.T) {
	rut := "19.283.472-3"
	store := &mockAdminStore{
		userByEmailErr: errors.New("not found"),
		createdUser:    db.User{ID: newTestUID(t), Email: "dev@example.com", Name: "Dev User", Rut: &rut},
	}

	svc, rdb := buildAdminService(t, store, "DEV_FIXED")
	defer rdb.Close()

	result, err := svc.CreateUser(context.Background(), CreateUserParams{
		Email: "dev@example.com",
		Name:  "Dev User",
		Rut:   &rut,
	})

	if err != nil {
		t.Fatalf("CreateUser falló: %v", err)
	}

	// Contraseña de RUT (primeros 4 dígitos numéricos de "19.283.472-3" -> "1928")
	if result.TempPassword != "1928" {
		t.Errorf("esperaba password '1928' en DEV_FIXED con RUT, got: %s", result.TempPassword)
	}
}

func TestCreateUser_Success_DevFixed_NoRut(t *testing.T) {
	store := &mockAdminStore{
		userByEmailErr: errors.New("not found"),
		createdUser:    db.User{ID: newTestUID(t), Email: "dev@example.com", Name: "Dev User"},
	}

	svc, rdb := buildAdminService(t, store, "DEV_FIXED")
	defer rdb.Close()

	result, err := svc.CreateUser(context.Background(), CreateUserParams{
		Email: "dev@example.com",
		Name:  "Dev User",
	})

	if err != nil {
		t.Fatalf("CreateUser falló: %v", err)
	}

	// Contraseña default cuando no hay RUT -> "1234"
	if result.TempPassword != "1234" {
		t.Errorf("esperaba password '1234' en DEV_FIXED sin RUT, got: %s", result.TempPassword)
	}
}

func TestCreateUser_EmailExists(t *testing.T) {
	store := &mockAdminStore{
		userByEmail: db.GetUserByEmailRow{ID: newTestUID(t), Email: "existing@example.com"},
	}

	svc, rdb := buildAdminService(t, store, "SECURE_RANDOM")
	defer rdb.Close()

	_, err := svc.CreateUser(context.Background(), CreateUserParams{
		Email: "existing@example.com",
		Name:  "Exist",
	})

	if !errors.Is(err, domain.ErrEmailAlreadyExists) {
		t.Errorf("esperaba ErrEmailAlreadyExists, got: %v", err)
	}
}

func TestDisableUser_Success(t *testing.T) {
	userID := newTestUID(t)
	store := &mockAdminStore{}

	svc, rdb := buildAdminService(t, store, "SECURE_RANDOM")
	defer rdb.Close()

	err := svc.DisableUser(context.Background(), pgUUIDToString(userID))
	if err != nil {
		t.Fatalf("DisableUser falló: %v", err)
	}

	if store.updateStatusCalledWith == nil || store.updateStatusCalledWith.Status != "DISABLED" {
		t.Error("No se cambió el estado del usuario a DISABLED")
	}
}

func TestAssignRole_Success(t *testing.T) {
	userID := newTestUID(t)
	byID := newTestUID(t)
	store := &mockAdminStore{}

	svc, rdb := buildAdminService(t, store, "SECURE_RANDOM")
	defer rdb.Close()

	err := svc.AssignRole(context.Background(), pgUUIDToString(userID), 10, 2, pgUUIDToString(byID))
	if err != nil {
		t.Fatalf("AssignRole falló: %v", err)
	}

	if store.assignRoleCalledWith == nil {
		t.Error("AssignUserProjectRole no fue llamado")
	}
	if store.assignRoleCalledWith.ProjectID != 10 || store.assignRoleCalledWith.RoleID != 2 {
		t.Error("Parámetros de asignación incorrectos")
	}
}

func TestRemoveRole_Success(t *testing.T) {
	userID := newTestUID(t)
	store := &mockAdminStore{}

	svc, rdb := buildAdminService(t, store, "SECURE_RANDOM")
	defer rdb.Close()

	err := svc.RemoveRole(context.Background(), pgUUIDToString(userID), 10, 2)
	if err != nil {
		t.Fatalf("RemoveRole falló: %v", err)
	}

	if store.removeRoleCalledWith == nil {
		t.Error("RemoveUserProjectRole no fue llamado")
	}
	if store.removeRoleCalledWith.ProjectID != 10 || store.removeRoleCalledWith.RoleID != 2 {
		t.Error("Parámetros de remoción incorrectos")
	}
}
