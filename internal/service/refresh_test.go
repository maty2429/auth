package service

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"auth-service/internal/db"
	"auth-service/internal/domain"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/redis/go-redis/v9"
)

// ─────────────────────────────────────────────
// Mock store para RefreshService
// ─────────────────────────────────────────────

type mockRefreshStore struct {
	rtByHash          db.RefreshToken
	rtByHashErr       error
	createdRT         db.RefreshToken
	createRTErr       error
	rotateRows        int64
	rotateRowsSet     bool
	rotateErr         error
	revokeErr         error
	revokeSessionsErr error
	sessionByID       db.Session
	sessionByIDErr    error
	client            db.Client
	clientErr         error
	userByID          db.User
	userByIDErr       error
	projectRoles      []db.GetUserProjectRolesRow
	projectRolesErr   error
	insertEventErr    error
	// Capturar llamadas para assertions
	rotateCalledWith *db.RotateRefreshTokenParams
	revokeCalledWith *pgtype.UUID
	eventInserted    *db.InsertSecurityEventParams
}

func (m *mockRefreshStore) GetRefreshTokenByHash(_ context.Context, _ string) (db.RefreshToken, error) {
	return m.rtByHash, m.rtByHashErr
}
func (m *mockRefreshStore) CreateRefreshToken(_ context.Context, _ db.CreateRefreshTokenParams) (db.RefreshToken, error) {
	return m.createdRT, m.createRTErr
}
func (m *mockRefreshStore) RotateRefreshToken(_ context.Context, arg db.RotateRefreshTokenParams) (int64, error) {
	m.rotateCalledWith = &arg
	if m.rotateRowsSet || m.rotateErr != nil {
		return m.rotateRows, m.rotateErr
	}
	return 1, nil
}
func (m *mockRefreshStore) RevokeRefreshFamily(_ context.Context, familyID pgtype.UUID) error {
	m.revokeCalledWith = &familyID
	return m.revokeErr
}
func (m *mockRefreshStore) RevokeAllUserSessions(_ context.Context, _ pgtype.UUID) error {
	return m.revokeSessionsErr
}
func (m *mockRefreshStore) GetSessionByID(_ context.Context, id pgtype.UUID) (db.Session, error) {
	if m.sessionByIDErr != nil {
		return db.Session{}, m.sessionByIDErr
	}
	if m.sessionByID.ID.Valid {
		return m.sessionByID, nil
	}
	return db.Session{ID: id, ClientID: "mobile_app", ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(24 * time.Hour), Valid: true}}, nil
}
func (m *mockRefreshStore) GetClient(_ context.Context, id string) (db.Client, error) {
	if m.clientErr != nil {
		return db.Client{}, m.clientErr
	}
	if m.client.ID != "" {
		return m.client, nil
	}
	return db.Client{ID: id, ClientType: "mobile", Status: "ACTIVE"}, nil
}
func (m *mockRefreshStore) GetUserByID(_ context.Context, _ pgtype.UUID) (db.User, error) {
	return m.userByID, m.userByIDErr
}
func (m *mockRefreshStore) GetUserProjectRoles(_ context.Context, _ pgtype.UUID) ([]db.GetUserProjectRolesRow, error) {
	return m.projectRoles, m.projectRolesErr
}
func (m *mockRefreshStore) InsertSecurityEvent(_ context.Context, arg db.InsertSecurityEventParams) error {
	m.eventInserted = &arg
	return m.insertEventErr
}

// ─────────────────────────────────────────────
// Helper: Redis real local o noop
// ─────────────────────────────────────────────

// newTestRedis devuelve un cliente Redis apuntando a localhost:6379 (dev).
// Si no conecta, usa un cliente desconectado (los tests de reuse detection
// verifican que el servicio sigue funcionando aunque Redis falle).
func newTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{
		Addr:     "localhost:6379",
		Password: "redis_password_dev",
		DB:       1, // DB 1 para tests, separado del DB 0 de dev
	})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Logf("Redis no disponible para tests (%v) — usando cliente desconectado", err)
		rdb.Close()
		// Devolver cliente que fallará silenciosamente (el service maneja Redis como best-effort)
		return redis.NewClient(&redis.Options{Addr: "localhost:19999"})
	}

	t.Cleanup(func() {
		// Limpiar claves de test al terminar
		_ = rdb.FlushDB(context.Background())
		rdb.Close()
	})

	return rdb
}

// ─────────────────────────────────────────────
// Helper: construir RefreshService de test
// ─────────────────────────────────────────────

func buildRefreshService(t *testing.T, store refreshStore) (*RefreshService, *redis.Client) {
	t.Helper()
	keys := generateTestKeys(t)
	tokenSvc := NewTokenService(keys, 900)
	rdb := newTestRedis(t)
	svc := NewRefreshService(store, rdb, tokenSvc)
	return svc, rdb
}

// newTestRefreshToken crea un db.RefreshToken ACTIVE para tests.
func newTestRefreshToken(t *testing.T, userID, sessionID pgtype.UUID) (db.RefreshToken, string) {
	t.Helper()
	rawToken := "test-raw-token-" + uuid.New().String()
	hash := HashToken(rawToken)
	familyID := newTestUID(t)
	rtID := newTestUID(t)

	rt := db.RefreshToken{
		ID:        rtID,
		SessionID: sessionID,
		UserID:    userID,
		FamilyID:  familyID,
		TokenHash: hash,
		Status:    "ACTIVE",
		ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(7 * 24 * time.Hour), Valid: true},
	}
	return rt, rawToken
}

// ─────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────

func TestRefresh_ActiveToken_Success(t *testing.T) {
	userID := newTestUID(t)
	sessionID := newTestUID(t)
	rt, rawToken := newTestRefreshToken(t, userID, sessionID)

	newRT := rt
	newRT.ID = newTestUID(t)
	newRT.TokenHash = HashToken("new-token-" + uuid.New().String())

	store := &mockRefreshStore{
		rtByHash:     rt,
		createdRT:    newRT,
		userByID:     db.User{ID: userID, Email: "u@e.com", Name: "User", Status: "ACTIVE"},
		projectRoles: []db.GetUserProjectRolesRow{{ProjectID: 10, RoleID: 2, ProjectSlug: "farm", ProjectName: "Farmacia", RoleName: "admin"}},
	}

	svc, _ := buildRefreshService(t, store)
	result, err := svc.Refresh(context.Background(), rawToken)

	if err != nil {
		t.Fatalf("Refresh esperaba nil error, got: %v", err)
	}
	if result.AccessToken == "" {
		t.Error("AccessToken vacío")
	}
	if result.RefreshToken == "" {
		t.Error("RefreshToken vacío")
	}
	if result.RefreshToken == rawToken {
		t.Error("RefreshToken debe ser diferente al token original")
	}
	if store.rotateCalledWith == nil {
		t.Error("RotateRefreshToken no fue llamado")
	}
}

func TestRefresh_ActiveTokenRotateRaceDetected(t *testing.T) {
	userID := newTestUID(t)
	sessionID := newTestUID(t)
	rt, rawToken := newTestRefreshToken(t, userID, sessionID)

	newRT := rt
	newRT.ID = newTestUID(t)
	newRT.TokenHash = HashToken("new-token-" + uuid.New().String())

	store := &mockRefreshStore{
		rtByHash:      rt,
		createdRT:     newRT,
		rotateRows:    0,
		rotateRowsSet: true,
		userByID:      db.User{ID: userID, Email: "u@e.com", Name: "User", Status: "ACTIVE"},
		projectRoles:  []db.GetUserProjectRolesRow{{ProjectID: 10, RoleID: 2, ProjectSlug: "farm", ProjectName: "Farmacia", RoleName: "admin"}},
	}

	svc, _ := buildRefreshService(t, store)
	_, err := svc.Refresh(context.Background(), rawToken)

	if !errors.Is(err, domain.ErrTokenReused) {
		t.Fatalf("esperaba ErrTokenReused ante carrera de rotación, got: %v", err)
	}
}

func TestRefresh_ExpiredToken(t *testing.T) {
	userID := newTestUID(t)
	sessionID := newTestUID(t)
	rt, rawToken := newTestRefreshToken(t, userID, sessionID)
	rt.ExpiresAt = pgtype.Timestamptz{Time: time.Now().Add(-1 * time.Hour), Valid: true}

	store := &mockRefreshStore{rtByHash: rt}
	svc, _ := buildRefreshService(t, store)
	_, err := svc.Refresh(context.Background(), rawToken)

	if !errors.Is(err, domain.ErrTokenExpired) {
		t.Errorf("esperaba ErrTokenExpired, got: %v", err)
	}
}

func TestRefresh_RevokedToken(t *testing.T) {
	userID := newTestUID(t)
	sessionID := newTestUID(t)
	rt, rawToken := newTestRefreshToken(t, userID, sessionID)
	rt.Status = "REVOKED"

	store := &mockRefreshStore{rtByHash: rt}
	svc, _ := buildRefreshService(t, store)
	_, err := svc.Refresh(context.Background(), rawToken)

	if !errors.Is(err, domain.ErrTokenRevoked) {
		t.Errorf("esperaba ErrTokenRevoked, got: %v", err)
	}
}

func TestRefresh_RotatedToken_OutsideGracePeriod_ReuseDetected(t *testing.T) {
	userID := newTestUID(t)
	sessionID := newTestUID(t)
	rt, rawToken := newTestRefreshToken(t, userID, sessionID)
	// Token ROTATED hace 2 minutos → fuera del grace period (60s)
	rt.Status = "ROTATED"
	rt.RotatedAt = pgtype.Timestamptz{Time: time.Now().Add(-2 * time.Minute), Valid: true}

	store := &mockRefreshStore{rtByHash: rt}
	svc, _ := buildRefreshService(t, store)
	_, err := svc.Refresh(context.Background(), rawToken)

	if !errors.Is(err, domain.ErrTokenReused) {
		t.Errorf("esperaba ErrTokenReused, got: %v", err)
	}
	if store.revokeCalledWith == nil {
		t.Error("RevokeRefreshFamily no fue llamado en reuse detection")
	}
	if store.eventInserted == nil {
		t.Error("InsertSecurityEvent no fue llamado en reuse detection")
	}
	if store.eventInserted != nil && store.eventInserted.EventType != "REFRESH_TOKEN_REUSE_DETECTED" {
		t.Errorf("evento incorrecto: %s", store.eventInserted.EventType)
	}
}

func TestRefresh_GracePeriod_IdempotentResponse(t *testing.T) {
	// Para este test necesitamos Redis disponible para simular el grace period
	rdb := newTestRedis(t)
	ctx := context.Background()

	// Verificar si Redis está disponible
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Skip("Redis no disponible — skipping grace period test")
	}

	userID := newTestUID(t)
	sessionID := newTestUID(t)
	rt, rawToken := newTestRefreshToken(t, userID, sessionID)
	rt.Status = "ROTATED"

	// Pre-cargar el grace payload en Redis (simulando que la rotación ya ocurrió)
	cacheKey := graceCacheKey(rt.TokenHash)
	payload := gracePayload{
		AccessToken:     "cached-access-token",
		RefreshTokenRaw: "cached-refresh-token",
		ExpiresIn:       900,
	}
	payloadBytes, _ := encodeGracePayload(payload)
	_ = rdb.Set(ctx, cacheKey, payloadBytes, gracePeriod)

	store := &mockRefreshStore{rtByHash: rt}
	keys := generateTestKeys(t)
	tokenSvc := NewTokenService(keys, 900)
	svc := NewRefreshService(store, rdb, tokenSvc)

	result, err := svc.Refresh(ctx, rawToken)
	if err != nil {
		t.Fatalf("Refresh con grace period esperaba nil error, got: %v", err)
	}
	if result.AccessToken != "cached-access-token" {
		t.Errorf("esperaba access token cacheado, got: %s", result.AccessToken)
	}
	if result.RefreshToken != "cached-refresh-token" {
		t.Errorf("esperaba refresh token cacheado, got: %s", result.RefreshToken)
	}
}

func TestRefresh_EmptyToken(t *testing.T) {
	store := &mockRefreshStore{}
	svc, _ := buildRefreshService(t, store)
	_, err := svc.Refresh(context.Background(), "")

	if !errors.Is(err, domain.ErrTokenInvalid) {
		t.Errorf("esperaba ErrTokenInvalid, got: %v", err)
	}
}

func TestRefresh_NotFound(t *testing.T) {
	store := &mockRefreshStore{rtByHashErr: errors.New("not found")}
	svc, _ := buildRefreshService(t, store)
	_, err := svc.Refresh(context.Background(), "nonexistent-token")

	if !errors.Is(err, domain.ErrTokenInvalid) {
		t.Errorf("esperaba ErrTokenInvalid, got: %v", err)
	}
}

// encodeGracePayload serializa un gracePayload a JSON para los tests.
func encodeGracePayload(p gracePayload) ([]byte, error) {
	return json.Marshal(p)
}
