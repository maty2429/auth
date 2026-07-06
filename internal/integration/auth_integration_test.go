//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"auth-service/internal/db"
	"auth-service/internal/domain"
	"auth-service/internal/platform"
	"auth-service/internal/service"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("AUTH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AUTH_TEST_DATABASE_URL no definido")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var pool *pgxpool.Pool
	var err error
	for i := 0; i < 30; i++ {
		pool, err = pgxpool.New(ctx, dsn)
		if err == nil && pool.Ping(ctx) == nil {
			return pool
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("Postgres de integración no disponible: %v", err)
	return nil
}

func testRedis(t *testing.T) *redis.Client {
	t.Helper()
	dbNum, _ := strconv.Atoi(os.Getenv("AUTH_TEST_REDIS_DB"))
	rdb := redis.NewClient(&redis.Options{
		Addr:     envOr("AUTH_TEST_REDIS_ADDR", "localhost:6379"),
		Password: os.Getenv("AUTH_TEST_REDIS_PASSWORD"),
		DB:       dbNum,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var err error
	for i := 0; i < 30; i++ {
		err = rdb.Ping(ctx).Err()
		if err == nil {
			_ = rdb.FlushDB(ctx).Err()
			return rdb
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("Redis de integración no disponible: %v", err)
	return nil
}

func resetDB(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	down, err := os.ReadFile("../../migrations/0001_init.down.sql")
	if err != nil {
		t.Fatalf("leer migración down: %v", err)
	}
	up, err := os.ReadFile("../../migrations/0001_init.up.sql")
	if err != nil {
		t.Fatalf("leer migración up: %v", err)
	}
	if _, err := pool.Exec(ctx, string(down)); err != nil {
		t.Fatalf("aplicar migración down: %v", err)
	}
	if _, err := pool.Exec(ctx, string(up)); err != nil {
		t.Fatalf("aplicar migración up: %v", err)
	}
}

func testTokenService(t *testing.T) *service.TokenService {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generar RSA: %v", err)
	}
	return service.NewTokenService(&platform.RSAKeys{
		PrivateKey: priv,
		PublicKey:  &priv.PublicKey,
		KID:        "integration-key",
	}, 900)
}

func TestMigrationSmoke(t *testing.T) {
	pool := testPool(t)
	defer pool.Close()
	resetDB(t, pool)

	ctx := context.Background()
	assertCount(t, pool, ctx, "roles", 6)
	assertCount(t, pool, ctx, "projects", 2)
	assertCount(t, pool, ctx, "clients", 4)
}

func TestRefreshReuseInvalidatesUser(t *testing.T) {
	pool := testPool(t)
	defer pool.Close()
	resetDB(t, pool)
	rdb := testRedis(t)
	defer rdb.Close()

	ctx := context.Background()
	q := db.New(pool)
	tokenSvc := testTokenService(t)
	user := createActiveUser(t, ctx, q, "reuse@example.com")
	session := createSessionAndRefreshSubject(t, ctx, q, tokenSvc, user.ID)
	refreshSvc := service.NewRefreshService(q, rdb, tokenSvc, pool)

	result, err := refreshSvc.Refresh(ctx, session.rawRefresh)
	if err != nil {
		t.Fatalf("refresh inicial: %v", err)
	}
	if result.RefreshToken == "" || result.AccessToken == "" {
		t.Fatal("refresh inicial no emitió ambos tokens")
	}

	_ = rdb.Del(ctx, "grace:"+service.HashToken(session.rawRefresh)).Err()
	_, err = refreshSvc.Refresh(ctx, session.rawRefresh)
	if !errors.Is(err, domain.ErrTokenReused) {
		t.Fatalf("esperaba ErrTokenReused, got: %v", err)
	}

	userID := pgUUIDString(user.ID)
	if val := rdb.Get(ctx, platform.Keys.UserInvalidated(userID)).Val(); val == "" {
		t.Fatal("user_invalidated no fue escrito en Redis")
	}
	var revoked int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE family_id = $1 AND status = 'REVOKED'`, session.familyID).Scan(&revoked); err != nil {
		t.Fatalf("contar refresh revocados: %v", err)
	}
	if revoked == 0 {
		t.Fatal("la familia de refresh tokens no quedó revocada")
	}
}

func TestDisableUserRevokesAndInvalidates(t *testing.T) {
	pool := testPool(t)
	defer pool.Close()
	resetDB(t, pool)
	rdb := testRedis(t)
	defer rdb.Close()

	ctx := context.Background()
	q := db.New(pool)
	tokenSvc := testTokenService(t)
	user := createActiveUser(t, ctx, q, "disabled@example.com")
	session := createSessionAndRefreshSubject(t, ctx, q, tokenSvc, user.ID)
	adminSvc := service.NewAdminService(q, rdb, tokenSvc, platform.NewNoopMailer(), &platform.Config{TempPasswordMode: "SECURE_RANDOM"}, pool)

	if err := adminSvc.DisableUser(ctx, pgUUIDString(user.ID)); err != nil {
		t.Fatalf("DisableUser: %v", err)
	}

	updated, err := q.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if updated.Status != string(domain.StatusDisabled) {
		t.Fatalf("estado esperado DISABLED, got %s", updated.Status)
	}
	if val := rdb.Get(ctx, platform.Keys.UserInvalidated(pgUUIDString(user.ID))).Val(); val == "" {
		t.Fatal("user_invalidated no fue escrito en Redis")
	}
	var revokedSession bool
	if err := pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM sessions WHERE id = $1`, session.sessionID).Scan(&revokedSession); err != nil {
		t.Fatalf("consultar sesión revocada: %v", err)
	}
	if !revokedSession {
		t.Fatal("la sesión no quedó revocada")
	}
}

type refreshSubject struct {
	sessionID  pgtype.UUID
	familyID   pgtype.UUID
	rawRefresh string
}

func createActiveUser(t *testing.T, ctx context.Context, q *db.Queries, email string) db.User {
	t.Helper()
	user, err := q.CreateUser(ctx, db.CreateUserParams{
		Email:  email,
		Name:   "Integration User",
		Status: string(domain.StatusActive),
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	hash, err := service.HashPassword("integration-password-123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := q.CreateCredentials(ctx, db.CreateCredentialsParams{
		UserID:             user.ID,
		PasswordHash:       hash,
		PasswordAlgo:       "argon2id",
		PasswordParams:     []byte(`{"m":65536,"t":3,"p":2}`),
		MustChangePassword: false,
	}); err != nil {
		t.Fatalf("CreateCredentials: %v", err)
	}
	if err := q.AssignUserProjectRole(ctx, db.AssignUserProjectRoleParams{
		UserID:    user.ID,
		ProjectID: 10,
		RoleID:    2,
	}); err != nil {
		t.Fatalf("AssignUserProjectRole: %v", err)
	}
	return user
}

func createSessionAndRefreshSubject(t *testing.T, ctx context.Context, q *db.Queries, tokenSvc *service.TokenService, userID pgtype.UUID) refreshSubject {
	t.Helper()
	session, err := q.CreateSession(ctx, db.CreateSessionParams{
		UserID:    userID,
		ClientID:  "mobile_app",
		ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(24 * time.Hour), Valid: true},
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	userUUID, err := uuid.FromBytes(userID.Bytes[:])
	if err != nil {
		t.Fatalf("parse user UUID: %v", err)
	}
	sessionUUID, err := uuid.FromBytes(session.ID.Bytes[:])
	if err != nil {
		t.Fatalf("parse session UUID: %v", err)
	}
	rt, err := tokenSvc.IssueRefreshToken(sessionUUID, userUUID, time.Hour)
	if err != nil {
		t.Fatalf("IssueRefreshToken: %v", err)
	}
	familyID := pgtype.UUID{Bytes: rt.FamilyID, Valid: true}
	if _, err := q.CreateRefreshToken(ctx, db.CreateRefreshTokenParams{
		SessionID: session.ID,
		UserID:    userID,
		FamilyID:  familyID,
		TokenHash: rt.TokenHash,
		ExpiresAt: pgtype.Timestamptz{Time: rt.ExpiresAt, Valid: true},
	}); err != nil {
		t.Fatalf("CreateRefreshToken: %v", err)
	}
	return refreshSubject{
		sessionID:  session.ID,
		familyID:   familyID,
		rawRefresh: rt.TokenRaw,
	}
}

func assertCount(t *testing.T, pool *pgxpool.Pool, ctx context.Context, table string, want int) {
	t.Helper()
	var got int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&got); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	if got != want {
		t.Fatalf("count %s: got %d, want %d", table, got, want)
	}
}

func pgUUIDString(id pgtype.UUID) string {
	u, err := uuid.FromBytes(id.Bytes[:])
	if err != nil {
		return ""
	}
	return u.String()
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
