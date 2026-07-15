package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"auth-service/internal/db"
	"auth-service/internal/domain"
	"auth-service/internal/platform"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

// gracePeriod es el tiempo en el que un refresh token ROTATED sigue siendo
// aceptado y devuelve la misma respuesta (idempotente) para evitar matar
// sesiones legítimas en caso de pérdida de red al hacer el refresh.
const gracePeriod = 60 * time.Second

// graceCacheKey construye la clave Redis para el grace period de un token dado.
// Formato: grace:{token_hash}
func graceCacheKey(tokenHash string) string {
	return "grace:" + tokenHash
}

// gracePayload es lo que se almacena en Redis durante el grace period.
// Contiene los tokens emitidos en la rotación original.
type gracePayload struct {
	AccessToken     string `json:"access_token"`
	RefreshTokenRaw string `json:"refresh_token"`
	ExpiresIn       int    `json:"expires_in"`
	ClientID        string `json:"client_id"`
	ClientType      string `json:"client_type"`
}

// ─────────────────────────────────────────────
// Interfaz del store
// ─────────────────────────────────────────────

// refreshStore es la interfaz mínima que RefreshService necesita.
type refreshStore interface {
	GetRefreshTokenByHash(ctx context.Context, tokenHash string) (db.RefreshToken, error)
	CreateRefreshToken(ctx context.Context, arg db.CreateRefreshTokenParams) (db.RefreshToken, error)
	RotateRefreshToken(ctx context.Context, arg db.RotateRefreshTokenParams) (int64, error)
	RevokeRefreshFamily(ctx context.Context, familyID pgtype.UUID) error
	RevokeAllUserSessions(ctx context.Context, userID pgtype.UUID) error
	GetSessionByID(ctx context.Context, id pgtype.UUID) (db.Session, error)
	GetClient(ctx context.Context, id string) (db.Client, error)
	GetUserByID(ctx context.Context, id pgtype.UUID) (db.User, error)
	GetUserProjectRoles(ctx context.Context, userID pgtype.UUID) ([]db.GetUserProjectRolesRow, error)
	InsertSecurityEvent(ctx context.Context, arg db.InsertSecurityEventParams) error
}

// ─────────────────────────────────────────────
// RefreshService
// ─────────────────────────────────────────────

// RefreshService gestiona la rotación de refresh tokens.
type RefreshService struct {
	store    refreshStore
	rdb      *redis.Client
	tokenSvc *TokenService
	rdbKeys  platform.RedisKey
	pool     *pgxpool.Pool
}

// NewRefreshService crea un RefreshService.
func NewRefreshService(store refreshStore, rdb *redis.Client, tokenSvc *TokenService, pools ...*pgxpool.Pool) *RefreshService {
	var pool *pgxpool.Pool
	if len(pools) > 0 {
		pool = pools[0]
	}
	return &RefreshService{
		store:    store,
		rdb:      rdb,
		tokenSvc: tokenSvc,
		rdbKeys:  platform.Keys,
		pool:     pool,
	}
}

func (s *RefreshService) withTx(ctx context.Context, fn func(refreshStore) error) error {
	queries, ok := s.store.(*db.Queries)
	if s.pool == nil || !ok {
		return fn(s.store)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func(tx pgx.Tx, ctx context.Context) {
		err := tx.Rollback(ctx)
		if err != nil {

		}
	}(tx, ctx)
	if err := fn(queries.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ─────────────────────────────────────────────
// DTOs
// ─────────────────────────────────────────────

// RefreshResult es la respuesta exitosa de Refresh.
type RefreshResult struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"` // token opaco raw, nuevo
	ExpiresIn    int    `json:"expires_in"`
	ClientID     string `json:"-"`
	ClientType   string `json:"-"`
}

// ─────────────────────────────────────────────
// Refresh
// ─────────────────────────────────────────────

// Refresh rota un refresh token opaco y emite un nuevo par de tokens.
//
// Estados del token y sus respuestas:
//
//   - ACTIVE   → rotación normal: emitir nuevos tokens, marcar viejo como ROTATED,
//     guardar grace payload en Redis, devolver nuevos tokens.
//
//   - ROTATED  → buscar en Redis el grace payload:
//
//   - Encontrado (< gracePeriod): respuesta idempotente con los mismos tokens.
//
//   - No encontrado (>= gracePeriod): REUSE DETECTED → revocar familia completa,
//     revocar todas las sesiones del usuario, escribir user_invalidated en Redis,
//     registrar evento REFRESH_TOKEN_REUSE_DETECTED, devolver 401.
//
//   - REVOKED  → 401 (la familia ya fue revocada previamente).
func (s *RefreshService) Refresh(ctx context.Context, refreshTokenRaw string) (*RefreshResult, error) {
	if refreshTokenRaw == "" {
		return nil, domain.ErrTokenInvalid
	}

	tokenHash := HashToken(refreshTokenRaw)

	// 1. Buscar el token en la BD
	rt, err := s.store.GetRefreshTokenByHash(ctx, tokenHash)
	if err != nil {
		// No encontrado: tratar como inválido (nunca revelar detalles)
		return nil, domain.ErrTokenInvalid
	}

	switch rt.Status {

	// ── REVOKED: familia ya comprometida ─────────────────────────
	case "REVOKED":
		slog.Warn("intento de uso de refresh token REVOKED",
			"token_hash_prefix", tokenHash[:8],
			"user_id", pgUUIDToString(rt.UserID),
		)
		return nil, domain.ErrTokenRevoked

	// ── ROTATED: verificar grace period ──────────────────────────
	case "ROTATED":
		return s.handleRotatedToken(ctx, rt, tokenHash)

	// ── ACTIVE: rotación normal ───────────────────────────────────
	case "ACTIVE":
		return s.rotateActiveToken(ctx, rt)

	default:
		return nil, domain.ErrTokenInvalid
	}
}

// handleRotatedToken gestiona el caso de un token ya ROTATED.
// Si está dentro del grace period devuelve la respuesta cacheada (idempotente).
// Si ya pasó el grace period → REUSE DETECTED.
func (s *RefreshService) handleRotatedToken(ctx context.Context, rt db.RefreshToken, tokenHash string) (*RefreshResult, error) {
	userIDStr := pgUUIDToString(rt.UserID)

	// Buscar en Redis el payload del grace period
	cacheKey := graceCacheKey(tokenHash)
	cached, err := s.rdb.Get(ctx, cacheKey).Result()
	if err == nil {
		// ✅ Grace period activo → respuesta idempotente
		var payload gracePayload
		if jsonErr := json.Unmarshal([]byte(cached), &payload); jsonErr == nil {
			slog.Info("refresh token en grace period — respuesta idempotente",
				"user_id", userIDStr,
			)
			return &RefreshResult{
				AccessToken:  payload.AccessToken,
				RefreshToken: payload.RefreshTokenRaw,
				ExpiresIn:    payload.ExpiresIn,
				ClientID:     payload.ClientID,
				ClientType:   payload.ClientType,
			}, nil
		}
	}

	// ❌ Grace period expirado → REUSE DETECTED
	slog.Warn("REFRESH_TOKEN_REUSE_DETECTED",
		"user_id", userIDStr,
		"family_id", pgUUIDToString(rt.FamilyID),
	)

	if err := s.withTx(ctx, func(store refreshStore) error {
		if revokeErr := store.RevokeRefreshFamily(ctx, rt.FamilyID); revokeErr != nil {
			return fmt.Errorf("revocar familia de refresh tokens: %w", revokeErr)
		}
		if revokeErr := store.RevokeAllUserSessions(ctx, rt.UserID); revokeErr != nil {
			return fmt.Errorf("revocar sesiones del usuario: %w", revokeErr)
		}
		_ = store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{
			EventType: "REFRESH_TOKEN_REUSE_DETECTED",
			UserID:    rt.UserID,
			SessionID: rt.SessionID,
			Metadata:  []byte(fmt.Sprintf(`{"family_id":"%s"}`, pgUUIDToString(rt.FamilyID))),
		})
		return nil
	}); err != nil {
		slog.Error("error persistiendo detección de reuso de refresh token", "error", err)
	}

	invalidKey := s.rdbKeys.UserInvalidated(userIDStr)
	now := time.Now().UnixMilli()
	if redisErr := s.rdb.Set(ctx, invalidKey, now, s.tokenSvc.accessTokenTTL).Err(); redisErr != nil {
		// No bloquear — loguear crítico y seguir
		slog.Error("CRÍTICO: fallo escribiendo user_invalidated en Redis",
			"user_id", userIDStr,
			"error", redisErr,
		)
	}

	return nil, domain.ErrTokenReused
}

// rotateActiveToken realiza la rotación normal de un token ACTIVE:
// 1. Crea nuevo refresh token (misma familia).
// 2. Marca el viejo como ROTATED.
// 3. Emite nuevo access token con los roles actuales.
// 4. Guarda el grace payload en Redis.
func (s *RefreshService) rotateActiveToken(ctx context.Context, rt db.RefreshToken) (*RefreshResult, error) {
	userIDStr := pgUUIDToString(rt.UserID)

	// Verificar que el token no ha expirado
	if rt.ExpiresAt.Valid && rt.ExpiresAt.Time.Before(time.Now()) {
		return nil, domain.ErrTokenExpired
	}

	// Obtener roles actuales del usuario (el nuevo access token refleja el estado actual)
	user, err := s.store.GetUserByID(ctx, rt.UserID)
	if err != nil {
		return nil, domain.ErrUserNotFound
	}
	if user.Status != string(domain.StatusActive) {
		return nil, domain.ErrAccountDisabled
	}
	session, err := s.store.GetSessionByID(ctx, rt.SessionID)
	if err != nil || session.RevokedAt.Valid || (session.ExpiresAt.Valid && session.ExpiresAt.Time.Before(time.Now())) {
		return nil, domain.ErrTokenRevoked
	}
	client, err := s.store.GetClient(ctx, session.ClientID)
	if err != nil || client.Status != "ACTIVE" {
		return nil, domain.ErrAccessDenied
	}

	roleRows, err := s.store.GetUserProjectRoles(ctx, rt.UserID)
	if err != nil {
		return nil, fmt.Errorf("obtener roles: %w", err)
	}

	tokenProjects := make([]domain.TokenProject, len(roleRows))
	for i, r := range roleRows {
		tokenProjects[i] = domain.TokenProject{ProjectID: r.ProjectID, RoleID: r.RoleID}
	}
	var tokenProjectID *int32
	var tokenRoleID *int16
	var globalRoles []int16
	if client.ClientType == "web" && client.ProjectID != nil {
		for _, r := range roleRows {
			if r.ProjectID == *client.ProjectID {
				tokenProjectID = new(r.ProjectID)
				tokenRoleID = new(r.RoleID)
				break
			}
		}
		if tokenProjectID == nil || tokenRoleID == nil {
			return nil, domain.ErrAccessDenied
		}
		tokenProjects = nil
	}
	if client.ClientType == "web" && client.RequiredGlobalRoleID != nil {
		globalStore, ok := s.store.(interface {
			GetUserGlobalRoleIDs(context.Context, pgtype.UUID) ([]int16, error)
		})
		if !ok {
			return nil, domain.ErrAccessDenied
		}
		globalRoles, err = globalStore.GetUserGlobalRoleIDs(ctx, rt.UserID)
		if err != nil || !containsRole(globalRoles, *client.RequiredGlobalRoleID) {
			return nil, domain.ErrAccessDenied
		}
		tokenProjects = nil
	}

	// Generar nuevo refresh token (misma familia)
	userUUID, err := uuid.FromBytes(rt.UserID.Bytes[:])
	if err != nil {
		return nil, fmt.Errorf("parsear user_id: %w", err)
	}

	// TTL conservativo: tomar el tiempo restante del token viejo
	refreshTTL := 7 * 24 * time.Hour
	if rt.ExpiresAt.Valid {
		remaining := time.Until(rt.ExpiresAt.Time)
		if remaining > 0 {
			refreshTTL = remaining
		}
	}

	sessionUUID, err := uuid.FromBytes(rt.SessionID.Bytes[:])
	if err != nil {
		return nil, fmt.Errorf("parsear session_id: %w", err)
	}

	newRTInfo, err := s.tokenSvc.IssueRefreshToken(sessionUUID, userUUID, refreshTTL)
	if err != nil {
		return nil, fmt.Errorf("generar nuevo refresh token: %w", err)
	}

	var newRT db.RefreshToken
	if err := s.withTx(ctx, func(store refreshStore) error {
		var createErr error
		newRT, createErr = store.CreateRefreshToken(ctx, db.CreateRefreshTokenParams{
			SessionID: rt.SessionID,
			UserID:    rt.UserID,
			FamilyID:  rt.FamilyID,
			TokenHash: newRTInfo.TokenHash,
			ExpiresAt: pgtype.Timestamptz{Time: newRTInfo.ExpiresAt, Valid: true},
		})
		if createErr != nil {
			return fmt.Errorf("persistir nuevo refresh token: %w", createErr)
		}
		rows, createErr := store.RotateRefreshToken(ctx, db.RotateRefreshTokenParams{
			ID:         rt.ID,
			ReplacedBy: newRT.ID,
		})
		if createErr != nil {
			return fmt.Errorf("marcar token como ROTATED: %w", createErr)
		}
		if rows != 1 {
			return domain.ErrTokenReused
		}
		return nil
	}); err != nil {
		return nil, err
	}

	// Emitir nuevo access token con los roles actuales
	newAccessToken, err := s.tokenSvc.IssueAccessToken(ctx, AccessTokenParams{
		UserID:      userIDStr,
		SessionID:   pgUUIDToString(rt.SessionID),
		ClientID:    session.ClientID,
		Projects:    tokenProjects,
		ProjectID:   tokenProjectID,
		RoleID:      tokenRoleID,
		GlobalRoles: globalRoles,
	})
	if err != nil {
		return nil, fmt.Errorf("emitir access token: %w", err)
	}

	expiresIn := int(s.tokenSvc.accessTokenTTL.Seconds())

	// Guardar grace payload en Redis (TTL = gracePeriod)
	// Si Redis falla, el refresh sigue funcionando — solo se pierde la protección de grace period
	payload := gracePayload{
		AccessToken:     newAccessToken,
		RefreshTokenRaw: newRTInfo.TokenRaw,
		ExpiresIn:       expiresIn,
		ClientID:        client.ID,
		ClientType:      client.ClientType,
	}
	if data, marshalErr := json.Marshal(payload); marshalErr == nil {
		// La clave es el hash del token ANTERIOR: es el que reintentará el cliente.
		cacheKey := graceCacheKey(rt.TokenHash)
		if redisErr := s.rdb.Set(ctx, cacheKey, data, gracePeriod).Err(); redisErr != nil {
			slog.Warn("fallo guardando grace period en Redis", "error", redisErr)
		}
	}

	slog.Info("refresh token rotado correctamente", "user_id", userIDStr)

	return &RefreshResult{
		AccessToken:  newAccessToken,
		RefreshToken: newRTInfo.TokenRaw,
		ExpiresIn:    expiresIn,
		ClientID:     client.ID,
		ClientType:   client.ClientType,
	}, nil
}
