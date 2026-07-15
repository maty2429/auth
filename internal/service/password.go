package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

// passwordStore define los métodos de la capa de datos que PasswordService necesita.
type passwordStore interface {
	GetUserByID(ctx context.Context, id pgtype.UUID) (db.User, error)
	GetUserByEmail(ctx context.Context, email string) (db.GetUserByEmailRow, error)
	GetClient(ctx context.Context, id string) (db.Client, error)
	GetCredentialsByUserID(ctx context.Context, userID pgtype.UUID) (db.Credential, error)
	UpdateCredentials(ctx context.Context, arg db.UpdateCredentialsParams) error
	UpdateUserStatus(ctx context.Context, arg db.UpdateUserStatusParams) (db.User, error)
	CreateSession(ctx context.Context, arg db.CreateSessionParams) (db.Session, error)
	CreateRefreshToken(ctx context.Context, arg db.CreateRefreshTokenParams) (db.RefreshToken, error)
	GetUserProjectRoles(ctx context.Context, userID pgtype.UUID) ([]db.GetUserProjectRolesRow, error)
	CreateRecoveryToken(ctx context.Context, arg db.CreateRecoveryTokenParams) error
	GetRecoveryTokenByHash(ctx context.Context, tokenHash string) (db.PasswordRecoveryToken, error)
	MarkRecoveryTokenUsed(ctx context.Context, id pgtype.UUID) error
	RevokeAllUserRefreshTokens(ctx context.Context, userID pgtype.UUID) error
	RevokeAllUserSessions(ctx context.Context, userID pgtype.UUID) error
	InsertSecurityEvent(ctx context.Context, arg db.InsertSecurityEventParams) error
}

// PasswordService maneja el cambio y la recuperación de contraseñas.
type PasswordService struct {
	store    passwordStore
	rdb      *redis.Client
	tokenSvc *TokenService
	mailer   platform.Mailer
	rdbKeys  platform.RedisKey
	pool     *pgxpool.Pool
}

// NewPasswordService crea un PasswordService.
func NewPasswordService(store passwordStore, rdb *redis.Client, tokenSvc *TokenService, mailer platform.Mailer, pools ...*pgxpool.Pool) *PasswordService {
	var pool *pgxpool.Pool
	if len(pools) > 0 {
		pool = pools[0]
	}
	return &PasswordService{
		store:    store,
		rdb:      rdb,
		tokenSvc: tokenSvc,
		mailer:   mailer,
		rdbKeys:  platform.Keys,
		pool:     pool,
	}
}

func (s *PasswordService) withTx(ctx context.Context, fn func(passwordStore) error) error {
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
// ChangePassword (cuando ya está autenticado)
// ─────────────────────────────────────────────

// ChangePassword cambia la contraseña de un usuario autenticado tras validar la contraseña actual.
func (s *PasswordService) ChangePassword(ctx context.Context, userIDStr, oldPassword, newPassword string) error {
	if !isStrongPassword(newPassword) {
		return domain.ErrWeakPassword
	}
	uid, err := uuid.Parse(userIDStr)
	if err != nil {
		return domain.ErrTokenInvalid
	}
	pgUID := pgtype.UUID{Bytes: uid, Valid: true}

	user, err := s.store.GetUserByID(ctx, pgUID)
	if err != nil {
		return domain.ErrUserNotFound
	}

	cred, err := s.store.GetCredentialsByUserID(ctx, pgUID)
	if err != nil {
		return domain.ErrInvalidCredentials
	}

	// 1. Validar la contraseña antigua
	if !verifyArgon2id(oldPassword, cred.PasswordHash) {
		return domain.ErrInvalidCredentials
	}

	// 2. Hashear la nueva contraseña
	newHash, err := HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hashear nueva contraseña: %w", err)
	}

	err = s.withTx(ctx, func(store passwordStore) error {
		if updateErr := store.UpdateCredentials(ctx, db.UpdateCredentialsParams{
			UserID:             pgUID,
			PasswordHash:       newHash,
			PasswordAlgo:       "argon2id",
			PasswordParams:     []byte(`{"m":65536,"t":3,"p":2}`),
			MustChangePassword: false,
		}); updateErr != nil {
			return fmt.Errorf("actualizar credenciales: %w", updateErr)
		}
		if revokeErr := store.RevokeAllUserRefreshTokens(ctx, pgUID); revokeErr != nil {
			return fmt.Errorf("revocar refresh tokens: %w", revokeErr)
		}
		if revokeErr := store.RevokeAllUserSessions(ctx, pgUID); revokeErr != nil {
			return fmt.Errorf("revocar sesiones: %w", revokeErr)
		}
		_ = store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{
			EventType: "PASSWORD_CHANGED",
			UserID:    pgUID,
		})
		return nil
	})
	if err != nil {
		return err
	}
	if ssoStore, ok := s.store.(interface{ RevokeAllBrowserSSOSessions(context.Context, pgtype.UUID) error }); ok { _ = ssoStore.RevokeAllBrowserSSOSessions(ctx, pgUID) }

	invalidKey := s.rdbKeys.UserInvalidated(userIDStr)
	now := time.Now().UnixMilli()
	_ = s.rdb.Set(ctx, invalidKey, now, s.tokenSvc.accessTokenTTL).Err()

	// 6. Enviar alerta de correo
	_ = s.mailer.SendPasswordChangedAlert(ctx, user.Email, user.Name)

	return nil
}

// ─────────────────────────────────────────────
// ChangePasswordRequired (login inicial)
// ─────────────────────────────────────────────

// ChangePasswordRequired procesa el primer cambio obligatorio de contraseña temporal.
// Cambia la contraseña, pasa al usuario a ACTIVE y emite tokens de sesión directamente.
func (s *PasswordService) ChangePasswordRequired(ctx context.Context, userIDStr, newPassword, clientID string) (*LoginResult, error) {
	if !isStrongPassword(newPassword) {
		return nil, domain.ErrWeakPassword
	}
	if clientID == "" {
		clientID = "mobile_app"
	}
	client, err := s.store.GetClient(ctx, clientID)
	if err != nil || client.Status != "ACTIVE" {
		return nil, domain.ErrAccessDenied
	}

	uid, err := uuid.Parse(userIDStr)
	if err != nil {
		return nil, domain.ErrTokenInvalid
	}
	pgUID := pgtype.UUID{Bytes: uid, Valid: true}

	user, err := s.store.GetUserByID(ctx, pgUID)
	if err != nil {
		return nil, domain.ErrUserNotFound
	}

	if user.Status != string(domain.StatusPendingPasswordChange) {
		return nil, errors.New("el usuario no requiere cambio obligatorio de contraseña")
	}
	cred, err := s.store.GetCredentialsByUserID(ctx, pgUID)
	if err != nil {
		return nil, domain.ErrInvalidCredentials
	}
	if cred.TemporaryPasswordExpiresAt.Valid && cred.TemporaryPasswordExpiresAt.Time.Before(time.Now()) {
		return nil, domain.ErrPasswordExpired
	}

	// 1. Hashear la nueva contraseña
	newHash, err := HashPassword(newPassword)
	if err != nil {
		return nil, fmt.Errorf("hashear nueva contraseña: %w", err)
	}

	// 2. Obtener roles del usuario para emitir el token de sesión
	roleRows, err := s.store.GetUserProjectRoles(ctx, pgUID)
	if err != nil {
		return nil, fmt.Errorf("obtener roles: %w", err)
	}

	projects := make([]ProjectRole, len(roleRows))
	tokenProjects := make([]domain.TokenProject, len(roleRows))
	for i, r := range roleRows {
		projects[i] = ProjectRole{
			ProjectID:   r.ProjectID,
			ProjectSlug: r.ProjectSlug,
			ProjectName: r.ProjectName,
			RoleID:      r.RoleID,
			RoleName:    r.RoleName,
		}
		tokenProjects[i] = domain.TokenProject{
			ProjectID: r.ProjectID,
			RoleID:    r.RoleID,
		}
	}
	var tokenProjectID *int32
	var tokenRoleID *int16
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

	// 3. Crear sesión y refresh token dentro de la misma transacción que activa la cuenta.
	sessionTTL := 7 * 24 * time.Hour
	if client.ClientType == "web" {
		sessionTTL = 24 * time.Hour
	}
	userUUID, err := uuid.FromBytes(user.ID.Bytes[:])
	if err != nil {
		return nil, fmt.Errorf("parsear user_id: %w", err)
	}
	var session db.Session
	var rtInfo *domain.RefreshTokenInfo
	err = s.withTx(ctx, func(store passwordStore) error {
		if updateErr := store.UpdateCredentials(ctx, db.UpdateCredentialsParams{
			UserID:             pgUID,
			PasswordHash:       newHash,
			PasswordAlgo:       "argon2id",
			PasswordParams:     []byte(`{"m":65536,"t":3,"p":2}`),
			MustChangePassword: false,
		}); updateErr != nil {
			return fmt.Errorf("actualizar credenciales: %w", updateErr)
		}
		if _, updateErr := store.UpdateUserStatus(ctx, db.UpdateUserStatusParams{
			ID:     pgUID,
			Status: string(domain.StatusActive),
		}); updateErr != nil {
			return fmt.Errorf("actualizar estado de usuario: %w", updateErr)
		}
		var sessionErr error
		session, sessionErr = store.CreateSession(ctx, db.CreateSessionParams{
			UserID:    pgUID,
			ClientID:  clientID,
			ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(sessionTTL), Valid: true},
		})
		if sessionErr != nil {
			return fmt.Errorf("crear sesión: %w", sessionErr)
		}
		sessionUUID, parseErr := uuid.FromBytes(session.ID.Bytes[:])
		if parseErr != nil {
			return fmt.Errorf("parsear session_id: %w", parseErr)
		}
		rtInfo, sessionErr = s.tokenSvc.IssueRefreshToken(sessionUUID, userUUID, sessionTTL)
		if sessionErr != nil {
			return fmt.Errorf("generar refresh token: %w", sessionErr)
		}
		familyUUID := pgtype.UUID{Bytes: rtInfo.FamilyID, Valid: true}
		if _, sessionErr = store.CreateRefreshToken(ctx, db.CreateRefreshTokenParams{
			SessionID: session.ID,
			UserID:    pgUID,
			FamilyID:  familyUUID,
			TokenHash: rtInfo.TokenHash,
			ExpiresAt: pgtype.Timestamptz{Time: rtInfo.ExpiresAt, Valid: true},
		}); sessionErr != nil {
			return fmt.Errorf("persistir refresh token: %w", sessionErr)
		}
		_ = store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{
			EventType: "PASSWORD_CHANGED",
			UserID:    pgUID,
			SessionID: session.ID,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	// 7. Emitir access token
	accessToken, err := s.tokenSvc.IssueAccessToken(ctx, AccessTokenParams{
		UserID:    userIDStr,
		SessionID: pgUUIDToString(session.ID),
		ClientID:  clientID,
		Projects:  tokenProjects,
		ProjectID: tokenProjectID,
		RoleID:    tokenRoleID,
	})
	if err != nil {
		return nil, fmt.Errorf("emitir access token: %w", err)
	}

	// 8. Enviar alerta
	_ = s.mailer.SendPasswordChangedAlert(ctx, user.Email, user.Name)

	return &LoginResult{
		AccessToken:  accessToken,
		RefreshToken: rtInfo.TokenRaw,
		ExpiresIn:    int(s.tokenSvc.accessTokenTTL.Seconds()),
		UserID:       userIDStr,
		Email:        user.Email,
		Name:         user.Name,
		Status:       string(domain.StatusActive),
		Projects:     projects,
		ClientID:     client.ID,
		ClientType:   client.ClientType,
	}, nil
}

// ─────────────────────────────────────────────
// Recovery Flow (Recuperación de contraseña)
// ─────────────────────────────────────────────

// StartRecovery genera un token de recuperación y simula el envío del correo.
// Retorna nil siempre (éxito silencioso) para evitar enumeración de usuarios.
func (s *PasswordService) StartRecovery(ctx context.Context, email string) error {
	userRow, err := s.store.GetUserByEmail(ctx, email)
	if err != nil {
		slog.Info("start recovery: email no registrado (silent success)", "email", email)
		return nil
	}

	// Si la cuenta no está activa, no enviamos token
	if userRow.Status != string(domain.StatusActive) {
		slog.Warn("start recovery: intento de recuperación para cuenta no activa",
			"email", email, "status", userRow.Status)
		return nil
	}

	// 1. Generar token opaco seguro (32 bytes hex)
	rawBytes := make([]byte, 32)
	if _, randErr := rand.Read(rawBytes); randErr != nil {
		return fmt.Errorf("generar token de recuperación: %w", randErr)
	}
	tokenRaw := hex.EncodeToString(rawBytes)

	// 2. Hashear el token para guardarlo en la base de datos
	hash := sha256.Sum256([]byte(tokenRaw))
	tokenHash := hex.EncodeToString(hash[:])

	// 3. Guardar en DB con TTL de 20 minutos
	expiresAt := time.Now().Add(20 * time.Minute)
	err = s.store.CreateRecoveryToken(ctx, db.CreateRecoveryTokenParams{
		UserID:    userRow.ID,
		TokenHash: tokenHash,
		ExpiresAt: pgtype.Timestamptz{Time: expiresAt, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("guardar token de recuperación: %w", err)
	}

	// 4. Enviar correo con el link
	resetLink := fmt.Sprintf("http://localhost:8080/auth/password/recovery/confirm?token=%s", tokenRaw)
	_ = s.mailer.SendPasswordResetLink(ctx, userRow.Email, userRow.Name, resetLink)

	slog.Info("start recovery: link de recuperación generado con éxito",
		"user_id", pgUUIDToString(userRow.ID))

	return nil
}

// ConfirmRecovery valida el token de recuperación y cambia la contraseña.
// Al completarse, revoca todas las sesiones y refresh tokens del usuario.
func (s *PasswordService) ConfirmRecovery(ctx context.Context, tokenRaw, newPassword string) error {
	if tokenRaw == "" {
		return domain.ErrTokenInvalid
	}
	if !isStrongPassword(newPassword) {
		return domain.ErrWeakPassword
	}

	hash := sha256.Sum256([]byte(tokenRaw))
	tokenHash := hex.EncodeToString(hash[:])

	// 1. Buscar token en DB
	tokenRow, err := s.store.GetRecoveryTokenByHash(ctx, tokenHash)
	if err != nil {
		return domain.ErrTokenInvalid
	}

	// 2. Validaciones
	if tokenRow.UsedAt.Valid {
		return domain.ErrTokenInvalid
	}
	if tokenRow.ExpiresAt.Valid && tokenRow.ExpiresAt.Time.Before(time.Now()) {
		return domain.ErrTokenExpired
	}

	// 3. Obtener usuario
	user, err := s.store.GetUserByID(ctx, tokenRow.UserID)
	if err != nil {
		return domain.ErrUserNotFound
	}

	// 4. Hashear nueva contraseña
	newHash, err := HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hashear nueva contraseña: %w", err)
	}

	err = s.withTx(ctx, func(store passwordStore) error {
		if updateErr := store.UpdateCredentials(ctx, db.UpdateCredentialsParams{
			UserID:             tokenRow.UserID,
			PasswordHash:       newHash,
			PasswordAlgo:       "argon2id",
			PasswordParams:     []byte(`{"m":65536,"t":3,"p":2}`),
			MustChangePassword: false,
		}); updateErr != nil {
			return fmt.Errorf("actualizar credenciales: %w", updateErr)
		}
		if markErr := store.MarkRecoveryTokenUsed(ctx, tokenRow.ID); markErr != nil {
			return fmt.Errorf("marcar token de recuperación usado: %w", markErr)
		}
		if revokeErr := store.RevokeAllUserRefreshTokens(ctx, tokenRow.UserID); revokeErr != nil {
			return fmt.Errorf("revocar refresh tokens: %w", revokeErr)
		}
		if revokeErr := store.RevokeAllUserSessions(ctx, tokenRow.UserID); revokeErr != nil {
			return fmt.Errorf("revocar sesiones: %w", revokeErr)
		}
		_ = store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{
			EventType: "PASSWORD_RESET_COMPLETED",
			UserID:    tokenRow.UserID,
		})
		return nil
	})
	if err != nil {
		return err
	}

	userIDStr := pgUUIDToString(tokenRow.UserID)
	invalidKey := s.rdbKeys.UserInvalidated(userIDStr)
	now := time.Now().UnixMilli()
	_ = s.rdb.Set(ctx, invalidKey, now, s.tokenSvc.accessTokenTTL).Err()

	_ = s.mailer.SendPasswordChangedAlert(ctx, user.Email, user.Name)

	return nil
}

func isStrongPassword(password string) bool {
	return len(password) >= 12
}
