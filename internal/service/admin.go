package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"strings"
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

// adminStore define los métodos de la capa de datos que AdminService necesita.
type adminStore interface {
	GetUserByID(ctx context.Context, id pgtype.UUID) (db.User, error)
	GetUserByEmail(ctx context.Context, email string) (db.GetUserByEmailRow, error)
	CreateUser(ctx context.Context, arg db.CreateUserParams) (db.User, error)
	CreateCredentials(ctx context.Context, arg db.CreateCredentialsParams) error
	CreateUserSecurityState(ctx context.Context, userID pgtype.UUID) error
	ListUsers(ctx context.Context, arg db.ListUsersParams) ([]db.User, error)
	UpdateUser(ctx context.Context, arg db.UpdateUserParams) (db.User, error)
	UpdateUserStatus(ctx context.Context, arg db.UpdateUserStatusParams) (db.User, error)
	RevokeAllUserRefreshTokens(ctx context.Context, userID pgtype.UUID) error
	RevokeAllUserSessions(ctx context.Context, userID pgtype.UUID) error
	AssignUserProjectRole(ctx context.Context, arg db.AssignUserProjectRoleParams) error
	RemoveUserProjectRole(ctx context.Context, arg db.RemoveUserProjectRoleParams) error
	InsertSecurityEvent(ctx context.Context, arg db.InsertSecurityEventParams) error
	ListSecurityEvents(ctx context.Context, arg db.ListSecurityEventsParams) ([]db.AuthSecurityEvent, error)
	ListSecurityEventsByUser(ctx context.Context, arg db.ListSecurityEventsByUserParams) ([]db.AuthSecurityEvent, error)
	ListSecurityEventsByType(ctx context.Context, arg db.ListSecurityEventsByTypeParams) ([]db.AuthSecurityEvent, error)
	CreateServiceAccount(ctx context.Context, arg db.CreateServiceAccountParams) (db.ServiceAccount, error)
	ListServiceAccounts(ctx context.Context) ([]db.ServiceAccount, error)
	UpdateServiceAccountStatus(ctx context.Context, arg db.UpdateServiceAccountStatusParams) error
}

// AdminService maneja la administración de usuarios y roles del sistema.
type AdminService struct {
	store    adminStore
	rdb      *redis.Client
	tokenSvc *TokenService
	mailer   platform.Mailer
	cfg      *platform.Config
	rdbKeys  platform.RedisKey
	pool     *pgxpool.Pool
}

// NewAdminService crea un AdminService.
func NewAdminService(store adminStore, rdb *redis.Client, tokenSvc *TokenService, mailer platform.Mailer, cfg *platform.Config, pools ...*pgxpool.Pool) *AdminService {
	var pool *pgxpool.Pool
	if len(pools) > 0 {
		pool = pools[0]
	}
	return &AdminService{
		store:    store,
		rdb:      rdb,
		tokenSvc: tokenSvc,
		mailer:   mailer,
		cfg:      cfg,
		rdbKeys:  platform.Keys,
		pool:     pool,
	}
}

func (s *AdminService) withTx(ctx context.Context, fn func(adminStore) error) error {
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
// User Management
// ─────────────────────────────────────────────

// CreateUserParams define los parámetros para crear un usuario.
type CreateUserParams struct {
	Email string
	Name  string
	Rut   *string
	Phone *string
}

// CreateUserResult contiene los datos del usuario creado y la contraseña temporal sin hashear.
type CreateUserResult struct {
	User         db.User
	TempPassword string
}

// CreateUser crea un usuario nuevo en estado PENDING_PASSWORD_CHANGE y con contraseña temporal.
func (s *AdminService) CreateUser(ctx context.Context, params CreateUserParams) (*CreateUserResult, error) {
	emailClean := strings.TrimSpace(strings.ToLower(params.Email))
	if emailClean == "" {
		return nil, errors.New("el email es requerido")
	}

	// 1. Verificar si el usuario ya existe
	_, err := s.store.GetUserByEmail(ctx, emailClean)
	if err == nil {
		return nil, domain.ErrEmailAlreadyExists
	}

	// 2. Determinar contraseña temporal según modo
	var tempPassword string
	if s.cfg.TempPasswordMode == "DEV_FIXED" {
		tempPassword = "1234"
		if params.Rut != nil && *params.Rut != "" {
			var clean []rune
			for _, r := range *params.Rut {
				if r >= '0' && r <= '9' {
					clean = append(clean, r)
				}
			}
			if len(clean) >= 4 {
				tempPassword = string(clean[:4])
			}
		}
	} else {
		tempPassword = generateSecureRandomPassword()
	}

	// Hashear contraseña temporal
	hash, err := HashPassword(tempPassword)
	if err != nil {
		return nil, fmt.Errorf("hashear contraseña temporal: %w", err)
	}

	var user db.User
	expiresAt := time.Now().Add(72 * time.Hour)
	err = s.withTx(ctx, func(store adminStore) error {
		var createErr error
		user, createErr = store.CreateUser(ctx, db.CreateUserParams{
			Email:  emailClean,
			Name:   params.Name,
			Rut:    params.Rut,
			Phone:  params.Phone,
			Status: string(domain.StatusPendingPasswordChange),
		})
		if createErr != nil {
			return fmt.Errorf("crear usuario en DB: %w", createErr)
		}
		if createErr = store.CreateCredentials(ctx, db.CreateCredentialsParams{
			UserID:                     user.ID,
			PasswordHash:               hash,
			PasswordAlgo:               "argon2id",
			PasswordParams:             []byte(`{"m":65536,"t":3,"p":2}`),
			MustChangePassword:         true,
			TemporaryPasswordExpiresAt: pgtype.Timestamptz{Time: expiresAt, Valid: true},
		}); createErr != nil {
			return fmt.Errorf("crear credenciales temporales: %w", createErr)
		}
		_ = store.CreateUserSecurityState(ctx, user.ID)
		_ = store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{
			EventType: "USER_CREATED",
			UserID:    user.ID,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	_ = s.mailer.SendTempPassword(ctx, user.Email, user.Name, tempPassword)

	slog.Info("usuario creado exitosamente por admin",
		"user_id", pgUUIDToString(user.ID),
		"email", user.Email,
	)

	return &CreateUserResult{
		User:         user,
		TempPassword: tempPassword,
	}, nil
}

// ListUsers devuelve la lista de usuarios con filtros y paginación.
func (s *AdminService) ListUsers(ctx context.Context, statusFilter, nameFilter string, limit, offset int32) ([]db.User, error) {
	if limit <= 0 {
		limit = 10
	}
	var sf pgtype.Text
	if statusFilter != "" {
		sf = pgtype.Text{String: statusFilter, Valid: true}
	}
	var nf pgtype.Text
	if nameFilter != "" {
		nf = pgtype.Text{String: nameFilter, Valid: true}
	}

	var status *string
	if sf.Valid {
		status = &sf.String
	}
	var name *string
	if nf.Valid {
		name = &nf.String
	}
	return s.store.ListUsers(ctx, db.ListUsersParams{
		Status: status,
		Name:   name,
		Limit:  limit,
		Offset: offset,
	})
}

// UpdateUserParams define campos para actualizar en PATCH /admin/users/{user_id}.
type UpdateUserParams struct {
	ID    string
	Name  string
	Rut   *string
	Phone *string
}

// UpdateUser actualiza los detalles básicos del usuario.
func (s *AdminService) UpdateUser(ctx context.Context, params UpdateUserParams) (db.User, error) {
	uid, err := uuid.Parse(params.ID)
	if err != nil {
		return db.User{}, domain.ErrTokenInvalid
	}
	pgUID := pgtype.UUID{Bytes: uid, Valid: true}

	return s.store.UpdateUser(ctx, db.UpdateUserParams{
		ID:    pgUID,
		Name:  params.Name,
		Rut:   params.Rut,
		Phone: params.Phone,
	})
}

// DisableUser deshabilita la cuenta de un usuario, revoca sus sesiones de forma
// inmediata y escribe el evento de invalidación en Redis.
func (s *AdminService) DisableUser(ctx context.Context, userIDStr string) error {
	uid, err := uuid.Parse(userIDStr)
	if err != nil {
		return domain.ErrTokenInvalid
	}
	pgUID := pgtype.UUID{Bytes: uid, Valid: true}

	err = s.withTx(ctx, func(store adminStore) error {
		if _, updateErr := store.UpdateUserStatus(ctx, db.UpdateUserStatusParams{
			ID:     pgUID,
			Status: string(domain.StatusDisabled),
		}); updateErr != nil {
			return fmt.Errorf("actualizar estado a DISABLED: %w", updateErr)
		}
		if revokeErr := store.RevokeAllUserRefreshTokens(ctx, pgUID); revokeErr != nil {
			return fmt.Errorf("revocar refresh tokens: %w", revokeErr)
		}
		if revokeErr := store.RevokeAllUserSessions(ctx, pgUID); revokeErr != nil {
			return fmt.Errorf("revocar sesiones: %w", revokeErr)
		}
		_ = store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{
			EventType: "USER_DISABLED",
			UserID:    pgUID,
		})
		return nil
	})
	if err != nil {
		return err
	}
	if ssoStore, ok := s.store.(interface{ RevokeAllBrowserSSOSessions(context.Context, pgtype.UUID) error }); ok { _ = ssoStore.RevokeAllBrowserSSOSessions(ctx, pgUID) }

	// 3. Invalidar inmediatamente en Redis
	invalidKey := s.rdbKeys.UserInvalidated(userIDStr)
	now := time.Now().UnixMilli()
	_ = s.rdb.Set(ctx, invalidKey, now, s.tokenSvc.accessTokenTTL).Err()

	slog.Info("cuenta de usuario deshabilitada por admin", "user_id", userIDStr)
	return nil
}

// EnableUser re-habilita la cuenta de un usuario poniéndola en ACTIVE.
func (s *AdminService) EnableUser(ctx context.Context, userIDStr string) error {
	uid, err := uuid.Parse(userIDStr)
	if err != nil {
		return domain.ErrTokenInvalid
	}
	pgUID := pgtype.UUID{Bytes: uid, Valid: true}

	_, err = s.store.UpdateUserStatus(ctx, db.UpdateUserStatusParams{
		ID:     pgUID,
		Status: string(domain.StatusActive),
	})
	if err != nil {
		return fmt.Errorf("actualizar estado a ACTIVE: %w", err)
	}
	_ = s.store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{
		EventType: "USER_ENABLED",
		UserID:    pgUID,
	})

	slog.Info("cuenta de usuario habilitada por admin", "user_id", userIDStr)
	return nil
}

// ─────────────────────────────────────────────
// Role Management
// ─────────────────────────────────────────────

// AssignRole asigna un rol de proyecto a un usuario.
func (s *AdminService) AssignRole(ctx context.Context, userIDStr string, projectID int32, roleID int16, assignedByStr string) error {
	uID, err := uuid.Parse(userIDStr)
	if err != nil {
		return domain.ErrTokenInvalid
	}
	pgUID := pgtype.UUID{Bytes: uID, Valid: true}

	var pgBy pgtype.UUID
	if assignedByStr != "" {
		byID, err := uuid.Parse(assignedByStr)
		if err == nil {
			pgBy = pgtype.UUID{Bytes: byID, Valid: true}
		}
	}

	err = s.withTx(ctx, func(store adminStore) error {
		if assignErr := store.AssignUserProjectRole(ctx, db.AssignUserProjectRoleParams{
			UserID:     pgUID,
			ProjectID:  projectID,
			RoleID:     roleID,
			AssignedBy: pgBy,
		}); assignErr != nil {
			return fmt.Errorf("asignar rol de proyecto: %w", assignErr)
		}
		_ = store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{
			EventType: "ROLE_ASSIGNED",
			UserID:    pgUID,
			ActorID:   pgBy,
			Metadata:  []byte(fmt.Sprintf(`{"project_id":%d,"role_id":%d}`, projectID, roleID)),
		})
		return nil
	})
	if err != nil {
		return err
	}

	// Al cambiar permisos, invalidamos los tokens actuales para que tengan que cargarlos de nuevo (check en Gateway)
	invalidKey := s.rdbKeys.UserInvalidated(userIDStr)
	now := time.Now().UnixMilli()
	_ = s.rdb.Set(ctx, invalidKey, now, s.tokenSvc.accessTokenTTL).Err()

	slog.Info("rol de proyecto asignado exitosamente",
		"user_id", userIDStr,
		"project_id", projectID,
		"role_id", roleID,
	)
	return nil
}

// RemoveRole remueve/deshabilita un rol de proyecto de un usuario.
func (s *AdminService) RemoveRole(ctx context.Context, userIDStr string, projectID int32, roleID int16) error {
	uID, err := uuid.Parse(userIDStr)
	if err != nil {
		return domain.ErrTokenInvalid
	}
	pgUID := pgtype.UUID{Bytes: uID, Valid: true}

	err = s.withTx(ctx, func(store adminStore) error {
		if removeErr := store.RemoveUserProjectRole(ctx, db.RemoveUserProjectRoleParams{
			UserID:    pgUID,
			ProjectID: projectID,
			RoleID:    roleID,
		}); removeErr != nil {
			return fmt.Errorf("remover rol de proyecto: %w", removeErr)
		}
		if revokeErr := store.RevokeAllUserRefreshTokens(ctx, pgUID); revokeErr != nil {
			return fmt.Errorf("revocar refresh tokens: %w", revokeErr)
		}
		if revokeErr := store.RevokeAllUserSessions(ctx, pgUID); revokeErr != nil {
			return fmt.Errorf("revocar sesiones: %w", revokeErr)
		}
		_ = store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{
			EventType: "ROLE_REMOVED",
			UserID:    pgUID,
			Metadata:  []byte(fmt.Sprintf(`{"project_id":%d,"role_id":%d}`, projectID, roleID)),
		})
		return nil
	})
	if err != nil {
		return err
	}

	// Invalidación de token inmediata por degradación de permisos
	invalidKey := s.rdbKeys.UserInvalidated(userIDStr)
	now := time.Now().UnixMilli()
	_ = s.rdb.Set(ctx, invalidKey, now, s.tokenSvc.accessTokenTTL).Err()

	slog.Info("rol de proyecto removido exitosamente",
		"user_id", userIDStr,
		"project_id", projectID,
		"role_id", roleID,
	)
	return nil
}

// ─────────────────────────────────────────────
// Helpers internos
// ─────────────────────────────────────────────

func generateSecureRandomPassword() string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = chars[b[i]%byte(len(chars))]
	}
	return string(b)
}

func (s *AdminService) ListSecurityEvents(ctx context.Context, userID, eventType string, limit, offset int32) ([]db.AuthSecurityEvent, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	if eventType != "" {
		return s.store.ListSecurityEventsByType(ctx, db.ListSecurityEventsByTypeParams{EventType: eventType, Limit: limit, Offset: offset})
	}
	if userID != "" {
		uid, err := uuid.Parse(userID)
		if err != nil {
			return nil, domain.ErrTokenInvalid
		}
		return s.store.ListSecurityEventsByUser(ctx, db.ListSecurityEventsByUserParams{
			UserID: pgtype.UUID{Bytes: uid, Valid: true},
			Limit:  limit,
			Offset: offset,
		})
	}
	return s.store.ListSecurityEvents(ctx, db.ListSecurityEventsParams{Limit: limit, Offset: offset})
}

type CreateServiceAccountParams struct {
	ID              string
	ServiceName     string
	Secret          string
	AllowedServices []string
	AllowedActions  []string
}

func (s *AdminService) CreateServiceAccount(ctx context.Context, params CreateServiceAccountParams) (db.ServiceAccount, error) {
	if params.ID == "" || params.ServiceName == "" || params.Secret == "" {
		return db.ServiceAccount{}, domain.ErrInvalidCredentials
	}
	hash, err := HashPassword(params.Secret)
	if err != nil {
		return db.ServiceAccount{}, err
	}
	return s.store.CreateServiceAccount(ctx, db.CreateServiceAccountParams{
		ID:              params.ID,
		ServiceName:     params.ServiceName,
		SecretHash:      hash,
		AllowedServices: params.AllowedServices,
		AllowedActions:  params.AllowedActions,
	})
}

func (s *AdminService) ListServiceAccounts(ctx context.Context) ([]db.ServiceAccount, error) {
	return s.store.ListServiceAccounts(ctx)
}

func (s *AdminService) UpdateServiceAccountStatus(ctx context.Context, id, status string) error {
	if id == "" || (status != "ACTIVE" && status != "DISABLED") {
		return domain.ErrAccessDenied
	}
	return s.store.UpdateServiceAccountStatus(ctx, db.UpdateServiceAccountStatusParams{ID: id, Status: status})
}
