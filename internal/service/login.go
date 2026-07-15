package service

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"auth-service/internal/db"
	"auth-service/internal/domain"
	"auth-service/internal/platform"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/argon2"
)

// ─────────────────────────────────────────────
// Interfaz del store (definida donde se consume)
// ─────────────────────────────────────────────

// loginStore es la interfaz mínima que LoginService necesita de la capa de datos.
// *db.Queries la satisface automáticamente.
type loginStore interface {
	GetUserByEmail(ctx context.Context, email string) (db.GetUserByEmailRow, error)
	GetClient(ctx context.Context, id string) (db.Client, error)
	CreateSession(ctx context.Context, arg db.CreateSessionParams) (db.Session, error)
	CreateRefreshToken(ctx context.Context, arg db.CreateRefreshTokenParams) (db.RefreshToken, error)
	RevokeSession(ctx context.Context, id pgtype.UUID) error
	RevokeAllUserRefreshTokens(ctx context.Context, userID pgtype.UUID) error
	RevokeAllUserSessions(ctx context.Context, userID pgtype.UUID) error
	RevokeRefreshToken(ctx context.Context, id pgtype.UUID) error
	GetRefreshTokenByHash(ctx context.Context, tokenHash string) (db.RefreshToken, error)
	GetSessionByID(ctx context.Context, id pgtype.UUID) (db.Session, error)
	GetActiveSessionsByUserID(ctx context.Context, userID pgtype.UUID) ([]db.Session, error)
	GetUserByID(ctx context.Context, id pgtype.UUID) (db.User, error)
	GetUserProjectRoles(ctx context.Context, userID pgtype.UUID) ([]db.GetUserProjectRolesRow, error)
	ResetFailedLogin(ctx context.Context, userID pgtype.UUID) error
	IncrementFailedLogin(ctx context.Context, userID pgtype.UUID) error
	CreateUserSecurityState(ctx context.Context, userID pgtype.UUID) error
	GetUserSecurityState(ctx context.Context, userID pgtype.UUID) (db.UserSecurityState, error)
	SetLockedUntil(ctx context.Context, arg db.SetLockedUntilParams) error
	InsertSecurityEvent(ctx context.Context, arg db.InsertSecurityEventParams) error
}

// ─────────────────────────────────────────────
// LoginService
// ─────────────────────────────────────────────

// LoginService maneja el flujo de autenticación: login, logout y datos de sesión activa.
type LoginService struct {
	store    loginStore
	tokenSvc *TokenService
	rdb      *redis.Client
	rdbKeys  platform.RedisKey
}

// NewLoginService crea un LoginService.
func NewLoginService(store loginStore, tokenSvc *TokenService, rdbs ...*redis.Client) *LoginService {
	var rdb *redis.Client
	if len(rdbs) > 0 {
		rdb = rdbs[0]
	}
	return &LoginService{store: store, tokenSvc: tokenSvc, rdb: rdb, rdbKeys: platform.Keys}
}

// ─────────────────────────────────────────────
// DTOs
// ─────────────────────────────────────────────

// LoginRequest contiene los datos del request de login.
type LoginRequest struct {
	Email         string
	Password      string
	ClientID      string
	DeviceID      *string
	DeviceName    *string
	Platform      *string
	IPHash        *string
	UserAgentHash *string
}

// LoginResult es la respuesta exitosa de Login.
type LoginResult struct {
	// PasswordChangeRequired es true cuando el usuario está en PENDING_PASSWORD_CHANGE.
	// En ese caso solo LimitedToken está disponible; AccessToken y RefreshToken están vacíos.
	PasswordChangeRequired bool

	AccessToken  string
	RefreshToken string // token opaco raw, se envía al cliente
	ExpiresIn    int    // segundos hasta que expira el access token

	UserID string
	Email  string
	Name   string
	Status string

	Projects   []ProjectRole
	ClientID   string
	ClientType string
}

// ProjectRole es un par proyecto+rol para la respuesta de login.
type ProjectRole struct {
	ProjectID   int32  `json:"project_id"`
	ProjectSlug string `json:"project_slug"`
	ProjectName string `json:"project_name"`
	RoleID      int16  `json:"role_id"`
	RoleName    string `json:"role_name"`
}

// ─────────────────────────────────────────────
// Login
// ─────────────────────────────────────────────

// Login autentica al usuario con email + password y emite los tokens correspondientes.
//
// Flujo:
//  1. Buscar usuario por email (incluye credentials en la misma query).
//  2. Verificar hash Argon2id.
//  3. Verificar estado del usuario.
//  4. Crear sesión y refresh token en la BD.
//  5. Emitir JWT RS256.
//
// Errores posibles:
//   - domain.ErrInvalidCredentials: email/password incorrecto (mensaje genérico siempre).
//   - domain.ErrAccountDisabled: cuenta deshabilitada.
//   - domain.ErrAccountLocked: cuenta bloqueada.
//   - domain.ErrPasswordChangeRequired: requiere cambio de contraseña (con token limitado).
func (s *LoginService) Login(ctx context.Context, req LoginRequest) (*LoginResult, error) {
	if req.ClientID == "" {
		req.ClientID = "mobile_app"
	}
	user, authErr := s.Authenticate(ctx, req.Email, req.Password)
	if errors.Is(authErr, domain.ErrPasswordChangeRequired) && user != nil {
		limited, tokenErr := s.tokenSvc.IssueLimitedToken(ctx, pgUUIDToString(user.ID), "")
		if tokenErr != nil {
			return nil, tokenErr
		}
		return &LoginResult{PasswordChangeRequired: true, AccessToken: limited, UserID: pgUUIDToString(user.ID), Email: user.Email, Name: user.Name, Status: user.Status, ClientID: req.ClientID}, authErr
	}
	if authErr != nil {
		return nil, authErr
	}
	if user != nil {
		return s.issueForUser(ctx, user.ID, req, false)
	}

	// Defensive fallback for custom stores that violate Authenticate's contract.
	if req.ClientID == "" {
		req.ClientID = "mobile_app"
	}
	client, err := s.store.GetClient(ctx, req.ClientID)
	if err != nil || client.Status != "ACTIVE" {
		return nil, domain.ErrAccessDenied
	}

	// 1. Buscar usuario (fallo silencioso — mismo tiempo que si existiera, para evitar timing attacks)
	userRow, err := s.store.GetUserByEmail(ctx, strings.ToLower(strings.TrimSpace(req.Email)))
	if err != nil {
		// No revelar si el email existe o no
		_ = verifyArgon2id(req.Password, dummyArgon2idHash)
		slog.Debug("login: usuario no encontrado", "email", req.Email)
		return nil, domain.ErrInvalidCredentials
	}

	// Verificar si el usuario está bloqueado temporalmente por intentos fallidos
	secState, secErr := s.store.GetUserSecurityState(ctx, userRow.ID)
	if secErr == nil {
		if secState.LockedUntil.Valid && secState.LockedUntil.Time.After(time.Now()) {
			return nil, domain.ErrAccountLocked
		}
	}

	// 2. Verificar contraseña Argon2id
	if !verifyArgon2id(req.Password, userRow.PasswordHash) {
		_ = s.store.IncrementFailedLogin(ctx, userRow.ID)
		// Consultar de nuevo para verificar si alcanzó el umbral de bloqueo (5 intentos)
		secState, secErr := s.store.GetUserSecurityState(ctx, userRow.ID)
		if secErr == nil && secState.FailedLoginCount >= 5 {
			duration := 15 * time.Minute
			if secState.FailedLoginCount == 6 {
				duration = 30 * time.Minute
			} else if secState.FailedLoginCount >= 7 {
				duration = 60 * time.Minute
			}
			lockedUntil := time.Now().Add(duration)
			_ = s.store.SetLockedUntil(ctx, db.SetLockedUntilParams{
				UserID:      userRow.ID,
				LockedUntil: pgtype.Timestamptz{Time: lockedUntil, Valid: true},
			})
			_ = s.store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{
				EventType: "ACCOUNT_LOCKED",
				UserID:    userRow.ID,
				Metadata:  []byte(fmt.Sprintf(`{"failed_attempts":%d,"locked_until":"%s"}`, secState.FailedLoginCount, lockedUntil.Format(time.RFC3339))),
			})
		}
		return nil, domain.ErrInvalidCredentials
	}

	// 3. Verificar estado de la cuenta
	switch userRow.Status {
	case string(domain.StatusDisabled):
		return nil, domain.ErrAccountDisabled
	case string(domain.StatusLocked):
		return nil, domain.ErrAccountLocked
	case string(domain.StatusPendingPasswordChange):
		if userRow.TemporaryPasswordExpiresAt.Valid && userRow.TemporaryPasswordExpiresAt.Time.Before(time.Now()) {
			return nil, domain.ErrPasswordExpired
		}
		// Emitir token limitado y responder con la señal de cambio requerido
		limitedToken, err := s.tokenSvc.IssueLimitedToken(ctx, pgUUIDToString(userRow.ID), "")
		if err != nil {
			return nil, fmt.Errorf("emitir token limitado: %w", err)
		}
		return &LoginResult{
			PasswordChangeRequired: true,
			AccessToken:            limitedToken,
			UserID:                 pgUUIDToString(userRow.ID),
			Email:                  userRow.Email,
			Name:                   userRow.Name,
			Status:                 userRow.Status,
			ClientID:               client.ID,
			ClientType:             client.ClientType,
		}, domain.ErrPasswordChangeRequired
	}

	// 4. Obtener roles del usuario
	roleRows, err := s.store.GetUserProjectRoles(ctx, userRow.ID)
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
		globalRoles, err = globalStore.GetUserGlobalRoleIDs(ctx, userRow.ID)
		if err != nil || !containsRole(globalRoles, *client.RequiredGlobalRoleID) {
			return nil, domain.ErrAccessDenied
		}
		tokenProjects = nil
	}

	// 5. Crear sesión (TTL: 7 días para mobile, 24h para web — por ahora 7 días uniforme)
	sessionTTL := 7 * 24 * time.Hour
	if client.ClientType == "web" {
		sessionTTL = 24 * time.Hour
	}
	sessionParams := db.CreateSessionParams{
		UserID:        userRow.ID,
		ClientID:      req.ClientID,
		DeviceID:      req.DeviceID,
		DeviceName:    req.DeviceName,
		Platform:      req.Platform,
		IpHash:        req.IPHash,
		UserAgentHash: req.UserAgentHash,
		ExpiresAt:     pgtype.Timestamptz{Time: time.Now().Add(sessionTTL), Valid: true},
	}
	session, err := s.store.CreateSession(ctx, sessionParams)
	if err != nil {
		return nil, fmt.Errorf("crear sesión: %w", err)
	}

	sessionID, err := uuid.FromBytes(session.ID.Bytes[:])
	if err != nil {
		return nil, fmt.Errorf("parsear session id: %w", err)
	}
	userUUID, err := uuid.FromBytes(userRow.ID.Bytes[:])
	if err != nil {
		return nil, fmt.Errorf("parsear user id: %w", err)
	}

	// 6. Crear refresh token
	refreshTTL := 7 * 24 * time.Hour
	if client.ClientType == "web" {
		refreshTTL = 24 * time.Hour
	}
	rtInfo, err := s.tokenSvc.IssueRefreshToken(sessionID, userUUID, refreshTTL)
	if err != nil {
		return nil, fmt.Errorf("generar refresh token: %w", err)
	}

	familyUUID := pgtype.UUID{Bytes: rtInfo.FamilyID, Valid: true}
	_, err = s.store.CreateRefreshToken(ctx, db.CreateRefreshTokenParams{
		SessionID: session.ID,
		UserID:    userRow.ID,
		FamilyID:  familyUUID,
		TokenHash: rtInfo.TokenHash,
		ExpiresAt: pgtype.Timestamptz{Time: rtInfo.ExpiresAt, Valid: true},
	})
	if err != nil {
		return nil, fmt.Errorf("persistir refresh token: %w", err)
	}

	// 7. Emitir access token JWT RS256
	accessToken, err := s.tokenSvc.IssueAccessToken(ctx, AccessTokenParams{
		UserID:      pgUUIDToString(userRow.ID),
		SessionID:   pgUUIDToString(session.ID),
		ClientID:    req.ClientID,
		Projects:    tokenProjects,
		ProjectID:   tokenProjectID,
		RoleID:      tokenRoleID,
		GlobalRoles: globalRoles,
	})
	if err != nil {
		return nil, fmt.Errorf("emitir access token: %w", err)
	}

	// 8. Actualizar user_security_state (best-effort)
	_ = s.store.CreateUserSecurityState(ctx, userRow.ID)
	_ = s.store.ResetFailedLogin(ctx, userRow.ID)
	_ = s.store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{
		EventType: "LOGIN_SUCCESS",
		UserID:    userRow.ID,
		SessionID: session.ID,
	})

	return &LoginResult{
		AccessToken:  accessToken,
		RefreshToken: rtInfo.TokenRaw,
		ExpiresIn:    int(s.tokenSvc.accessTokenTTL.Seconds()),
		UserID:       pgUUIDToString(userRow.ID),
		Email:        userRow.Email,
		Name:         userRow.Name,
		Status:       userRow.Status,
		Projects:     projects,
		ClientID:     client.ID,
		ClientType:   client.ClientType,
	}, nil
}

// Authenticate validates credentials and policy without creating sessions.
func (s *LoginService) Authenticate(ctx context.Context, email, password string) (*db.GetUserByEmailRow, error) {
	user, err := s.store.GetUserByEmail(ctx, strings.ToLower(strings.TrimSpace(email)))
	if err != nil {
		_ = verifyArgon2id(password, dummyArgon2idHash)
		return nil, domain.ErrInvalidCredentials
	}
	if sec, secErr := s.store.GetUserSecurityState(ctx, user.ID); secErr == nil && sec.LockedUntil.Valid && sec.LockedUntil.Time.After(time.Now()) {
		return &user, domain.ErrAccountLocked
	}
	if !verifyArgon2id(password, user.PasswordHash) {
		_ = s.store.IncrementFailedLogin(ctx, user.ID)
		if sec, secErr := s.store.GetUserSecurityState(ctx, user.ID); secErr == nil && sec.FailedLoginCount >= 5 {
			duration := 15 * time.Minute
			if sec.FailedLoginCount == 6 {
				duration = 30 * time.Minute
			} else if sec.FailedLoginCount >= 7 {
				duration = time.Hour
			}
			_ = s.store.SetLockedUntil(ctx, db.SetLockedUntilParams{UserID: user.ID, LockedUntil: pgtype.Timestamptz{Time: time.Now().Add(duration), Valid: true}})
		}
		return &user, domain.ErrInvalidCredentials
	}
	switch user.Status {
	case string(domain.StatusDisabled):
		return &user, domain.ErrAccountDisabled
	case string(domain.StatusLocked):
		return &user, domain.ErrAccountLocked
	case string(domain.StatusPendingPasswordChange):
		if user.TemporaryPasswordExpiresAt.Valid && user.TemporaryPasswordExpiresAt.Time.Before(time.Now()) {
			return &user, domain.ErrPasswordExpired
		}
		return &user, domain.ErrPasswordChangeRequired
	case string(domain.StatusActive):
		return &user, nil
	default:
		return &user, domain.ErrAccountDisabled
	}
}

func containsRole(roles []int16, wanted int16) bool {
	for _, role := range roles {
		if role == wanted {
			return true
		}
	}
	return false
}

// IssueForUser crea una sesión y tokens para un usuario ya autenticado por una
// sesión SSO. Siempre vuelve a comprobar el cliente y sus permisos actuales.
func (s *LoginService) CheckWebAccess(ctx context.Context, userID pgtype.UUID, clientID string) error {
	client, err := s.store.GetClient(ctx, clientID)
	if err != nil || client.Status != "ACTIVE" || client.ClientType != "web" {
		return domain.ErrAccessDenied
	}
	user, err := s.store.GetUserByID(ctx, userID)
	if err != nil || user.Status != string(domain.StatusActive) {
		return domain.ErrAccessDenied
	}
	if client.ProjectID != nil {
		roles, roleErr := s.store.GetUserProjectRoles(ctx, userID)
		if roleErr != nil {
			return roleErr
		}
		for _, role := range roles {
			if role.ProjectID == *client.ProjectID {
				return nil
			}
		}
		return domain.ErrAccessDenied
	}
	if client.RequiredGlobalRoleID != nil {
		globalStore, ok := s.store.(interface {
			GetUserGlobalRoleIDs(context.Context, pgtype.UUID) ([]int16, error)
		})
		if !ok {
			return domain.ErrAccessDenied
		}
		roles, roleErr := globalStore.GetUserGlobalRoleIDs(ctx, userID)
		if roleErr == nil && containsRole(roles, *client.RequiredGlobalRoleID) {
			return nil
		}
	}
	return domain.ErrAccessDenied
}

func (s *LoginService) IssueForUser(ctx context.Context, userID pgtype.UUID, req LoginRequest) (*LoginResult, error) {
	return s.issueForUser(ctx, userID, req, true)
}

func (s *LoginService) issueForUser(ctx context.Context, userID pgtype.UUID, req LoginRequest, webOnly bool) (*LoginResult, error) {
	client, err := s.store.GetClient(ctx, req.ClientID)
	if err != nil || client.Status != "ACTIVE" || (webOnly && client.ClientType != "web") {
		return nil, domain.ErrAccessDenied
	}
	user, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		return nil, domain.ErrUserNotFound
	}
	if user.Status != string(domain.StatusActive) {
		return nil, domain.ErrAccountDisabled
	}
	roleRows, err := s.store.GetUserProjectRoles(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("obtener roles: %w", err)
	}
	projects := make([]ProjectRole, len(roleRows))
	tokenProjects := make([]domain.TokenProject, len(roleRows))
	for i, r := range roleRows {
		projects[i] = ProjectRole{ProjectID: r.ProjectID, ProjectSlug: r.ProjectSlug, ProjectName: r.ProjectName, RoleID: r.RoleID, RoleName: r.RoleName}
		tokenProjects[i] = domain.TokenProject{ProjectID: r.ProjectID, RoleID: r.RoleID}
	}
	var projectID *int32
	var roleID *int16
	var globalRoles []int16
	if client.ProjectID != nil {
		for index, r := range roleRows {
			if r.ProjectID == *client.ProjectID {
				projectID = new(r.ProjectID)
				roleID = new(r.RoleID)
				projects = []ProjectRole{projects[index]}
				break
			}
		}
		if projectID == nil {
			return nil, domain.ErrAccessDenied
		}
		tokenProjects = nil
	} else if client.RequiredGlobalRoleID != nil {
		globalStore, ok := s.store.(interface {
			GetUserGlobalRoleIDs(context.Context, pgtype.UUID) ([]int16, error)
		})
		if !ok {
			return nil, domain.ErrAccessDenied
		}
		globalRoles, err = globalStore.GetUserGlobalRoleIDs(ctx, userID)
		if err != nil || !containsRole(globalRoles, *client.RequiredGlobalRoleID) {
			return nil, domain.ErrAccessDenied
		}
		tokenProjects = nil
		projects = nil
	} else if client.ClientType != "mobile" {
		return nil, domain.ErrAccessDenied
	}

	sessionTTL := 7 * 24 * time.Hour
	if client.ClientType == "web" {
		sessionTTL = 24 * time.Hour
	}
	session, err := s.store.CreateSession(ctx, db.CreateSessionParams{UserID: userID, ClientID: client.ID, DeviceID: req.DeviceID, DeviceName: req.DeviceName, Platform: req.Platform, IpHash: req.IPHash, UserAgentHash: req.UserAgentHash, ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(sessionTTL), Valid: true}})
	if err != nil {
		return nil, fmt.Errorf("crear sesión: %w", err)
	}
	sessionID, _ := uuid.FromBytes(session.ID.Bytes[:])
	userUUID, _ := uuid.FromBytes(userID.Bytes[:])
	rtInfo, err := s.tokenSvc.IssueRefreshToken(sessionID, userUUID, sessionTTL)
	if err != nil {
		return nil, err
	}
	_, err = s.store.CreateRefreshToken(ctx, db.CreateRefreshTokenParams{SessionID: session.ID, UserID: userID, FamilyID: pgtype.UUID{Bytes: rtInfo.FamilyID, Valid: true}, TokenHash: rtInfo.TokenHash, ExpiresAt: pgtype.Timestamptz{Time: rtInfo.ExpiresAt, Valid: true}})
	if err != nil {
		return nil, fmt.Errorf("persistir refresh token: %w", err)
	}
	access, err := s.tokenSvc.IssueAccessToken(ctx, AccessTokenParams{UserID: pgUUIDToString(userID), SessionID: pgUUIDToString(session.ID), ClientID: client.ID, Projects: tokenProjects, ProjectID: projectID, RoleID: roleID, GlobalRoles: globalRoles})
	if err != nil {
		return nil, err
	}
	_ = s.store.CreateUserSecurityState(ctx, userID)
	_ = s.store.ResetFailedLogin(ctx, userID)
	_ = s.store.InsertSecurityEvent(ctx, db.InsertSecurityEventParams{EventType: "LOGIN_SUCCESS", UserID: userID, SessionID: session.ID})
	return &LoginResult{AccessToken: access, RefreshToken: rtInfo.TokenRaw, ExpiresIn: int(s.tokenSvc.accessTokenTTL.Seconds()), UserID: pgUUIDToString(userID), Email: user.Email, Name: user.Name, Status: user.Status, Projects: projects, ClientID: client.ID, ClientType: client.ClientType}, nil
}

// ─────────────────────────────────────────────
// Logout
// ─────────────────────────────────────────────

// Logout revoca la sesión y el refresh token asociado.
// refreshTokenRaw es el token opaco enviado por el cliente (se hashea internamente).
func (s *LoginService) Logout(ctx context.Context, refreshTokenRaw string) error {
	if refreshTokenRaw == "" {
		return nil // logout sin token: ya no hay nada que revocar
	}

	hash := HashToken(refreshTokenRaw)
	rt, err := s.store.GetRefreshTokenByHash(ctx, hash)
	if err != nil {
		// Token no encontrado — puede que ya esté revocado. Éxito silencioso.
		return nil
	}

	if err := s.store.RevokeRefreshToken(ctx, rt.ID); err != nil {
		return fmt.Errorf("revocar refresh token: %w", err)
	}
	if err := s.store.RevokeSession(ctx, rt.SessionID); err != nil {
		return fmt.Errorf("revocar sesión: %w", err)
	}
	return nil
}

func (s *LoginService) LogoutAll(ctx context.Context, userIDStr string) error {
	uid, err := uuid.Parse(userIDStr)
	if err != nil {
		return domain.ErrTokenInvalid
	}
	pgUID := pgtype.UUID{Bytes: uid, Valid: true}
	if err := s.store.RevokeAllUserRefreshTokens(ctx, pgUID); err != nil {
		return fmt.Errorf("revocar refresh tokens: %w", err)
	}
	if err := s.store.RevokeAllUserSessions(ctx, pgUID); err != nil {
		return fmt.Errorf("revocar sesiones: %w", err)
	}
	if ssoStore, ok := s.store.(interface {
		RevokeAllBrowserSSOSessions(context.Context, pgtype.UUID) error
	}); ok {
		_ = ssoStore.RevokeAllBrowserSSOSessions(ctx, pgUID)
	}
	if s.rdb != nil {
		invalidKey := s.rdbKeys.UserInvalidated(userIDStr)
		if err := s.rdb.Set(ctx, invalidKey, time.Now().UnixMilli(), s.tokenSvc.accessTokenTTL).Err(); err != nil {
			slog.Error("CRITICO: fallo escribiendo user_invalidated en logout-all", "user_id", userIDStr, "error", err)
		}
	}
	return nil
}

func (s *LoginService) ListSessions(ctx context.Context, userIDStr string) ([]db.Session, error) {
	uid, err := uuid.Parse(userIDStr)
	if err != nil {
		return nil, domain.ErrTokenInvalid
	}
	return s.store.GetActiveSessionsByUserID(ctx, pgtype.UUID{Bytes: uid, Valid: true})
}

func (s *LoginService) RevokeOwnSession(ctx context.Context, userIDStr, sessionIDStr string) error {
	uid, err := uuid.Parse(userIDStr)
	if err != nil {
		return domain.ErrTokenInvalid
	}
	sid, err := uuid.Parse(sessionIDStr)
	if err != nil {
		return domain.ErrTokenInvalid
	}
	pgSID := pgtype.UUID{Bytes: sid, Valid: true}
	session, err := s.store.GetSessionByID(ctx, pgSID)
	if err != nil {
		return domain.ErrNotFound
	}
	if pgUUIDToString(session.UserID) != uid.String() {
		return domain.ErrAccessDenied
	}
	return s.store.RevokeSession(ctx, pgSID)
}

// ─────────────────────────────────────────────
// GetMe — datos del usuario autenticado
// ─────────────────────────────────────────────

// MeResult contiene los datos del usuario autenticado para GET /auth/me.
type MeResult struct {
	ID       string        `json:"id"`
	Email    string        `json:"email"`
	Name     string        `json:"name"`
	Status   string        `json:"status"`
	Projects []ProjectRole `json:"projects"`
}

// GetMe devuelve los datos del usuario a partir de su ID (extraído del token por el handler).
func (s *LoginService) GetMe(ctx context.Context, userID string) (*MeResult, error) {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return nil, domain.ErrTokenInvalid
	}

	pgUID := pgtype.UUID{Bytes: uid, Valid: true}

	user, err := s.store.GetUserByID(ctx, pgUID)
	if err != nil {
		return nil, domain.ErrUserNotFound
	}

	roleRows, err := s.store.GetUserProjectRoles(ctx, pgUID)
	if err != nil {
		return nil, fmt.Errorf("obtener roles: %w", err)
	}

	projects := make([]ProjectRole, len(roleRows))
	for i, r := range roleRows {
		projects[i] = ProjectRole{
			ProjectID:   r.ProjectID,
			ProjectSlug: r.ProjectSlug,
			ProjectName: r.ProjectName,
			RoleID:      r.RoleID,
			RoleName:    r.RoleName,
		}
	}

	return &MeResult{
		ID:       pgUUIDToString(user.ID),
		Email:    user.Email,
		Name:     user.Name,
		Status:   user.Status,
		Projects: projects,
	}, nil
}

// ─────────────────────────────────────────────
// Argon2id helpers
// ─────────────────────────────────────────────

// hashArgon2id genera un hash Argon2id con los parámetros estándar.
// Formato: $argon2id$v=19$m=65536,t=3,p=2$<salt_b64>$<hash_b64>
func hashArgon2id(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}

	const (
		memory      = 64 * 1024
		iterations  = 3
		parallelism = 2
		keyLen      = 32
	)

	hash := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, keyLen)

	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		memory, iterations, parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// verifyArgon2id compara una contraseña plana con un hash Argon2id almacenado.
// Usa comparación de tiempo constante para evitar timing attacks.
func verifyArgon2id(password, encodedHash string) bool {
	parts := strings.Split(encodedHash, "$")
	// Formato esperado: ["", "argon2id", "v=19", "m=...,t=...,p=...", "<salt>", "<hash>"]
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}

	var memory, iterations uint32
	var parallelism uint8
	_, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism)
	if err != nil {
		return false
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}

	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}

	computedHash := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computedHash, expectedHash) == 1
}

// HashPassword es la función pública para hashear contraseñas (usada en admin y recovery).
func HashPassword(password string) (string, error) {
	return hashArgon2id(password)
}

var dummyArgon2idHash = func() string {
	hash, err := hashArgon2id("dummy-password-for-timing")
	if err != nil {
		return "$argon2id$v=19$m=65536,t=3,p=2$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYg"
	}
	return hash
}()

// pgUUIDToString convierte un pgtype.UUID a string (formato UUID estándar).
// pgtype.UUID no implementa String() directamente.
func pgUUIDToString(id pgtype.UUID) string {
	if !id.Valid {
		return ""
	}
	u, err := uuid.FromBytes(id.Bytes[:])
	if err != nil {
		return ""
	}
	return u.String()
}
