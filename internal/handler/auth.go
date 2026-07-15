package handler

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"auth-service/internal/domain"
	"auth-service/internal/middleware"
	"auth-service/internal/service"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// AuthHandler contiene los handlers de autenticación del servicio.
type AuthHandler struct {
	loginSvc    *service.LoginService
	tokenSvc    *service.TokenService
	refreshSvc  *service.RefreshService
	passwordSvc *service.PasswordService
	saSvc       *service.ServiceAccountService
	limiter     *middleware.RateLimiter
}

// NewAuthHandler crea un AuthHandler con sus dependencias.
func NewAuthHandler(loginSvc *service.LoginService, tokenSvc *service.TokenService, refreshSvc *service.RefreshService, passwordSvc *service.PasswordService, saSvc *service.ServiceAccountService, limiter *middleware.RateLimiter) *AuthHandler {
	return &AuthHandler{
		loginSvc:    loginSvc,
		tokenSvc:    tokenSvc,
		refreshSvc:  refreshSvc,
		passwordSvc: passwordSvc,
		saSvc:       saSvc,
		limiter:     limiter,
	}
}

// ─────────────────────────────────────────────
// POST /auth/login
// ─────────────────────────────────────────────

type loginRequest struct {
	Email      string  `json:"email"`
	Password   string  `json:"password"`
	ClientID   string  `json:"client_id"`
	DeviceID   *string `json:"device_id,omitempty"`
	DeviceName *string `json:"device_name,omitempty"`
	Platform   *string `json:"platform,omitempty"`
}

type loginResponse struct {
	Status       string                `json:"status"`
	User         loginUserInfo         `json:"user"`
	Projects     []service.ProjectRole `json:"projects"`
	AccessToken  string                `json:"access_token"`
	RefreshToken string                `json:"refresh_token,omitempty"`
	ExpiresIn    int                   `json:"expires_in"`
}

type loginUserInfo struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

type passwordChangeResponse struct {
	Status      string `json:"status"`
	AccessToken string `json:"access_token"` // token limitado
	Message     string `json:"message"`
}

// HandleLogin procesa POST /auth/login.
func (h *AuthHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	h.handleLogin(w, r, false)
}

// HandleMobileLogin is the explicit direct-login endpoint for the multiproject
// mobile client. It never accepts web clients and never writes browser cookies.
func (h *AuthHandler) HandleMobileLogin(w http.ResponseWriter, r *http.Request) {
	h.handleLogin(w, r, true)
}

func (h *AuthHandler) handleLogin(w http.ResponseWriter, r *http.Request, mobileOnly bool) {
	var req loginRequest
	if !DecodeJSON(w, r, &req) {
		return
	}

	req.Email = strings.TrimSpace(strings.ToLower(req.Email))
	if req.Email == "" || req.Password == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_FIELDS", "email y password son requeridos")
		return
	}
	if req.ClientID == "" {
		req.ClientID = "mobile_app"
	}
	if mobileOnly && req.ClientID != "mobile_app" {
		RespondErrorCode(w, http.StatusBadRequest, "INVALID_CLIENT", "el login mobile requiere client_id mobile_app")
		return
	}

	ipHash := hashString(r.RemoteAddr)
	emailHash := hashString(req.Email) // Rate limiting: 20 por IP, 5 por usuario en login
	if h.limiter.IsLimitExceeded(r, "login:ip:"+ipHash, 20, 1*time.Minute) {
		RespondErrorCode(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "demasiadas solicitudes, intenta más tarde")
		return
	}
	if h.limiter.IsLimitExceeded(r, "login:user:"+emailHash, 5, 1*time.Minute) {
		RespondErrorCode(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "demasiados intentos de inicio de sesión, intenta más tarde")
		return
	}

	result, err := h.loginSvc.Login(r.Context(), service.LoginRequest{
		Email:         req.Email,
		Password:      req.Password,
		ClientID:      req.ClientID,
		DeviceID:      req.DeviceID,
		DeviceName:    req.DeviceName,
		Platform:      req.Platform,
		IPHash:        &ipHash,
		UserAgentHash: new(hashString(r.UserAgent())),
	})

	// Caso especial: PENDING_PASSWORD_CHANGE — 200 con señal de cambio requerido
	if errors.Is(err, domain.ErrPasswordChangeRequired) && result != nil {
		JSON(w, http.StatusOK, passwordChangeResponse{
			Status:      "PASSWORD_CHANGE_REQUIRED",
			AccessToken: result.AccessToken,
			Message:     "debes cambiar tu contraseña antes de continuar",
		})
		return
	}

	if err != nil {
		RespondError(w, err)
		return
	}
	refreshToken := result.RefreshToken
	if result.ClientType == "web" && !mobileOnly {
		setRefreshCookie(w, result.RefreshToken, 24*time.Hour)
		refreshToken = ""
	}

	JSON(w, http.StatusOK, loginResponse{
		Status: "OK",
		User: loginUserInfo{
			ID:    result.UserID,
			Email: result.Email,
			Name:  result.Name,
		},
		Projects:     result.Projects,
		AccessToken:  result.AccessToken,
		RefreshToken: refreshToken,
		ExpiresIn:    result.ExpiresIn,
	})
}

// ─────────────────────────────────────────────
// POST /auth/logout
// ─────────────────────────────────────────────

type logoutRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// HandleLogout procesa POST /auth/logout.
// Acepta el refresh token en el body JSON o como Bearer token en Authorization.
func (h *AuthHandler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	var req logoutRequest
	if !DecodeJSONOptional(w, r, &req) {
		return
	}

	if req.RefreshToken == "" {
		if cookie, err := r.Cookie(refreshCookieName); err == nil {
			req.RefreshToken = cookie.Value
		}
	}
	if req.RefreshToken == "" {
		req.RefreshToken = BearerToken(r)
	}

	if err := h.loginSvc.Logout(r.Context(), req.RefreshToken); err != nil {
		RespondError(w, err)
		return
	}

	clearRefreshCookie(w)
	JSON(w, http.StatusOK, map[string]string{"status": "OK"})
}

func (h *AuthHandler) HandleLogoutAll(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	if claims == nil {
		RespondErrorCode(w, http.StatusUnauthorized, "MISSING_TOKEN", "no autorizado")
		return
	}
	if err := h.loginSvc.LogoutAll(r.Context(), claims.Subject); err != nil {
		RespondError(w, err)
		return
	}
	clearRefreshCookie(w)
	JSON(w, http.StatusOK, map[string]string{"status": "OK"})
}

type sessionInfo struct {
	ID         string  `json:"id"`
	ClientID   string  `json:"client_id"`
	DeviceID   *string `json:"device_id,omitempty"`
	DeviceName *string `json:"device_name,omitempty"`
	Platform   *string `json:"platform,omitempty"`
	CreatedAt  string  `json:"created_at"`
	LastSeenAt string  `json:"last_seen_at"`
	ExpiresAt  string  `json:"expires_at"`
}

func (h *AuthHandler) HandleSessions(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	if claims == nil {
		RespondErrorCode(w, http.StatusUnauthorized, "MISSING_TOKEN", "no autorizado")
		return
	}
	sessions, err := h.loginSvc.ListSessions(r.Context(), claims.Subject)
	if err != nil {
		RespondError(w, err)
		return
	}
	res := make([]sessionInfo, 0, len(sessions))
	for _, s := range sessions {
		res = append(res, sessionInfo{
			ID:         pgUUIDString(s.ID),
			ClientID:   s.ClientID,
			DeviceID:   s.DeviceID,
			DeviceName: s.DeviceName,
			Platform:   s.Platform,
			CreatedAt:  s.CreatedAt.Time.Format(time.RFC3339),
			LastSeenAt: s.LastSeenAt.Time.Format(time.RFC3339),
			ExpiresAt:  s.ExpiresAt.Time.Format(time.RFC3339),
		})
	}
	JSON(w, http.StatusOK, res)
}

func (h *AuthHandler) HandleRevokeSession(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	if claims == nil {
		RespondErrorCode(w, http.StatusUnauthorized, "MISSING_TOKEN", "no autorizado")
		return
	}
	sessionID := r.PathValue("session_id")
	if sessionID == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_SESSION_ID", "session_id es requerido")
		return
	}
	if err := h.loginSvc.RevokeOwnSession(r.Context(), claims.Subject, sessionID); err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, map[string]string{"status": "OK"})
}

// ─────────────────────────────────────────────
// POST /auth/refresh
// ─────────────────────────────────────────────

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// HandleRefresh procesa POST /auth/refresh.
// Rota el refresh token y emite un nuevo par de tokens.
func (h *AuthHandler) HandleRefresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if cookie, err := r.Cookie(refreshCookieName); err == nil {
		req.RefreshToken = cookie.Value
	} else {
		if !DecodeJSON(w, r, &req) {
			return
		}
	}

	if req.RefreshToken == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_REFRESH_TOKEN", "refresh_token requerido")
		return
	}

	result, err := h.refreshSvc.Refresh(r.Context(), req.RefreshToken)
	if err != nil {
		RespondError(w, err)
		return
	}
	if result.ClientType == "web" {
		setRefreshCookie(w, result.RefreshToken, 24*time.Hour)
		result.RefreshToken = ""
	}

	JSON(w, http.StatusOK, result)
}

// ─────────────────────────────────────────────
// GET /auth/me
// ─────────────────────────────────────────────

// HandleMe procesa GET /auth/me.
// Extrae los claims del context inyectados por el middleware RequireAuth.
func (h *AuthHandler) HandleMe(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	if claims == nil {
		RespondErrorCode(w, http.StatusUnauthorized, "MISSING_TOKEN", "no autorizado")
		return
	}

	me, err := h.loginSvc.GetMe(r.Context(), claims.Subject)
	if err != nil {
		RespondError(w, err)
		return
	}

	JSON(w, http.StatusOK, me)
}

// ─────────────────────────────────────────────
// Password Management Handlers
// ─────────────────────────────────────────────

type passwordChangeRequiredRequest struct {
	Password string `json:"password"`
}

// HandlePasswordChangeRequired procesa POST /auth/password/change-required.
// Requiere token limitado (inyectado por el middleware Auth).
func (h *AuthHandler) HandlePasswordChangeRequired(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	if claims == nil {
		RespondErrorCode(w, http.StatusUnauthorized, "MISSING_TOKEN", "no autorizado")
		return
	}

	var req passwordChangeRequiredRequest
	if !DecodeJSON(w, r, &req) {
		return
	}

	if req.Password == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_PASSWORD", "la nueva contraseña es requerida")
		return
	}

	clientID := claims.ClientID
	if clientID == "" {
		clientID = "mobile_app"
	}

	result, err := h.passwordSvc.ChangePasswordRequired(r.Context(), claims.Subject, req.Password, clientID)
	if err != nil {
		RespondError(w, err)
		return
	}
	refreshToken := result.RefreshToken
	if result.ClientType == "web" {
		setRefreshCookie(w, result.RefreshToken, 24*time.Hour)
		refreshToken = ""
	}

	JSON(w, http.StatusOK, loginResponse{
		Status: "OK",
		User: loginUserInfo{
			ID:    result.UserID,
			Email: result.Email,
			Name:  result.Name,
		},
		Projects:     result.Projects,
		AccessToken:  result.AccessToken,
		RefreshToken: refreshToken,
		ExpiresIn:    result.ExpiresIn,
	})
}

type passwordChangeRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

// HandlePasswordChange procesa POST /auth/password/change.
// Requiere sesión activa completa (middleware RequireAuth).
func (h *AuthHandler) HandlePasswordChange(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	if claims == nil {
		RespondErrorCode(w, http.StatusUnauthorized, "MISSING_TOKEN", "no autorizado")
		return
	}

	var req passwordChangeRequest
	if !DecodeJSON(w, r, &req) {
		return
	}

	if req.OldPassword == "" || req.NewPassword == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_FIELDS", "ambas contraseñas son requeridas")
		return
	}

	err := h.passwordSvc.ChangePassword(r.Context(), claims.Subject, req.OldPassword, req.NewPassword)
	if err != nil {
		RespondError(w, err)
		return
	}

	JSON(w, http.StatusOK, map[string]string{"status": "OK"})
}

type recoveryStartRequest struct {
	Email string `json:"email"`
}

// HandlePasswordRecoveryStart procesa POST /auth/password/recovery/start.
// Genera token de recuperación y simula el envío del e-mail.
func (h *AuthHandler) HandlePasswordRecoveryStart(w http.ResponseWriter, r *http.Request) {
	var req recoveryStartRequest
	if !DecodeJSON(w, r, &req) {
		return
	}

	req.Email = strings.TrimSpace(strings.ToLower(req.Email))
	if req.Email == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_EMAIL", "el email es requerido")
		return
	}

	ipHash := hashString(r.RemoteAddr)
	emailHash := hashString(req.Email)

	// Rate limiting: 3 solicitudes por hora por IP o email
	if h.limiter.IsLimitExceeded(r, "recovery:ip:"+ipHash, 3, 1*time.Hour) {
		RespondErrorCode(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "demasiadas solicitudes, intenta más tarde")
		return
	}
	if h.limiter.IsLimitExceeded(r, "recovery:email:"+emailHash, 3, 1*time.Hour) {
		RespondErrorCode(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "demasiadas solicitudes de recuperación, intenta más tarde")
		return
	}

	// StartRecovery responde siempre éxito silencioso para evitar email enumeration
	err := h.passwordSvc.StartRecovery(r.Context(), req.Email)
	if err != nil {
		RespondError(w, err)
		return
	}

	JSON(w, http.StatusOK, map[string]string{
		"status":  "OK",
		"message": "si el correo existe, enviamos instrucciones",
	})
}

type recoveryConfirmRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

// HandlePasswordRecoveryConfirm procesa POST /auth/password/recovery/confirm.
// Restablece la contraseña usando el token de recuperación.
func (h *AuthHandler) HandlePasswordRecoveryConfirm(w http.ResponseWriter, r *http.Request) {
	var req recoveryConfirmRequest
	if !DecodeJSON(w, r, &req) {
		return
	}

	if req.Token == "" || req.Password == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_FIELDS", "token y nueva contraseña son requeridos")
		return
	}

	err := h.passwordSvc.ConfirmRecovery(r.Context(), req.Token, req.Password)
	if err != nil {
		RespondError(w, err)
		return
	}

	JSON(w, http.StatusOK, map[string]string{"status": "OK"})
}

// ─────────────────────────────────────────────
// POST /auth/service-token
// ─────────────────────────────────────────────

type serviceTokenRequest struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Secret       string `json:"secret"` // fallback
}

// HandleServiceToken procesa POST /auth/service-token.
// Autentica microservicios e intercambia credenciales por un service token.
func (h *AuthHandler) HandleServiceToken(w http.ResponseWriter, r *http.Request) {
	var req serviceTokenRequest
	if !DecodeJSON(w, r, &req) {
		return
	}

	secret := req.ClientSecret
	if secret == "" {
		secret = req.Secret
	}

	if req.ClientID == "" || secret == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_FIELDS", "client_id y secret son requeridos")
		return
	}

	result, err := h.saSvc.AuthenticateService(r.Context(), req.ClientID, secret)
	if err != nil {
		RespondError(w, err)
		return
	}

	JSON(w, http.StatusOK, result)
}

// ─────────────────────────────────────────────
// Helpers internos
// ─────────────────────────────────────────────

// hashString genera un hash SHA-256 hex de un string (para auditoría de IP y User-Agent).
func hashString(s string) string {
	return service.HashToken(s)
}

func pgUUIDString(id pgtype.UUID) string {
	if !id.Valid {
		return ""
	}
	u, err := uuid.FromBytes(id.Bytes[:])
	if err != nil {
		return ""
	}
	return u.String()
}

const refreshCookieName = "refresh_token"

func setRefreshCookie(w http.ResponseWriter, token string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookieName,
		Value:    token,
		Path:     "/auth",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearRefreshCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookieName,
		Value:    "",
		Path:     "/auth",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}
