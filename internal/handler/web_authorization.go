package handler

import (
	"net/http"
	"strings"
	"time"

	"auth-service/internal/service"
)

const ssoCookieName = "auth_sso"

type WebAuthorizationHandler struct {
	svc *service.WebAuthorizationService
}

func NewWebAuthorizationHandler(svc *service.WebAuthorizationService) *WebAuthorizationHandler {
	return &WebAuthorizationHandler{svc: svc}
}

func (h *WebAuthorizationHandler) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var sso string
	if cookie, err := r.Cookie(ssoCookieName); err == nil {
		sso = cookie.Value
	}
	location, err := h.svc.Begin(r.Context(), q.Get("client_id"), q.Get("redirect_uri"), q.Get("state"), q.Get("code_challenge"), q.Get("code_challenge_method"), sso, edgeLoginRequest(r))
	if err != nil {
		RespondErrorCode(w, http.StatusBadRequest, "INVALID_AUTHORIZATION_REQUEST", "solicitud de autorización inválida")
		return
	}
	http.Redirect(w, r, location, http.StatusFound)
}

func (h *WebAuthorizationHandler) HandleGetRequest(w http.ResponseWriter, r *http.Request) {
	req, err := h.svc.GetRequest(r.Context(), r.PathValue("request_id"))
	if err != nil {
		RespondErrorCode(w, http.StatusNotFound, "AUTHORIZATION_REQUEST_NOT_FOUND", "solicitud expirada o inexistente")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"request_id": req.ID, "client_id": req.ClientID, "display_name": req.DisplayName, "project_id": req.ProjectID, "expires_in": 600})
}

type authorizationLoginRequest struct {
	RequestID string `json:"request_id"`
	Email     string `json:"email"`
	Password  string `json:"password"`
}

func (h *WebAuthorizationHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	var req authorizationLoginRequest
	if !DecodeJSON(w, r, &req) {
		return
	}
	if req.RequestID == "" || strings.TrimSpace(req.Email) == "" || req.Password == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_FIELDS", "request_id, email y password son requeridos")
		return
	}
	result, err := h.svc.Login(r.Context(), req.RequestID, strings.ToLower(strings.TrimSpace(req.Email)), req.Password, edgeLoginRequest(r))
	if err != nil {
		RespondError(w, err)
		return
	}
	if result.PasswordChangeRequired {
		JSON(w, http.StatusOK, map[string]string{"status": "PASSWORD_CHANGE_REQUIRED", "access_token": result.ChangeToken, "request_id": req.RequestID, "message": "debes cambiar tu contraseña antes de continuar"})
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ssoCookieName, Value: result.SSOToken, Path: "/api/v1/auth", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: int((8 * time.Hour).Seconds())})
	JSON(w, http.StatusOK, map[string]string{"status": "OK", "redirect_to": result.RedirectTo})
}

type exchangeCodeRequest struct {
	Code         string `json:"code"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RedirectURI  string `json:"redirect_uri"`
	CodeVerifier string `json:"code_verifier"`
}

func (h *WebAuthorizationHandler) HandleToken(w http.ResponseWriter, r *http.Request) {
	var req exchangeCodeRequest
	if !DecodeJSON(w, r, &req) {
		return
	}
	result, err := h.svc.Exchange(r.Context(), req.Code, req.ClientID, req.ClientSecret, req.RedirectURI, req.CodeVerifier)
	if err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, map[string]any{"token_type": "Bearer", "access_token": result.AccessToken, "refresh_token": result.RefreshToken, "expires_in": result.ExpiresIn, "user": map[string]string{"id": result.UserID, "email": result.Email, "name": result.Name}, "projects": result.Projects})
}

func (h *WebAuthorizationHandler) HandleLogoutSSO(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(ssoCookieName); err == nil {
		_ = h.svc.LogoutSSO(r.Context(), cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: ssoCookieName, Value: "", Path: "/api/v1/auth", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	JSON(w, http.StatusOK, map[string]string{"status": "OK"})
}

func edgeLoginRequest(r *http.Request) service.LoginRequest {
	ipHash := hashString(r.RemoteAddr)
	uaHash := hashString(r.UserAgent())
	return service.LoginRequest{IPHash: &ipHash, UserAgentHash: &uaHash, Platform: new("web")}
}
