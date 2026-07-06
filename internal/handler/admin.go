package handler

import (
	"encoding/json"
	"net/http"
	"strconv"

	"auth-service/internal/domain"
	"auth-service/internal/middleware"
	"auth-service/internal/service"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// AdminHandler contiene los handlers de administración de usuarios y roles.
type AdminHandler struct {
	adminSvc *service.AdminService
}

// NewAdminHandler crea un AdminHandler.
func NewAdminHandler(adminSvc *service.AdminService) *AdminHandler {
	return &AdminHandler{adminSvc: adminSvc}
}

// checkAdmin es un helper que valida que el usuario actual tenga rol de administrador.
func checkAdmin(w http.ResponseWriter, r *http.Request) *domain.AccessTokenClaims {
	claims := middleware.ClaimsFromContext(r.Context())
	if claims == nil {
		RespondErrorCode(w, http.StatusUnauthorized, "MISSING_TOKEN", "no autorizado")
		return nil
	}

	isAdmin := false
	if claims.RoleID != nil && (*claims.RoleID == 1 || *claims.RoleID == 2) {
		isAdmin = true
	}
	for _, p := range claims.Projects {
		if p.RoleID == 1 || p.RoleID == 2 {
			isAdmin = true
		}
	}

	if !isAdmin {
		RespondErrorCode(w, http.StatusForbidden, "ACCESS_DENIED", "se requieren privilegios de administrador")
		return nil
	}

	return claims
}

func isSuperAdmin(claims *domain.AccessTokenClaims) bool {
	if claims.RoleID != nil && *claims.RoleID == 1 {
		return true
	}
	for _, p := range claims.Projects {
		if p.RoleID == 1 {
			return true
		}
	}
	return false
}

func canAdminProject(claims *domain.AccessTokenClaims, projectID int32) bool {
	if isSuperAdmin(claims) {
		return true
	}
	if claims.ProjectID != nil && *claims.ProjectID == projectID && claims.RoleID != nil && *claims.RoleID == 2 {
		return true
	}
	for _, p := range claims.Projects {
		if p.ProjectID == projectID && p.RoleID == 2 {
			return true
		}
	}
	return false
}

func checkSuperAdmin(w http.ResponseWriter, r *http.Request) *domain.AccessTokenClaims {
	claims := checkAdmin(w, r)
	if claims == nil {
		return nil
	}
	if !isSuperAdmin(claims) {
		RespondErrorCode(w, http.StatusForbidden, "ACCESS_DENIED", "se requieren privilegios de super administrador")
		return nil
	}
	return claims
}

// ─────────────────────────────────────────────
// POST /admin/users
// ─────────────────────────────────────────────

type createUserRequest struct {
	Email string  `json:"email"`
	Name  string  `json:"name"`
	Rut   *string `json:"rut,omitempty"`
	Phone *string `json:"phone,omitempty"`
}

type createUserResponse struct {
	Status            string        `json:"status"`
	User              adminUserInfo `json:"user"`
	TemporaryPassword string        `json:"temporary_password"`
}

type adminUserInfo struct {
	ID     string `json:"id"`
	Email  string `json:"email"`
	Name   string `json:"name"`
	Rut    string `json:"rut,omitempty"`
	Phone  string `json:"phone,omitempty"`
	Status string `json:"status"`
}

// HandleCreateUser procesa POST /admin/users.
func (h *AdminHandler) HandleCreateUser(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}

	var req createUserRequest
	if !DecodeJSON(w, r, &req) {
		return
	}

	if req.Email == "" || req.Name == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_FIELDS", "email y nombre son requeridos")
		return
	}

	result, err := h.adminSvc.CreateUser(r.Context(), service.CreateUserParams{
		Email: req.Email,
		Name:  req.Name,
		Rut:   req.Rut,
		Phone: req.Phone,
	})
	if err != nil {
		RespondError(w, err)
		return
	}

	rutVal := ""
	if result.User.Rut != nil {
		rutVal = *result.User.Rut
	}
	phoneVal := ""
	if result.User.Phone != nil {
		phoneVal = *result.User.Phone
	}

	JSON(w, http.StatusCreated, createUserResponse{
		Status: "CREATED",
		User: adminUserInfo{
			ID:     pgUUIDToString(result.User.ID),
			Email:  result.User.Email,
			Name:   result.User.Name,
			Rut:    rutVal,
			Phone:  phoneVal,
			Status: result.User.Status,
		},
		TemporaryPassword: result.TempPassword,
	})
}

// ─────────────────────────────────────────────
// GET /admin/users
// ─────────────────────────────────────────────

// HandleListUsers procesa GET /admin/users.
func (h *AdminHandler) HandleListUsers(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}

	q := r.URL.Query()
	status := q.Get("status")
	name := q.Get("name")
	limitVal := q.Get("limit")
	offsetVal := q.Get("offset")

	var limit int32 = 10
	if limitVal != "" {
		if l, err := strconv.ParseInt(limitVal, 10, 32); err == nil {
			limit = int32(l)
		}
	}
	var offset int32 = 0
	if offsetVal != "" {
		if o, err := strconv.ParseInt(offsetVal, 10, 32); err == nil {
			offset = int32(o)
		}
	}

	users, err := h.adminSvc.ListUsers(r.Context(), status, name, limit, offset)
	if err != nil {
		RespondError(w, err)
		return
	}

	JSON(w, http.StatusOK, users)
}

// ─────────────────────────────────────────────
// PATCH /admin/users/{user_id}
// ─────────────────────────────────────────────

type updateUserRequest struct {
	Name  string  `json:"name"`
	Rut   *string `json:"rut,omitempty"`
	Phone *string `json:"phone,omitempty"`
}

// HandleUpdateUser procesa PATCH /admin/users/{user_id}.
func (h *AdminHandler) HandleUpdateUser(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}

	userID := r.PathValue("user_id")
	if userID == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_USER_ID", "user_id es requerido")
		return
	}

	var req updateUserRequest
	if !DecodeJSON(w, r, &req) {
		return
	}

	if req.Name == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_NAME", "el nombre es requerido")
		return
	}

	user, err := h.adminSvc.UpdateUser(r.Context(), service.UpdateUserParams{
		ID:    userID,
		Name:  req.Name,
		Rut:   req.Rut,
		Phone: req.Phone,
	})
	if err != nil {
		RespondError(w, err)
		return
	}

	JSON(w, http.StatusOK, user)
}

// ─────────────────────────────────────────────
// POST /admin/users/{user_id}/disable
// ─────────────────────────────────────────────

// HandleDisableUser procesa POST /admin/users/{user_id}/disable.
func (h *AdminHandler) HandleDisableUser(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}

	userID := r.PathValue("user_id")
	if userID == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_USER_ID", "user_id es requerido")
		return
	}

	err := h.adminSvc.DisableUser(r.Context(), userID)
	if err != nil {
		RespondError(w, err)
		return
	}

	JSON(w, http.StatusOK, map[string]string{"status": "OK"})
}

// ─────────────────────────────────────────────
// POST /admin/users/{user_id}/enable
// ─────────────────────────────────────────────

// HandleEnableUser procesa POST /admin/users/{user_id}/enable.
func (h *AdminHandler) HandleEnableUser(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}

	userID := r.PathValue("user_id")
	if userID == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_USER_ID", "user_id es requerido")
		return
	}

	err := h.adminSvc.EnableUser(r.Context(), userID)
	if err != nil {
		RespondError(w, err)
		return
	}

	JSON(w, http.StatusOK, map[string]string{"status": "OK"})
}

// ─────────────────────────────────────────────
// Role endpoints
// ─────────────────────────────────────────────

type assignRoleRequest struct {
	ProjectID int32 `json:"project_id"`
	RoleID    int16 `json:"role_id"`
}

// HandleAssignRole procesa POST /admin/users/{user_id}/roles.
func (h *AdminHandler) HandleAssignRole(w http.ResponseWriter, r *http.Request) {
	claims := checkAdmin(w, r)
	if claims == nil {
		return
	}

	userID := r.PathValue("user_id")
	if userID == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_USER_ID", "user_id es requerido")
		return
	}

	var req assignRoleRequest
	if !DecodeJSON(w, r, &req) {
		return
	}

	if req.ProjectID <= 0 || req.RoleID <= 0 {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_FIELDS", "project_id y role_id son requeridos")
		return
	}
	if !canAdminProject(claims, req.ProjectID) || (req.RoleID == 1 && !isSuperAdmin(claims)) {
		RespondErrorCode(w, http.StatusForbidden, "ACCESS_DENIED", "no puedes administrar roles fuera de tu proyecto")
		return
	}

	err := h.adminSvc.AssignRole(r.Context(), userID, req.ProjectID, req.RoleID, claims.Subject)
	if err != nil {
		RespondError(w, err)
		return
	}

	JSON(w, http.StatusOK, map[string]string{"status": "OK"})
}

// HandleRemoveRole procesa DELETE /admin/users/{user_id}/roles/{project_id}/{role_id}.
func (h *AdminHandler) HandleRemoveRole(w http.ResponseWriter, r *http.Request) {
	claims := checkAdmin(w, r)
	if claims == nil {
		return
	}

	userID := r.PathValue("user_id")
	projectIDStr := r.PathValue("project_id")
	roleIDStr := r.PathValue("role_id")

	if userID == "" || projectIDStr == "" || roleIDStr == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_FIELDS", "todos los parámetros de ruta son requeridos")
		return
	}

	projectID, err := strconv.ParseInt(projectIDStr, 10, 32)
	if err != nil {
		RespondErrorCode(w, http.StatusBadRequest, "INVALID_PROJECT_ID", "project_id debe ser un entero")
		return
	}

	roleID, err := strconv.ParseInt(roleIDStr, 10, 16)
	if err != nil {
		RespondErrorCode(w, http.StatusBadRequest, "INVALID_ROLE_ID", "role_id debe ser un entero")
		return
	}
	if !canAdminProject(claims, int32(projectID)) {
		RespondErrorCode(w, http.StatusForbidden, "ACCESS_DENIED", "no puedes administrar roles fuera de tu proyecto")
		return
	}

	err = h.adminSvc.RemoveRole(r.Context(), userID, int32(projectID), int16(roleID))
	if err != nil {
		RespondError(w, err)
		return
	}

	JSON(w, http.StatusOK, map[string]string{"status": "OK"})
}

type securityEventInfo struct {
	ID               int64           `json:"id"`
	EventType        string          `json:"event_type"`
	UserID           string          `json:"user_id,omitempty"`
	ServiceAccountID *string         `json:"service_account_id,omitempty"`
	ActorID          string          `json:"actor_id,omitempty"`
	SessionID        string          `json:"session_id,omitempty"`
	IPHash           *string         `json:"ip_hash,omitempty"`
	Metadata         json.RawMessage `json:"metadata"`
	CreatedAt        string          `json:"created_at"`
}

func (h *AdminHandler) HandleListSecurityEvents(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	q := r.URL.Query()
	limit := parseInt32Default(q.Get("limit"), 50)
	offset := parseInt32Default(q.Get("offset"), 0)
	events, err := h.adminSvc.ListSecurityEvents(r.Context(), q.Get("user_id"), q.Get("event_type"), limit, offset)
	if err != nil {
		RespondError(w, err)
		return
	}
	res := make([]securityEventInfo, 0, len(events))
	for _, e := range events {
		metadata := json.RawMessage(e.Metadata)
		if len(metadata) == 0 {
			metadata = json.RawMessage(`{}`)
		}
		res = append(res, securityEventInfo{
			ID:               e.ID,
			EventType:        e.EventType,
			UserID:           pgUUIDToString(e.UserID),
			ServiceAccountID: e.ServiceAccountID,
			ActorID:          pgUUIDToString(e.ActorID),
			SessionID:        pgUUIDToString(e.SessionID),
			IPHash:           e.IpHash,
			Metadata:         metadata,
			CreatedAt:        e.CreatedAt.Time.Format(http.TimeFormat),
		})
	}
	JSON(w, http.StatusOK, res)
}

type createServiceAccountRequest struct {
	ID              string   `json:"id"`
	ServiceName     string   `json:"service_name"`
	Secret          string   `json:"secret"`
	AllowedServices []string `json:"allowed_services"`
	AllowedActions  []string `json:"allowed_actions"`
}

type serviceAccountInfo struct {
	ID              string   `json:"id"`
	ServiceName     string   `json:"service_name"`
	AllowedServices []string `json:"allowed_services"`
	AllowedActions  []string `json:"allowed_actions"`
	Status          string   `json:"status"`
}

func (h *AdminHandler) HandleCreateServiceAccount(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	var req createServiceAccountRequest
	if !DecodeJSON(w, r, &req) {
		return
	}
	sa, err := h.adminSvc.CreateServiceAccount(r.Context(), service.CreateServiceAccountParams{
		ID:              req.ID,
		ServiceName:     req.ServiceName,
		Secret:          req.Secret,
		AllowedServices: req.AllowedServices,
		AllowedActions:  req.AllowedActions,
	})
	if err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusCreated, serviceAccountInfo{
		ID:              sa.ID,
		ServiceName:     sa.ServiceName,
		AllowedServices: sa.AllowedServices,
		AllowedActions:  sa.AllowedActions,
		Status:          sa.Status,
	})
}

func (h *AdminHandler) HandleListServiceAccounts(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	items, err := h.adminSvc.ListServiceAccounts(r.Context())
	if err != nil {
		RespondError(w, err)
		return
	}
	res := make([]serviceAccountInfo, 0, len(items))
	for _, sa := range items {
		res = append(res, serviceAccountInfo{
			ID:              sa.ID,
			ServiceName:     sa.ServiceName,
			AllowedServices: sa.AllowedServices,
			AllowedActions:  sa.AllowedActions,
			Status:          sa.Status,
		})
	}
	JSON(w, http.StatusOK, res)
}

type updateServiceAccountRequest struct {
	Status string `json:"status"`
}

func (h *AdminHandler) HandleUpdateServiceAccount(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	id := r.PathValue("id")
	if id == "" {
		RespondErrorCode(w, http.StatusBadRequest, "MISSING_ID", "id es requerido")
		return
	}
	var req updateServiceAccountRequest
	if !DecodeJSON(w, r, &req) {
		return
	}
	if err := h.adminSvc.UpdateServiceAccountStatus(r.Context(), id, req.Status); err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, map[string]string{"status": "OK"})
}

// pgUUIDToString es un helper para convertir pgtype.UUID a string.
func pgUUIDToString(id pgtype.UUID) string {
	if !id.Valid {
		return ""
	}
	// Reutilizar la lógica de conversión por bytes
	u, err := uuid.FromBytes(id.Bytes[:])
	if err != nil {
		return ""
	}
	return u.String()
}

func parseInt32Default(raw string, def int32) int32 {
	if raw == "" {
		return def
	}
	n, err := strconv.ParseInt(raw, 10, 32)
	if err != nil {
		return def
	}
	return int32(n)
}
