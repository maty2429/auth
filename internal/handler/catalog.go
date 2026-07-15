package handler

import (
	"net/http"
	"strconv"

	"auth-service/internal/service"
)

type CatalogHandler struct{ svc *service.CatalogService }

func NewCatalogHandler(svc *service.CatalogService) *CatalogHandler { return &CatalogHandler{svc: svc} }

func (h *CatalogHandler) CreateProject(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	var in service.ProjectInput
	if !DecodeJSON(w, r, &in) {
		return
	}
	p, err := h.svc.CreateProject(r.Context(), in)
	if err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusCreated, p)
}
func (h *CatalogHandler) ListProjects(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	p, err := h.svc.ListProjects(r.Context())
	if err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, p)
}
func (h *CatalogHandler) UpdateProject(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	id, ok := pathInt32(w, r, "project_id")
	if !ok {
		return
	}
	var in service.ProjectInput
	if !DecodeJSON(w, r, &in) {
		return
	}
	p, err := h.svc.UpdateProject(r.Context(), id, in.Slug, in.Name)
	if err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, p)
}
func (h *CatalogHandler) EnableProject(w http.ResponseWriter, r *http.Request) {
	h.projectStatus(w, r, "ACTIVE")
}
func (h *CatalogHandler) DisableProject(w http.ResponseWriter, r *http.Request) {
	h.projectStatus(w, r, "DISABLED")
}
func (h *CatalogHandler) projectStatus(w http.ResponseWriter, r *http.Request, status string) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	id, ok := pathInt32(w, r, "project_id")
	if !ok {
		return
	}
	if err := h.svc.SetProjectStatus(r.Context(), id, status); err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, map[string]string{"status": status})
}

func (h *CatalogHandler) CreateClient(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	var in service.ClientInput
	if !DecodeJSON(w, r, &in) {
		return
	}
	result, err := h.svc.CreateClient(r.Context(), in)
	if err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusCreated, result)
}
func (h *CatalogHandler) ListClients(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	clients, err := h.svc.ListClients(r.Context())
	if err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, clients)
}
func (h *CatalogHandler) UpdateClient(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	var in service.ClientInput
	if !DecodeJSON(w, r, &in) {
		return
	}
	client, err := h.svc.UpdateClient(r.Context(), r.PathValue("client_id"), in)
	if err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, client)
}
func (h *CatalogHandler) EnableClient(w http.ResponseWriter, r *http.Request) {
	h.clientStatus(w, r, "ACTIVE")
}
func (h *CatalogHandler) DisableClient(w http.ResponseWriter, r *http.Request) {
	h.clientStatus(w, r, "DISABLED")
}
func (h *CatalogHandler) clientStatus(w http.ResponseWriter, r *http.Request, status string) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	if err := h.svc.SetClientStatus(r.Context(), r.PathValue("client_id"), status); err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, map[string]string{"status": status})
}
func (h *CatalogHandler) RotateClientSecret(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	secret, err := h.svc.RotateClientSecret(r.Context(), r.PathValue("client_id"))
	if err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, map[string]string{"client_secret": secret})
}
func (h *CatalogHandler) AssignGlobalRole(w http.ResponseWriter, r *http.Request) {
	claims := checkSuperAdmin(w, r)
	if claims == nil {
		return
	}
	role, ok := pathInt16(w, r, "role_id")
	if !ok {
		return
	}
	if err := h.svc.AssignGlobalRole(r.Context(), r.PathValue("user_id"), role, claims.Subject); err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, map[string]string{"status": "ASSIGNED"})
}
func (h *CatalogHandler) RemoveGlobalRole(w http.ResponseWriter, r *http.Request) {
	if checkSuperAdmin(w, r) == nil {
		return
	}
	role, ok := pathInt16(w, r, "role_id")
	if !ok {
		return
	}
	if err := h.svc.RemoveGlobalRole(r.Context(), r.PathValue("user_id"), role); err != nil {
		RespondError(w, err)
		return
	}
	JSON(w, http.StatusOK, map[string]string{"status": "REMOVED"})
}

func pathInt32(w http.ResponseWriter, r *http.Request, name string) (int32, bool) {
	v, err := strconv.ParseInt(r.PathValue(name), 10, 32)
	if err != nil {
		RespondErrorCode(w, http.StatusBadRequest, "INVALID_ID", name+" inválido")
		return 0, false
	}
	return int32(v), true
}
func pathInt16(w http.ResponseWriter, r *http.Request, name string) (int16, bool) {
	v, err := strconv.ParseInt(r.PathValue(name), 10, 16)
	if err != nil {
		RespondErrorCode(w, http.StatusBadRequest, "INVALID_ID", name+" inválido")
		return 0, false
	}
	return int16(v), true
}
