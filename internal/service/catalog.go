package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"auth-service/internal/db"
	"auth-service/internal/domain"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

type CatalogService struct{ pool *pgxpool.Pool }

func NewCatalogService(pool *pgxpool.Pool) *CatalogService { return &CatalogService{pool: pool} }

type ProjectInput struct {
	ID   int32  `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

func (s *CatalogService) CreateProject(ctx context.Context, in ProjectInput) (db.Project, error) {
	if in.ID <= 0 || strings.TrimSpace(in.Slug) == "" || strings.TrimSpace(in.Name) == "" {
		return db.Project{}, domain.ErrProjectNotFound
	}
	row := s.pool.QueryRow(ctx, `INSERT INTO projects(id,slug,name) VALUES($1,$2,$3) RETURNING id,slug,name,status,created_at`, in.ID, strings.ToLower(strings.TrimSpace(in.Slug)), strings.TrimSpace(in.Name))
	var p db.Project
	err := row.Scan(&p.ID, &p.Slug, &p.Name, &p.Status, &p.CreatedAt)
	return p, err
}
func (s *CatalogService) ListProjects(ctx context.Context) ([]db.Project, error) {
	rows, err := s.pool.Query(ctx, `SELECT id,slug,name,status,created_at FROM projects ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []db.Project
	for rows.Next() {
		var p db.Project
		if err := rows.Scan(&p.ID, &p.Slug, &p.Name, &p.Status, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
func (s *CatalogService) UpdateProject(ctx context.Context, id int32, slug, name string) (db.Project, error) {
	row := s.pool.QueryRow(ctx, `UPDATE projects SET slug=COALESCE(NULLIF($2,''),slug),name=COALESCE(NULLIF($3,''),name) WHERE id=$1 RETURNING id,slug,name,status,created_at`, id, strings.ToLower(strings.TrimSpace(slug)), strings.TrimSpace(name))
	var p db.Project
	err := row.Scan(&p.ID, &p.Slug, &p.Name, &p.Status, &p.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		err = domain.ErrProjectNotFound
	}
	return p, err
}
func (s *CatalogService) SetProjectStatus(ctx context.Context, id int32, status string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE projects SET status=$2 WHERE id=$1`, id, status)
	if err == nil && tag.RowsAffected() == 0 {
		return domain.ErrProjectNotFound
	}
	if err == nil && status == "DISABLED" {
		_, _ = s.pool.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE client_id IN (SELECT id FROM clients WHERE project_id=$1) AND revoked_at IS NULL`, id)
	}
	return err
}

type ClientInput struct {
	ID                   string   `json:"id"`
	DisplayName          string   `json:"display_name"`
	ClientType           string   `json:"client_type"`
	ProjectID            *int32   `json:"project_id,omitempty"`
	RequiredGlobalRoleID *int16   `json:"required_global_role_id,omitempty"`
	AllowedRedirectURIs  []string `json:"allowed_redirect_uris"`
}
type ClientResult struct {
	Client       db.Client `json:"client"`
	ClientSecret string    `json:"client_secret,omitempty"`
}

func (s *CatalogService) CreateClient(ctx context.Context, in ClientInput) (ClientResult, error) {
	if err := validateClientInput(in); err != nil {
		return ClientResult{}, err
	}
	var secret, hash string
	if in.ClientType == "web" {
		secret = randomClientSecret()
		var err error
		hash, err = HashPassword(secret)
		if err != nil {
			return ClientResult{}, err
		}
	}
	row := s.pool.QueryRow(ctx, `INSERT INTO clients(id,display_name,client_type,project_id,required_global_role_id,allowed_redirect_uris,client_secret_hash) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,client_type,project_id,allowed_redirect_uris,status,created_at,display_name,client_secret_hash,required_global_role_id`, in.ID, in.DisplayName, in.ClientType, in.ProjectID, in.RequiredGlobalRoleID, in.AllowedRedirectURIs, nullableString(hash))
	var c db.Client
	err := scanClient(row, &c)
	return ClientResult{Client: c, ClientSecret: secret}, err
}
func (s *CatalogService) ListClients(ctx context.Context) ([]db.Client, error) {
	rows, err := s.pool.Query(ctx, `SELECT id,client_type,project_id,allowed_redirect_uris,status,created_at,display_name,client_secret_hash,required_global_role_id FROM clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []db.Client
	for rows.Next() {
		var c db.Client
		if err := scanClient(rows, &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
func (s *CatalogService) UpdateClient(ctx context.Context, id string, in ClientInput) (db.Client, error) {
	in.ID = id
	if err := validateClientInput(in); err != nil {
		return db.Client{}, err
	}
	row := s.pool.QueryRow(ctx, `UPDATE clients SET display_name=$2,client_type=$3,project_id=$4,required_global_role_id=$5,allowed_redirect_uris=$6 WHERE id=$1 RETURNING id,client_type,project_id,allowed_redirect_uris,status,created_at,display_name,client_secret_hash,required_global_role_id`, id, in.DisplayName, in.ClientType, in.ProjectID, in.RequiredGlobalRoleID, in.AllowedRedirectURIs)
	var c db.Client
	err := scanClient(row, &c)
	if errors.Is(err, pgx.ErrNoRows) {
		err = domain.ErrNotFound
	}
	return c, err
}
func (s *CatalogService) SetClientStatus(ctx context.Context, id, status string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE clients SET status=$2 WHERE id=$1`, id, status)
	if err == nil && tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	if err == nil && status == "DISABLED" {
		_, _ = s.pool.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE client_id=$1 AND revoked_at IS NULL`, id)
	}
	return err
}
func (s *CatalogService) RotateClientSecret(ctx context.Context, id string) (string, error) {
	secret := randomClientSecret()
	hash, err := HashPassword(secret)
	if err != nil {
		return "", err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE clients SET client_secret_hash=$2 WHERE id=$1 AND client_type='web'`, id, hash)
	if err == nil && tag.RowsAffected() == 0 {
		return "", domain.ErrNotFound
	}
	return secret, err
}
func (s *CatalogService) AssignGlobalRole(ctx context.Context, userID string, roleID int16, actorID string) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return domain.ErrUserNotFound
	}
	aid, err := uuid.Parse(actorID)
	if err != nil {
		return domain.ErrAccessDenied
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO user_global_roles(user_id,role_id,assigned_by) VALUES($1,$2,$3) ON CONFLICT(user_id,role_id) DO UPDATE SET status='ACTIVE',assigned_at=now(),assigned_by=EXCLUDED.assigned_by`, pgtype.UUID{Bytes: uid, Valid: true}, roleID, pgtype.UUID{Bytes: aid, Valid: true})
	if err == nil {
		s.revokeUserSessions(ctx, pgtype.UUID{Bytes: uid, Valid: true})
	}
	return err
}
func (s *CatalogService) RemoveGlobalRole(ctx context.Context, userID string, roleID int16) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return domain.ErrUserNotFound
	}
	_, err = s.pool.Exec(ctx, `UPDATE user_global_roles SET status='DISABLED' WHERE user_id=$1 AND role_id=$2`, pgtype.UUID{Bytes: uid, Valid: true}, roleID)
	if err == nil {
		s.revokeUserSessions(ctx, pgtype.UUID{Bytes: uid, Valid: true})
	}
	return err
}

func (s *CatalogService) revokeUserSessions(ctx context.Context, userID pgtype.UUID) {
	_, _ = s.pool.Exec(ctx, `UPDATE refresh_tokens SET status='REVOKED',revoked_at=now() WHERE user_id=$1 AND status<>'REVOKED'`, userID)
	_, _ = s.pool.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID)
	_, _ = s.pool.Exec(ctx, `UPDATE browser_sso_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID)
}

type rowScanner interface{ Scan(...any) error }

func scanClient(row rowScanner, c *db.Client) error {
	return row.Scan(&c.ID, &c.ClientType, &c.ProjectID, &c.AllowedRedirectUris, &c.Status, &c.CreatedAt, &c.DisplayName, &c.ClientSecretHash, &c.RequiredGlobalRoleID)
}
func nullableString(v string) any {
	if v == "" {
		return nil
	}
	return v
}
func randomClientSecret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
func validateClientInput(in ClientInput) error {
	if strings.TrimSpace(in.ID) == "" || strings.TrimSpace(in.DisplayName) == "" || (in.ClientType != "web" && in.ClientType != "mobile") {
		return domain.ErrAccessDenied
	}
	if in.ClientType == "mobile" {
		if in.ProjectID != nil || in.RequiredGlobalRoleID != nil || len(in.AllowedRedirectURIs) > 0 {
			return domain.ErrAccessDenied
		}
		return nil
	}
	if (in.ProjectID == nil) == (in.RequiredGlobalRoleID == nil) || len(in.AllowedRedirectURIs) == 0 {
		return domain.ErrAccessDenied
	}
	for _, raw := range in.AllowedRedirectURIs {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil {
			return domain.ErrAccessDenied
		}
		host, _, _ := net.SplitHostPort(u.Host)
		if host == "" {
			host = u.Hostname()
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1")) {
			return fmt.Errorf("redirect URI insegura")
		}
	}
	return nil
}
