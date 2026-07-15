package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"auth-service/internal/db"
	"auth-service/internal/domain"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/redis/go-redis/v9"
)

const (
	authorizationRequestTTL = 10 * time.Minute
	authorizationCodeTTL    = 60 * time.Second
	ssoSessionTTL           = 8 * time.Hour
)

type WebAuthorizationStore interface {
	GetClient(context.Context, string) (db.Client, error)
	CreateBrowserSSOSession(context.Context, db.CreateBrowserSSOSessionParams) error
	GetBrowserSSOSessionByHash(context.Context, string) (db.BrowserSSOSession, error)
	TouchBrowserSSOSession(context.Context, pgtype.UUID) error
	RevokeBrowserSSOSessionByHash(context.Context, string) error
}

type AuthorizationRequest struct {
	ID            string    `json:"request_id"`
	ClientID      string    `json:"client_id"`
	DisplayName   string    `json:"display_name"`
	ProjectID     *int32    `json:"project_id,omitempty"`
	RedirectURI   string    `json:"redirect_uri"`
	State         string    `json:"state"`
	CodeChallenge string    `json:"code_challenge"`
	CreatedAt     time.Time `json:"created_at"`
}

type authorizationCodePayload struct {
	Request       AuthorizationRequest `json:"request"`
	UserID        string               `json:"user_id"`
	IPHash        *string              `json:"ip_hash,omitempty"`
	UserAgentHash *string              `json:"user_agent_hash,omitempty"`
}

type WebAuthorizationService struct {
	store    WebAuthorizationStore
	login    *LoginService
	rdb      *redis.Client
	loginURL string
}

func NewWebAuthorizationService(store WebAuthorizationStore, login *LoginService, rdb *redis.Client, loginURL string) *WebAuthorizationService {
	return &WebAuthorizationService{store: store, login: login, rdb: rdb, loginURL: strings.TrimRight(loginURL, "/")}
}

func (s *WebAuthorizationService) Begin(ctx context.Context, clientID, redirectURI, state, challenge, method, ssoToken string, meta LoginRequest) (string, error) {
	client, err := s.validWebClient(ctx, clientID, redirectURI)
	if err != nil {
		return "", err
	}
	if state == "" || len(state) > 512 || method != "S256" || len(challenge) < 43 || len(challenge) > 128 {
		return "", domain.ErrTokenInvalid
	}
	req := AuthorizationRequest{ID: randomHex(32), ClientID: client.ID, DisplayName: client.DisplayName, ProjectID: client.ProjectID, RedirectURI: redirectURI, State: state, CodeChallenge: challenge, CreatedAt: time.Now()}
	data, _ := json.Marshal(req)
	if err := s.rdb.Set(ctx, "authreq:"+req.ID, data, authorizationRequestTTL).Err(); err != nil {
		return "", fmt.Errorf("guardar solicitud: %w", err)
	}
	if ssoToken != "" {
		if session, sessionErr := s.validSSO(ctx, ssoToken); sessionErr == nil {
			accessErr := s.login.CheckWebAccess(ctx, session.UserID, client.ID)
			if accessErr == nil {
				_ = s.store.TouchBrowserSSOSession(ctx, session.ID)
				return s.createCode(ctx, req, pgUUIDToString(session.UserID), meta)
			}
			if errors.Is(accessErr, domain.ErrAccessDenied) {
				return callbackError(req, "access_denied"), nil
			}
		}
	}
	loginURL, err := url.Parse(s.loginURL)
	if err != nil || loginURL.Scheme == "" || loginURL.Host == "" {
		return "", fmt.Errorf("AUTH_LOGIN_URL inválida")
	}
	q := loginURL.Query()
	q.Set("request_id", req.ID)
	loginURL.RawQuery = q.Encode()
	return loginURL.String(), nil
}

func (s *WebAuthorizationService) GetRequest(ctx context.Context, id string) (*AuthorizationRequest, error) {
	data, err := s.rdb.Get(ctx, "authreq:"+id).Bytes()
	if err != nil {
		return nil, domain.ErrNotFound
	}
	var req AuthorizationRequest
	if json.Unmarshal(data, &req) != nil {
		return nil, domain.ErrNotFound
	}
	return &req, nil
}

type AuthorizationLoginResult struct {
	RedirectTo             string
	SSOToken               string
	PasswordChangeRequired bool
	ChangeToken            string
}

func (s *WebAuthorizationService) Login(ctx context.Context, requestID, email, password string, meta LoginRequest) (*AuthorizationLoginResult, error) {
	req, err := s.GetRequest(ctx, requestID)
	if err != nil {
		return nil, err
	}
	user, err := s.login.Authenticate(ctx, email, password)
	if errors.Is(err, domain.ErrPasswordChangeRequired) && user != nil {
		limited, tokenErr := s.login.tokenSvc.IssueLimitedToken(ctx, pgUUIDToString(user.ID), "")
		if tokenErr != nil {
			return nil, tokenErr
		}
		return &AuthorizationLoginResult{PasswordChangeRequired: true, ChangeToken: limited}, nil
	}
	if err != nil {
		return nil, err
	}
	if err := s.login.CheckWebAccess(ctx, user.ID, req.ClientID); err != nil {
		return nil, err
	}
	userID, _ := uuid.FromBytes(user.ID.Bytes[:])
	ssoToken := randomHex(32)
	ssoID := uuid.New()
	if err := s.store.CreateBrowserSSOSession(ctx, db.CreateBrowserSSOSessionParams{ID: pgtype.UUID{Bytes: ssoID, Valid: true}, UserID: pgtype.UUID{Bytes: userID, Valid: true}, TokenHash: HashToken(ssoToken), IPHash: meta.IPHash, UserAgentHash: meta.UserAgentHash, ExpiresAt: time.Now().Add(ssoSessionTTL)}); err != nil {
		return nil, fmt.Errorf("crear SSO: %w", err)
	}
	redirect, err := s.createCode(ctx, *req, userID.String(), meta)
	if err != nil {
		return nil, err
	}
	return &AuthorizationLoginResult{RedirectTo: redirect, SSOToken: ssoToken}, nil
}

func (s *WebAuthorizationService) Exchange(ctx context.Context, code, clientID, clientSecret, redirectURI, verifier string) (*LoginResult, error) {
	client, err := s.validWebClient(ctx, clientID, redirectURI)
	if err != nil || client.ClientSecretHash == nil || clientSecret == "" || !verifyArgon2id(clientSecret, *client.ClientSecretHash) {
		return nil, domain.ErrInvalidCredentials
	}
	data, err := s.rdb.GetDel(ctx, "authcode:"+HashToken(code)).Bytes()
	if err != nil {
		return nil, domain.ErrTokenInvalid
	}
	var payload authorizationCodePayload
	if json.Unmarshal(data, &payload) != nil {
		return nil, domain.ErrTokenInvalid
	}
	if payload.Request.ClientID != clientID || payload.Request.RedirectURI != redirectURI || !verifyPKCE(verifier, payload.Request.CodeChallenge) {
		return nil, domain.ErrTokenInvalid
	}
	userID, parseErr := uuid.Parse(payload.UserID)
	if parseErr != nil {
		return nil, domain.ErrTokenInvalid
	}
	return s.login.IssueForUser(ctx, pgtype.UUID{Bytes: userID, Valid: true}, LoginRequest{ClientID: clientID, IPHash: payload.IPHash, UserAgentHash: payload.UserAgentHash, Platform: new("web")})
}

func (s *WebAuthorizationService) LogoutSSO(ctx context.Context, raw string) error {
	if raw == "" {
		return nil
	}
	return s.store.RevokeBrowserSSOSessionByHash(ctx, HashToken(raw))
}

func (s *WebAuthorizationService) validWebClient(ctx context.Context, id, redirect string) (db.Client, error) {
	client, err := s.store.GetClient(ctx, id)
	if err != nil || client.Status != "ACTIVE" || client.ClientType != "web" {
		return db.Client{}, domain.ErrAccessDenied
	}
	valid := false
	for _, allowed := range client.AllowedRedirectUris {
		if allowed == redirect {
			valid = true
			break
		}
	}
	parsed, parseErr := url.Parse(redirect)
	isLocalHTTP := parseErr == nil && parsed.Scheme == "http" && (parsed.Hostname() == "localhost" || parsed.Hostname() == "127.0.0.1")
	if !valid || parseErr != nil || (parsed.Scheme != "https" && !isLocalHTTP) || parsed.Host == "" || parsed.Fragment != "" || parsed.User != nil {
		return db.Client{}, domain.ErrAccessDenied
	}
	return client, nil
}

func (s *WebAuthorizationService) validSSO(ctx context.Context, raw string) (db.BrowserSSOSession, error) {
	session, err := s.store.GetBrowserSSOSessionByHash(ctx, HashToken(raw))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return session, err
	}
	if err != nil || session.RevokedAt.Valid || !session.ExpiresAt.Valid || session.ExpiresAt.Time.Before(time.Now()) {
		return session, domain.ErrTokenInvalid
	}
	return session, nil
}

func (s *WebAuthorizationService) createCode(ctx context.Context, req AuthorizationRequest, userID string, meta LoginRequest) (string, error) {
	code := randomHex(32)
	payload, _ := json.Marshal(authorizationCodePayload{Request: req, UserID: userID, IPHash: meta.IPHash, UserAgentHash: meta.UserAgentHash})
	if err := s.rdb.Set(ctx, "authcode:"+HashToken(code), payload, authorizationCodeTTL).Err(); err != nil {
		return "", err
	}
	_ = s.rdb.Del(ctx, "authreq:"+req.ID).Err()
	u, _ := url.Parse(req.RedirectURI)
	q := u.Query()
	q.Set("code", code)
	q.Set("state", req.State)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func callbackError(req AuthorizationRequest, code string) string {
	u, _ := url.Parse(req.RedirectURI)
	q := u.Query()
	q.Set("error", code)
	q.Set("state", req.State)
	u.RawQuery = q.Encode()
	return u.String()
}

func verifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:]) == challenge
}

func randomHex(size int) string {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
