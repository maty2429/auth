package service

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"auth-service/internal/domain"
	"auth-service/internal/platform"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// TokenService gestiona la emisión y verificación de JWT RS256 y refresh tokens opacos.
type TokenService struct {
	keys           *platform.RSAKeys
	accessTokenTTL time.Duration
}

// NewTokenService crea un TokenService con las claves RSA cargadas.
func NewTokenService(keys *platform.RSAKeys, accessTokenTTLSecs int) *TokenService {
	return &TokenService{
		keys:           keys,
		accessTokenTTL: time.Duration(accessTokenTTLSecs) * time.Second,
	}
}

// --- JWT ---

// jwtClaims mapea los claims propios del servicio al formato que golang-jwt entiende.
type jwtClaims struct {
	jwt.RegisteredClaims
	SessionID      string                `json:"session_id,omitempty"`
	ClientID       string                `json:"client_id,omitempty"`
	Projects       []domain.TokenProject `json:"projects,omitempty"`
	ProjectID      *int32                `json:"project_id,omitempty"`
	RoleID         *int16                `json:"role_id,omitempty"`
	GlobalRoles    []int16               `json:"global_roles,omitempty"`
	AllowedActions []string              `json:"allowed_actions,omitempty"`
	IsService      bool                  `json:"is_service,omitempty"`
}

// IssueAccessToken emite un JWT RS256 firmado con la clave privada activa.
// Para clientes mobile (multi-proyecto) usa el campo Projects.
// Para clientes web (un proyecto) usa ProjectID + RoleID.
func (s *TokenService) IssueAccessToken(ctx context.Context, params AccessTokenParams) (string, error) {
	now := time.Now()
	exp := now.Add(s.accessTokenTTL)
	jti := uuid.New().String()

	claims := jwtClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "auth-service",
			Subject:   params.UserID,
			Audience:  jwt.ClaimStrings{params.ClientID},
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        jti,
		},
		SessionID:   params.SessionID,
		ClientID:    params.ClientID,
		Projects:    params.Projects,
		ProjectID:   params.ProjectID,
		RoleID:      params.RoleID,
		GlobalRoles: params.GlobalRoles,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = s.keys.KID

	signed, err := token.SignedString(s.keys.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("firmar access token: %w", err)
	}
	return signed, nil
}

// IssueLimitedToken emite un JWT de corta vida (5 min) que SOLO sirve para
// cambiar la contraseña. Se usa cuando el usuario está en PENDING_PASSWORD_CHANGE.
func (s *TokenService) IssueLimitedToken(ctx context.Context, userID, sessionID string) (string, error) {
	now := time.Now()
	claims := jwtClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "auth-service",
			Subject:   userID,
			Audience:  jwt.ClaimStrings{"password-change"},
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        uuid.New().String(),
		},
		SessionID: sessionID,
		ClientID:  "password-change",
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = s.keys.KID
	return token.SignedString(s.keys.PrivateKey)
}

// VerifyAccessToken parsea y valida un JWT: firma RSA, expiración y audiencia.
// Devuelve los claims si es válido.
func (s *TokenService) VerifyAccessToken(tokenString string) (*domain.AccessTokenClaims, error) {
	keyFunc := func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodRS256 {
			return nil, fmt.Errorf("algoritmo inesperado: %v", t.Header["alg"])
		}
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" || kid != s.keys.KID {
			return nil, fmt.Errorf("kid inesperado")
		}
		return s.keys.PublicKey, nil
	}

	parsed, err := jwt.ParseWithClaims(tokenString, &jwtClaims{}, keyFunc)
	if err != nil {
		return nil, domain.ErrTokenInvalid
	}

	c, ok := parsed.Claims.(*jwtClaims)
	if !ok || !parsed.Valid {
		return nil, domain.ErrTokenInvalid
	}
	if c.Issuer != "auth-service" || c.Subject == "" || c.ExpiresAt == nil || c.IssuedAt == nil || c.ID == "" || len(c.Audience) == 0 {
		return nil, domain.ErrTokenInvalid
	}

	result := &domain.AccessTokenClaims{
		Issuer:         c.Issuer,
		Subject:        c.Subject,
		Audience:       []string(c.Audience),
		ExpiresAt:      c.ExpiresAt.Time,
		IssuedAt:       c.IssuedAt.Time,
		JWTID:          c.ID,
		SessionID:      c.SessionID,
		ClientID:       c.ClientID,
		Projects:       c.Projects,
		ProjectID:      c.ProjectID,
		RoleID:         c.RoleID,
		GlobalRoles:    c.GlobalRoles,
		AllowedActions: c.AllowedActions,
		IsService:      c.IsService,
	}
	return result, nil
}

// VerifyAccessTokenForAudience valida un JWT y exige que su aud contenga uno
// de los valores esperados. Si expectedAudiences esta vacio, solo aplica las
// validaciones base de VerifyAccessToken.
func (s *TokenService) VerifyAccessTokenForAudience(tokenString string, expectedAudiences ...string) (*domain.AccessTokenClaims, error) {
	claims, err := s.VerifyAccessToken(tokenString)
	if err != nil {
		return nil, err
	}
	if len(expectedAudiences) == 0 {
		return claims, nil
	}
	for _, got := range claims.Audience {
		for _, want := range expectedAudiences {
			if got == want {
				return claims, nil
			}
		}
	}
	return nil, domain.ErrAccessDenied
}

// IssueServiceToken emite un JWT RS256 de corta vida (1 hora) para service accounts.
func (s *TokenService) IssueServiceToken(ctx context.Context, clientID string, allowedServices, allowedActions []string) (string, error) {
	now := time.Now()
	exp := now.Add(1 * time.Hour)
	jti := uuid.New().String()

	claims := jwtClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "auth-service",
			Subject:   clientID,
			Audience:  jwt.ClaimStrings(allowedServices),
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        jti,
		},
		AllowedActions: allowedActions,
		IsService:      true,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = s.keys.KID

	signed, err := token.SignedString(s.keys.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("firmar service token: %w", err)
	}
	return signed, nil
}

// PublicKey expone la clave pública RSA para que el handler JWKS la sirva.
func (s *TokenService) PublicKey() *rsa.PublicKey {
	return s.keys.PublicKey
}

// --- Refresh token ---

// IssueRefreshToken genera un refresh token opaco (32 bytes aleatorios) y su hash SHA-256.
// El caller persiste SOLO el hash en la base de datos.
// El token raw se envía al cliente y nunca se vuelve a ver.
func (s *TokenService) IssueRefreshToken(sessionID, userID uuid.UUID, ttl time.Duration) (*domain.RefreshTokenInfo, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generar refresh token: %w", err)
	}

	tokenRaw := hex.EncodeToString(raw)
	hash := sha256.Sum256([]byte(tokenRaw))
	tokenHash := hex.EncodeToString(hash[:])

	return &domain.RefreshTokenInfo{
		ID:        uuid.New(),
		SessionID: sessionID,
		UserID:    userID,
		FamilyID:  uuid.New(),
		TokenRaw:  tokenRaw,
		TokenHash: tokenHash,
		ExpiresAt: time.Now().Add(ttl),
	}, nil
}

// HashToken devuelve SHA-256 de un token opaco (para buscar en la BD al hacer refresh/logout).
func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// --- Parámetros ---

// AccessTokenParams agrupa los datos necesarios para emitir un access token.
type AccessTokenParams struct {
	UserID    string
	SessionID string
	ClientID  string
	// Mobile: lista de proyectos
	Projects []domain.TokenProject
	// Web: un solo proyecto
	ProjectID   *int32
	RoleID      *int16
	GlobalRoles []int16
}
