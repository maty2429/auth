package service

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func TestVerifyAccessTokenForAudience(t *testing.T) {
	tokenSvc := NewTokenService(generateTestKeys(t), 900)
	tok, err := tokenSvc.IssueAccessToken(context.Background(), AccessTokenParams{
		UserID:    "user-123",
		SessionID: "session-123",
		ClientID:  "mobile_app",
	})
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	if _, err := tokenSvc.VerifyAccessTokenForAudience(tok, "mobile_app"); err != nil {
		t.Fatalf("expected mobile_app audience to pass: %v", err)
	}
	if _, err := tokenSvc.VerifyAccessTokenForAudience(tok, "farmacia_web"); err == nil {
		t.Fatal("expected wrong audience to fail")
	}
}

func TestAdminTokenCarriesOnlyGlobalRole(t *testing.T) {
	tokenSvc := NewTokenService(generateTestKeys(t), 900)
	tok, err := tokenSvc.IssueAccessToken(context.Background(), AccessTokenParams{UserID: "admin", SessionID: "session", ClientID: "admin_web", GlobalRoles: []int16{1}})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := tokenSvc.VerifyAccessTokenForAudience(tok, "admin_web")
	if err != nil {
		t.Fatal(err)
	}
	if len(claims.GlobalRoles) != 1 || claims.GlobalRoles[0] != 1 || len(claims.Projects) != 0 || claims.ProjectID != nil {
		t.Fatalf("invalid admin claims: %+v", claims)
	}
}

func TestVerifyAccessTokenRejectsMissingKID(t *testing.T) {
	keys := generateTestKeys(t)
	tokenSvc := NewTokenService(keys, 900)
	now := time.Now()
	claims := jwtClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "auth-service",
			Subject:   "user-123",
			Audience:  jwt.ClaimStrings{"mobile_app"},
			ExpiresAt: jwt.NewNumericDate(now.Add(15 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        uuid.NewString(),
		},
		ClientID: "mobile_app",
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(keys.PrivateKey)
	if err != nil {
		t.Fatalf("SignedString: %v", err)
	}
	if _, err := tokenSvc.VerifyAccessToken(tok); err == nil {
		t.Fatal("expected missing kid to fail")
	}
}
