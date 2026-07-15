package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"auth-service/internal/db"
	"github.com/jackc/pgx/v5/pgtype"
)

type webAuthStoreStub struct{ client db.Client }

func (s webAuthStoreStub) GetClient(context.Context, string) (db.Client, error) { return s.client, nil }
func (s webAuthStoreStub) CreateBrowserSSOSession(context.Context, db.CreateBrowserSSOSessionParams) error {
	return nil
}
func (s webAuthStoreStub) GetBrowserSSOSessionByHash(context.Context, string) (db.BrowserSSOSession, error) {
	return db.BrowserSSOSession{}, nil
}
func (s webAuthStoreStub) TouchBrowserSSOSession(context.Context, pgtype.UUID) error   { return nil }
func (s webAuthStoreStub) RevokeBrowserSSOSessionByHash(context.Context, string) error { return nil }

func TestPKCES256(t *testing.T) {
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if !verifyPKCE(verifier, challenge) {
		t.Fatal("valid verifier rejected")
	}
	if verifyPKCE(verifier+"x", challenge) {
		t.Fatal("invalid verifier accepted")
	}
}

func TestRedirectRequiresExactRegisteredURI(t *testing.T) {
	svc := NewWebAuthorizationService(webAuthStoreStub{client: db.Client{ID: "farmacia_web", ClientType: "web", Status: "ACTIVE", AllowedRedirectUris: []string{"https://farmacia.test/auth/callback"}, DisplayName: "Farmacia", CreatedAt: pgtype.Timestamptz{Time: time.Now(), Valid: true}}}, nil, nil, "https://login.test")
	if _, err := svc.validWebClient(context.Background(), "farmacia_web", "https://farmacia.test/auth/callback"); err != nil {
		t.Fatalf("registered redirect rejected: %v", err)
	}
	if _, err := svc.validWebClient(context.Background(), "farmacia_web", "https://evil.test/auth/callback"); err == nil {
		t.Fatal("unregistered redirect accepted")
	}
}
