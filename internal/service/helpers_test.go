package service

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"auth-service/internal/platform"
)

// generateTestKeys genera un par RSA 2048 en memoria para tests.
// No usa archivos del disco — cada test tiene su propio par fresco.
func generateTestKeys(t *testing.T) *platform.RSAKeys {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generar clave RSA para test: %v", err)
	}
	return &platform.RSAKeys{
		PrivateKey: priv,
		PublicKey:  &priv.PublicKey,
		KID:        "test-key-001",
	}
}
