package platform

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"os"
)

// RSAKeys contiene el par de claves RSA cargado al arranque.
type RSAKeys struct {
	PrivateKey *rsa.PrivateKey
	PublicKey  *rsa.PublicKey
	// KID es el identificador de la clave activa (va en el header JWT).
	KID string
}

// JWKS representa el JSON Web Key Set público para el endpoint /.well-known/jwks.json
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWK es una clave pública RSA en formato JSON Web Key.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// LoadKeys carga el par de claves RSA desde los paths definidos en la config.
// Termina el proceso si no puede cargar las claves (fail-closed al arranque).
func LoadKeys(cfg Config) *RSAKeys {
	// Leer clave privada
	privBytes, err := os.ReadFile(cfg.JWTPrivateKeyPath)
	if err != nil {
		slog.Error("no se pudo leer la clave privada RSA", "path", cfg.JWTPrivateKeyPath, "error", err)
		os.Exit(1)
	}

	block, _ := pem.Decode(privBytes)
	if block == nil {
		slog.Error("clave privada RSA no es PEM válido", "path", cfg.JWTPrivateKeyPath)
		os.Exit(1)
	}

	var privateKey *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		privateKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, parseErr := x509.ParsePKCS8PrivateKey(block.Bytes)
		if parseErr != nil {
			err = parseErr
		} else {
			var ok bool
			privateKey, ok = key.(*rsa.PrivateKey)
			if !ok {
				slog.Error("clave privada no es de tipo RSA")
				os.Exit(1)
			}
		}
	default:
		slog.Error("tipo de bloque PEM no reconocido", "type", block.Type)
		os.Exit(1)
	}

	if err != nil {
		slog.Error("error parseando clave privada RSA", "error", err)
		os.Exit(1)
	}
	if privateKey.N.BitLen() < 2048 {
		slog.Error("clave privada RSA demasiado pequeña", "bits", privateKey.N.BitLen(), "min_bits", 2048)
		os.Exit(1)
	}

	// Derivar KID del fingerprint del módulo (simplificado para dev)
	kid := deriveKID(privateKey)

	slog.Info("claves RSA cargadas", "kid", kid, "bits", privateKey.N.BitLen())

	return &RSAKeys{
		PrivateKey: privateKey,
		PublicKey:  &privateKey.PublicKey,
		KID:        kid,
	}
}

// BuildJWKS construye el JWKS con la clave pública activa.
func (k *RSAKeys) BuildJWKS() JWKS {
	pub := k.PublicKey
	return JWKS{
		Keys: []JWK{
			{
				Kty: "RSA",
				Use: "sig",
				Kid: k.KID,
				Alg: "RS256",
				N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			},
		},
	}
}

// deriveKID genera un KID simple basado en los primeros bytes del módulo RSA (en base64).
func deriveKID(key *rsa.PrivateKey) string {
	nBytes := key.N.Bytes()
	if len(nBytes) > 8 {
		nBytes = nBytes[:8]
	}
	return fmt.Sprintf("key-%s", base64.RawURLEncoding.EncodeToString(nBytes))
}
