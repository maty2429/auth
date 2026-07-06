package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
)

func main() {
	os.MkdirAll("certs", 0700)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	// Guardar clave privada PKCS1
	privFile, _ := os.Create("certs/private.pem")
	pem.Encode(privFile, &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})
	privFile.Close()

	// Guardar clave pública PKIX
	pubBytes, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubFile, _ := os.Create("certs/public.pem")
	pem.Encode(pubFile, &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubBytes,
	})
	pubFile.Close()

	println("✓ Par RSA 2048 generado en certs/private.pem y certs/public.pem")
}
