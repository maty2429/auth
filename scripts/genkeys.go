package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
)

func main() {
	err := os.MkdirAll("certs", 0700)
	if err != nil {
		return
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	// Guardar clave privada PKCS1
	privFile, _ := os.Create("certs/private.pem")
	err = pem.Encode(privFile, &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})
	if err != nil {
		return
	}
	err = privFile.Close()
	if err != nil {
		return
	}

	// Guardar clave pública PKIX
	pubBytes, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubFile, _ := os.Create("certs/public.pem")
	err = pem.Encode(pubFile, &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubBytes,
	})
	if err != nil {
		return
	}
	err = pubFile.Close()
	if err != nil {
		return
	}

	println("✓ Par RSA 2048 generado en certs/private.pem y certs/public.pem")
}
