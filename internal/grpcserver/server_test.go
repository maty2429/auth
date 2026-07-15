package grpcserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"auth-service/internal/platform"
	authv1 "github.com/maty2429/contracts/gen/go/auth/v1"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func TestBridgePreservesSuccessCookieAndMetadata(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Request-ID") != "req-1" {
			t.Errorf("request id not propagated")
		}
		if r.RemoteAddr != "hashed-ip" {
			t.Errorf("client hash not propagated: %q", r.RemoteAddr)
		}
		http.SetCookie(w, &http.Cookie{Name: "refresh_token", Value: "secret", Path: "/auth", HttpOnly: true, Secure: true})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"OK"}`))
	})
	server := &Server{handler: mux}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-request-id", "req-1", "x-client-ip-hash", "hashed-ip"))
	response, err := server.Login(ctx, &authv1.GatewayRequest{JsonBody: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if response.GetHttpStatus() != http.StatusOK || response.GetRefreshTokenDelivery() != authv1.RefreshTokenDelivery_REFRESH_TOKEN_DELIVERY_HTTP_ONLY_COOKIE {
		t.Fatalf("unexpected response: %+v", response)
	}
	if response.GetSetCookie() == "" {
		t.Fatal("expected Set-Cookie")
	}
}

func TestMTLSAcceptsOnlyExpectedGatewaySAN(t *testing.T) {
	files := createTestPKI(t)
	server, err := New(platform.Config{Env: "production", GRPCTLSCertFile: files.serverCert, GRPCTLSKeyFile: files.serverKey, GRPCTLSCAFile: files.caCert, GRPCTLSClientSAN: "gateway.internal"}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	for _, test := range []struct {
		name, cert, key string
		wantOK          bool
	}{
		{name: "expected SAN", cert: files.goodClientCert, key: files.goodClientKey, wantOK: true},
		{name: "unexpected SAN", cert: files.badClientCert, key: files.badClientKey, wantOK: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			clientCertificate, err := tlsCertificate(test.cert, test.key)
			if err != nil {
				t.Fatal(err)
			}
			caPEM, _ := os.ReadFile(files.caCert)
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(caPEM)
			conn, err := grpc.NewClient("passthrough:///auth", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCertificate}, ServerName: "auth.internal"})))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_, err = healthpb.NewHealthClient(conn).Check(context.Background(), &healthpb.HealthCheckRequest{})
			if test.wantOK && err != nil {
				t.Fatalf("health: %v", err)
			}
			if !test.wantOK && status.Code(err) != codes.Unauthenticated {
				t.Fatalf("expected Unauthenticated, got %v", err)
			}
		})
	}
}

type testPKI struct{ caCert, serverCert, serverKey, goodClientCert, goodClientKey, badClientCert, badClientKey string }

func createTestPKI(t *testing.T) testPKI {
	t.Helper()
	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	caPath := filepath.Join(dir, "ca.pem")
	writePEM(t, caPath, "CERTIFICATE", caDER)
	serverCert, serverKey := issueTestCertificate(t, dir, "server", "auth.internal", x509.ExtKeyUsageServerAuth, ca, caKey, 2)
	goodCert, goodKey := issueTestCertificate(t, dir, "good-client", "gateway.internal", x509.ExtKeyUsageClientAuth, ca, caKey, 3)
	badCert, badKey := issueTestCertificate(t, dir, "bad-client", "other.internal", x509.ExtKeyUsageClientAuth, ca, caKey, 4)
	return testPKI{caCert: caPath, serverCert: serverCert, serverKey: serverKey, goodClientCert: goodCert, goodClientKey: goodKey, badClientCert: badCert, badClientKey: badKey}
}

func issueTestCertificate(t *testing.T, dir, name, dnsName string, usage x509.ExtKeyUsage, ca *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: dnsName}, DNSNames: []string{dnsName}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, name+".pem"), filepath.Join(dir, name+"-key.pem")
	writePEM(t, certPath, "CERTIFICATE", der)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	writePEM(t, keyPath, "EC PRIVATE KEY", keyDER)
	return certPath, keyPath
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func tlsCertificate(cert, key string) (tls.Certificate, error) { return tls.LoadX509KeyPair(cert, key) }

func TestBridgeConvertsHTTPErrorToErrorInfo(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/me", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"TOKEN_INVALID","message":"token inválido"}`))
	})
	server := &Server{handler: mux}
	_, err := server.GetMe(context.Background(), &authv1.GatewayRequest{})
	if status.Code(err).String() != "Unauthenticated" {
		t.Fatalf("unexpected status: %v", err)
	}
	st, _ := status.FromError(err)
	found := false
	for _, detail := range st.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.GetReason() == "TOKEN_INVALID" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing ErrorInfo reason")
	}
}
