package grpcserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"auth-service/internal/platform"
	"github.com/google/uuid"
	authv1 "github.com/maty2429/contracts/gen/go/auth/v1"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type Server struct {
	authv1.UnimplementedAuthServiceServer
	authv1.UnimplementedAdminServiceServer
	handler http.Handler
}

func New(cfg platform.Config, handler http.Handler) (*grpc.Server, error) {
	opts := []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(recoveryInterceptor, requestIDInterceptor, loggingInterceptor),
	}
	if cfg.Env == "production" || cfg.GRPCTLSCertFile != "" {
		creds, err := serverCredentials(cfg)
		if err != nil {
			return nil, err
		}
		opts = append(opts, grpc.Creds(creds))
		if cfg.GRPCTLSClientSAN != "" {
			opts[0] = grpc.ChainUnaryInterceptor(recoveryInterceptor, requestIDInterceptor, peerIdentityInterceptor(cfg.GRPCTLSClientSAN), loggingInterceptor)
		}
	}

	grpcServer := grpc.NewServer(opts...)
	bridge := &Server{handler: handler}
	authv1.RegisterAuthServiceServer(grpcServer, bridge)
	authv1.RegisterAdminServiceServer(grpcServer, bridge)
	healthServer := health.NewServer()
	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthServer.SetServingStatus(authv1.AuthService_ServiceDesc.ServiceName, healthpb.HealthCheckResponse_SERVING)
	healthServer.SetServingStatus(authv1.AdminService_ServiceDesc.ServiceName, healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(grpcServer, healthServer)
	return grpcServer, nil
}

func serverCredentials(cfg platform.Config) (credentials.TransportCredentials, error) {
	cert, err := tls.LoadX509KeyPair(cfg.GRPCTLSCertFile, cfg.GRPCTLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load gRPC server certificate: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.GRPCTLSCAFile)
	if err != nil {
		return nil, fmt.Errorf("read gRPC client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("gRPC client CA contains no certificates")
	}
	return credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}), nil
}

func recoveryInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			slog.Error("panic in gRPC handler", "method", info.FullMethod, "panic", recovered, "stack", string(debug.Stack()))
			err = grpcError(codes.Internal, "INTERNAL_ERROR", "ocurrió un error interno")
		}
	}()
	return handler(ctx, req)
}

func requestIDInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	if len(md.Get("x-request-id")) == 0 {
		md = md.Copy()
		md.Set("x-request-id", uuid.NewString())
		ctx = metadata.NewIncomingContext(ctx, md)
	}
	return handler(ctx, req)
}

func loggingInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	started := time.Now()
	resp, err := handler(ctx, req)
	md, _ := metadata.FromIncomingContext(ctx)
	slog.Info("gRPC request", "method", info.FullMethod, "code", status.Code(err), "duration_ms", time.Since(started).Milliseconds(), "request_id", first(md.Get("x-request-id")))
	return resp, err
}

func peerIdentityInterceptor(expectedSAN string) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		p, ok := peer.FromContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "missing peer identity")
		}
		tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
		if !ok || len(tlsInfo.State.PeerCertificates) == 0 || tlsInfo.State.PeerCertificates[0].VerifyHostname(expectedSAN) != nil {
			return nil, status.Error(codes.Unauthenticated, "invalid gateway identity")
		}
		return handler(ctx, req)
	}
}

func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func grpcError(code codes.Code, reason, message string) error {
	st := status.New(code, message)
	withDetails, err := st.WithDetails(&errdetails.ErrorInfo{Reason: reason, Domain: "auth-service"})
	if err != nil {
		return st.Err()
	}
	return withDetails.Err()
}

func codeForHTTP(httpStatus int) codes.Code {
	switch httpStatus {
	case http.StatusBadRequest:
		return codes.InvalidArgument
	case http.StatusUnauthorized:
		return codes.Unauthenticated
	case http.StatusForbidden:
		return codes.PermissionDenied
	case http.StatusNotFound:
		return codes.NotFound
	case http.StatusConflict:
		return codes.AlreadyExists
	case http.StatusTooManyRequests:
		return codes.ResourceExhausted
	case http.StatusGatewayTimeout:
		return codes.DeadlineExceeded
	case http.StatusServiceUnavailable:
		return codes.Unavailable
	default:
		return codes.Internal
	}
}

func (s *Server) invoke(ctx context.Context, in *authv1.GatewayRequest, method, path string) (*authv1.GatewayResponse, error) {
	for key, value := range in.GetPathParams() {
		path = strings.ReplaceAll(path, "{"+key+"}", url.PathEscape(value))
	}
	query := make(url.Values, len(in.GetQueryParams()))
	for key, value := range in.GetQueryParams() {
		query.Set(key, value)
	}
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	req := httptest.NewRequestWithContext(ctx, method, path, bytes.NewReader(in.GetJsonBody()))
	req.Header.Set("Content-Type", "application/json")
	md, _ := metadata.FromIncomingContext(ctx)
	copyMetadataHeader(req.Header, md, "authorization", "Authorization")
	copyMetadataHeader(req.Header, md, "x-request-id", "X-Request-ID")
	if hash := first(md.Get("x-client-ip-hash")); hash != "" {
		req.RemoteAddr = hash
	}
	if hash := first(md.Get("x-user-agent-hash")); hash != "" {
		req.Header.Set("User-Agent", hash)
	}
	if token := in.GetRefreshToken(); token != "" {
		req.AddCookie(&http.Cookie{Name: "refresh_token", Value: token, Path: "/auth"})
	}
	if token := in.GetSsoToken(); token != "" {
		req.AddCookie(&http.Cookie{Name: "auth_sso", Value: token, Path: "/api/v1/auth"})
	}

	recorder := httptest.NewRecorder()
	s.handler.ServeHTTP(recorder, req)
	result := recorder.Result()
	defer result.Body.Close()
	body := recorder.Body.Bytes()
	if result.StatusCode >= 400 {
		payload := errorBody{Error: "INTERNAL_ERROR", Message: "ocurrió un error interno"}
		_ = json.Unmarshal(body, &payload)
		return nil, grpcError(codeForHTTP(result.StatusCode), payload.Error, payload.Message)
	}
	setCookie := result.Header.Get("Set-Cookie")
	delivery := authv1.RefreshTokenDelivery_REFRESH_TOKEN_DELIVERY_BODY
	if setCookie != "" {
		delivery = authv1.RefreshTokenDelivery_REFRESH_TOKEN_DELIVERY_HTTP_ONLY_COOKIE
	}
	return &authv1.GatewayResponse{HttpStatus: int32(result.StatusCode), JsonBody: body, SetCookie: setCookie, RefreshTokenDelivery: delivery, Location: result.Header.Get("Location")}, nil
}

func copyMetadataHeader(header http.Header, md metadata.MD, metadataKey, headerKey string) {
	if value := first(md.Get(metadataKey)); value != "" {
		header.Set(headerKey, value)
	}
}

func (s *Server) Login(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/login")
}
func (s *Server) MobileLogin(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/mobile/login")
}
func (s *Server) BeginAuthorization(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodGet, "/auth/authorize")
}
func (s *Server) GetAuthorizationRequest(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodGet, "/auth/authorization-requests/{request_id}")
}
func (s *Server) LoginForAuthorization(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/authorization/login")
}
func (s *Server) ExchangeAuthorizationCode(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/token")
}
func (s *Server) LogoutSSO(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/sso/logout")
}
func (s *Server) Refresh(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/refresh")
}
func (s *Server) Logout(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/logout")
}
func (s *Server) LogoutAll(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/logout-all")
}
func (s *Server) GetMe(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodGet, "/auth/me")
}
func (s *Server) ListSessions(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodGet, "/auth/sessions")
}
func (s *Server) RevokeSession(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodDelete, "/auth/sessions/{session_id}")
}
func (s *Server) ChangePassword(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/password/change")
}
func (s *Server) ChangeRequiredPassword(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/password/change-required")
}
func (s *Server) StartRecovery(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/password/recovery/start")
}
func (s *Server) ConfirmRecovery(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/password/recovery/confirm")
}
func (s *Server) IssueServiceToken(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/auth/service-token")
}
func (s *Server) GetJWKS(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodGet, "/.well-known/jwks.json")
}
func (s *Server) CreateProject(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/projects")
}
func (s *Server) ListProjects(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodGet, "/admin/projects")
}
func (s *Server) UpdateProject(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPatch, "/admin/projects/{project_id}")
}
func (s *Server) EnableProject(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/projects/{project_id}/enable")
}
func (s *Server) DisableProject(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/projects/{project_id}/disable")
}
func (s *Server) CreateClient(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/clients")
}
func (s *Server) ListClients(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodGet, "/admin/clients")
}
func (s *Server) UpdateClient(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPatch, "/admin/clients/{client_id}")
}
func (s *Server) EnableClient(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/clients/{client_id}/enable")
}
func (s *Server) DisableClient(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/clients/{client_id}/disable")
}
func (s *Server) RotateClientSecret(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/clients/{client_id}/rotate-secret")
}
func (s *Server) AssignGlobalRole(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPut, "/admin/users/{user_id}/global-roles/{role_id}")
}
func (s *Server) RemoveGlobalRole(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodDelete, "/admin/users/{user_id}/global-roles/{role_id}")
}
func (s *Server) CreateUser(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/users")
}
func (s *Server) ListUsers(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodGet, "/admin/users")
}
func (s *Server) UpdateUser(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPatch, "/admin/users/{user_id}")
}
func (s *Server) DisableUser(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/users/{user_id}/disable")
}
func (s *Server) EnableUser(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/users/{user_id}/enable")
}
func (s *Server) AssignRole(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/users/{user_id}/roles")
}
func (s *Server) RemoveRole(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodDelete, "/admin/users/{user_id}/roles/{project_id}/{role_id}")
}
func (s *Server) ListSecurityEvents(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodGet, "/admin/security-events")
}
func (s *Server) CreateServiceAccount(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPost, "/admin/service-accounts")
}
func (s *Server) ListServiceAccounts(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodGet, "/admin/service-accounts")
}
func (s *Server) UpdateServiceAccount(ctx context.Context, in *authv1.GatewayRequest) (*authv1.GatewayResponse, error) {
	return s.invoke(ctx, in, http.MethodPatch, "/admin/service-accounts/{id}")
}
