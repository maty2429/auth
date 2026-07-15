package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"auth-service/internal/db"
	"auth-service/internal/grpcserver"
	"auth-service/internal/handler"
	"auth-service/internal/middleware"
	"auth-service/internal/observability"
	"auth-service/internal/platform"
	"auth-service/internal/service"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func main() {
	// 1. Config + logger estructurado
	cfg := platform.Load()
	slog.SetDefault(observability.NewLogger("auth", cfg.Env))

	slog.Info("arrancando auth-service",
		"env", cfg.Env,
		"port", cfg.HTTPPort,
		"temp_password_mode", cfg.TempPasswordMode,
	)

	// 2. Conexiones (fail-closed: exits si no conectan)
	pool := platform.NewPostgres(cfg)
	defer pool.Close()

	rdb := platform.NewRedis(cfg)
	defer func(rdb *redis.Client) {
		err := rdb.Close()
		if err != nil {

		}
	}(rdb)

	// 3. Claves RSA
	keys := platform.LoadKeys(cfg)
	jwks := keys.BuildJWKS()

	// 4. Capa de datos (sqlc)
	queries := db.New(pool)

	// 5. Mailer placeholder
	mailer := platform.NewNoopMailer()

	// 6. Services
	tokenSvc := service.NewTokenService(keys, cfg.AccessTokenTTLSecs)
	loginSvc := service.NewLoginService(queries, tokenSvc, rdb)
	webAuthSvc := service.NewWebAuthorizationService(queries, loginSvc, rdb, cfg.AuthLoginURL)
	refreshSvc := service.NewRefreshService(queries, rdb, tokenSvc, pool)
	passwordSvc := service.NewPasswordService(queries, rdb, tokenSvc, mailer, pool)
	adminSvc := service.NewAdminService(queries, rdb, tokenSvc, mailer, &cfg, pool)
	catalogSvc := service.NewCatalogService(pool)
	saSvc := service.NewServiceAccountService(queries, tokenSvc)

	// 7. Handlers
	limiter := middleware.NewRateLimiter(rdb)
	authHandler := handler.NewAuthHandler(loginSvc, tokenSvc, refreshSvc, passwordSvc, saSvc, limiter)
	webAuthHandler := handler.NewWebAuthorizationHandler(webAuthSvc)
	adminHandler := handler.NewAdminHandler(adminSvc)
	catalogHandler := handler.NewCatalogHandler(catalogSvc)

	// 8. Router
	handlerChain := buildRouter(pool, rdb, jwks, authHandler, webAuthHandler, adminHandler, catalogHandler, tokenSvc)

	// 9. Servidor HTTP con graceful shutdown
	srv := &http.Server{
		Addr:         fmt.Sprintf(":%s", cfg.HTTPPort),
		Handler:      handlerChain,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	grpcSrv, err := grpcserver.New(cfg, handlerChain)
	if err != nil {
		slog.Error("no se pudo configurar el servidor gRPC", "error", err)
		os.Exit(1)
	}
	grpcListener, err := net.Listen("tcp", cfg.GRPCAddr)
	if err != nil {
		slog.Error("no se pudo escuchar en el puerto gRPC", "addr", cfg.GRPCAddr, "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	serverErrors := make(chan error, 2)
	go func() {
		slog.Info("servidor HTTP legado escuchando", "addr", srv.Addr, "deprecated", true)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErrors <- fmt.Errorf("servidor HTTP: %w", err)
		}
	}()
	go func() {
		slog.Info("servidor gRPC escuchando", "addr", cfg.GRPCAddr, "mtls", cfg.Env == "production")
		if err := grpcSrv.Serve(grpcListener); err != nil {
			serverErrors <- fmt.Errorf("servidor gRPC: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-serverErrors:
		slog.Error("servidor finalizó inesperadamente", "error", err)
		stop()
	}
	slog.Info("señal de cierre recibida, apagando...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("error en el graceful shutdown", "error", err)
	}
	grpcDone := make(chan struct{})
	go func() {
		grpcSrv.GracefulStop()
		close(grpcDone)
	}()
	select {
	case <-grpcDone:
	case <-shutdownCtx.Done():
		grpcSrv.Stop()
	}

	slog.Info("auth-service apagado correctamente")
}

// buildRouter construye el ServeMux con todos los endpoints y middleware aplicados.
func buildRouter(pool *pgxpool.Pool, rdb *redis.Client, jwks platform.JWKS, authHandler *handler.AuthHandler, webAuthHandler *handler.WebAuthorizationHandler, adminHandler *handler.AdminHandler, catalogHandler *handler.CatalogHandler, tokenSvc *service.TokenService) http.Handler {
	mux := http.NewServeMux()

	// ── Infraestructura ──────────────────────────────────────────
	mux.HandleFunc("GET /health", healthHandler(pool, rdb))
	mux.HandleFunc("GET /.well-known/jwks.json", jwksHandler(jwks))

	// ── Auth ─────────────────────────────────────────────────────
	mux.HandleFunc("POST /auth/login", authHandler.HandleLogin)
	mux.HandleFunc("POST /auth/mobile/login", authHandler.HandleMobileLogin)
	mux.HandleFunc("GET /auth/authorize", webAuthHandler.HandleAuthorize)
	mux.HandleFunc("GET /auth/authorization-requests/{request_id}", webAuthHandler.HandleGetRequest)
	mux.HandleFunc("POST /auth/authorization/login", webAuthHandler.HandleLogin)
	mux.HandleFunc("POST /auth/token", webAuthHandler.HandleToken)
	mux.HandleFunc("POST /auth/sso/logout", webAuthHandler.HandleLogoutSSO)
	mux.HandleFunc("POST /auth/refresh", authHandler.HandleRefresh)
	mux.HandleFunc("POST /auth/logout", authHandler.HandleLogout)
	mux.HandleFunc("POST /auth/service-token", authHandler.HandleServiceToken)

	// Protected routes
	mux.Handle("GET /auth/me", middleware.Chain(
		http.HandlerFunc(authHandler.HandleMe),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("POST /auth/logout-all", middleware.Chain(
		http.HandlerFunc(authHandler.HandleLogoutAll),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("GET /auth/sessions", middleware.Chain(
		http.HandlerFunc(authHandler.HandleSessions),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("DELETE /auth/sessions/{session_id}", middleware.Chain(
		http.HandlerFunc(authHandler.HandleRevokeSession),
		middleware.RequireAuth(tokenSvc, rdb),
	))

	mux.Handle("POST /auth/password/change", middleware.Chain(
		http.HandlerFunc(authHandler.HandlePasswordChange),
		middleware.RequireAuth(tokenSvc, rdb),
	))

	// Permite token limitado (por eso usa middleware.Auth en lugar de RequireAuth)
	mux.Handle("POST /auth/password/change-required", middleware.Chain(
		http.HandlerFunc(authHandler.HandlePasswordChangeRequired),
		middleware.Auth(tokenSvc, rdb),
	))

	// Public password recovery routes
	mux.HandleFunc("POST /auth/password/recovery/start", authHandler.HandlePasswordRecoveryStart)
	mux.HandleFunc("POST /auth/password/recovery/confirm", authHandler.HandlePasswordRecoveryConfirm)

	// ── Admin ────────────────────────────────────────────────────
	mux.Handle("POST /admin/users", middleware.Chain(
		http.HandlerFunc(adminHandler.HandleCreateUser),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("GET /admin/users", middleware.Chain(
		http.HandlerFunc(adminHandler.HandleListUsers),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("PATCH /admin/users/{user_id}", middleware.Chain(
		http.HandlerFunc(adminHandler.HandleUpdateUser),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("POST /admin/users/{user_id}/disable", middleware.Chain(
		http.HandlerFunc(adminHandler.HandleDisableUser),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("POST /admin/users/{user_id}/enable", middleware.Chain(
		http.HandlerFunc(adminHandler.HandleEnableUser),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("POST /admin/users/{user_id}/roles", middleware.Chain(
		http.HandlerFunc(adminHandler.HandleAssignRole),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("DELETE /admin/users/{user_id}/roles/{project_id}/{role_id}", middleware.Chain(
		http.HandlerFunc(adminHandler.HandleRemoveRole),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("GET /admin/security-events", middleware.Chain(
		http.HandlerFunc(adminHandler.HandleListSecurityEvents),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("POST /admin/service-accounts", middleware.Chain(
		http.HandlerFunc(adminHandler.HandleCreateServiceAccount),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("GET /admin/service-accounts", middleware.Chain(
		http.HandlerFunc(adminHandler.HandleListServiceAccounts),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("PATCH /admin/service-accounts/{id}", middleware.Chain(
		http.HandlerFunc(adminHandler.HandleUpdateServiceAccount),
		middleware.RequireAuth(tokenSvc, rdb),
	))
	mux.Handle("POST /admin/projects", middleware.Chain(http.HandlerFunc(catalogHandler.CreateProject), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("GET /admin/projects", middleware.Chain(http.HandlerFunc(catalogHandler.ListProjects), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("PATCH /admin/projects/{project_id}", middleware.Chain(http.HandlerFunc(catalogHandler.UpdateProject), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("POST /admin/projects/{project_id}/enable", middleware.Chain(http.HandlerFunc(catalogHandler.EnableProject), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("POST /admin/projects/{project_id}/disable", middleware.Chain(http.HandlerFunc(catalogHandler.DisableProject), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("POST /admin/clients", middleware.Chain(http.HandlerFunc(catalogHandler.CreateClient), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("GET /admin/clients", middleware.Chain(http.HandlerFunc(catalogHandler.ListClients), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("PATCH /admin/clients/{client_id}", middleware.Chain(http.HandlerFunc(catalogHandler.UpdateClient), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("POST /admin/clients/{client_id}/enable", middleware.Chain(http.HandlerFunc(catalogHandler.EnableClient), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("POST /admin/clients/{client_id}/disable", middleware.Chain(http.HandlerFunc(catalogHandler.DisableClient), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("POST /admin/clients/{client_id}/rotate-secret", middleware.Chain(http.HandlerFunc(catalogHandler.RotateClientSecret), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("PUT /admin/users/{user_id}/global-roles/{role_id}", middleware.Chain(http.HandlerFunc(catalogHandler.AssignGlobalRole), middleware.RequireAuth(tokenSvc, rdb)))
	mux.Handle("DELETE /admin/users/{user_id}/global-roles/{role_id}", middleware.Chain(http.HandlerFunc(catalogHandler.RemoveGlobalRole), middleware.RequireAuth(tokenSvc, rdb)))

	// Apply global middleware chain
	return middleware.Chain(mux, middleware.Recover(), middleware.Logging())
}

// healthHandler responde con el estado de PostgreSQL y Redis.
func healthHandler(pool *pgxpool.Pool, rdb *redis.Client) http.HandlerFunc {
	type depStatus struct {
		Status string `json:"status"`
		Error  string `json:"error,omitempty"`
	}
	type healthResponse struct {
		Status   string    `json:"status"`
		Postgres depStatus `json:"postgres"`
		Redis    depStatus `json:"redis"`
	}

	return func(w http.ResponseWriter, r *http.Request) {
		res := healthResponse{Status: "ok"}

		if err := pool.Ping(r.Context()); err != nil {
			res.Status = "degraded"
			res.Postgres = depStatus{Status: "down", Error: err.Error()}
		} else {
			res.Postgres = depStatus{Status: "up"}
		}

		if err := rdb.Ping(r.Context()).Err(); err != nil {
			res.Status = "degraded"
			res.Redis = depStatus{Status: "down", Error: err.Error()}
		} else {
			res.Redis = depStatus{Status: "up"}
		}

		w.Header().Set("Content-Type", "application/json")
		if res.Status != "ok" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(res)
	}
}

// jwksHandler sirve el JSON Web Key Set con la clave pública RSA activa.
func jwksHandler(jwks platform.JWKS) http.HandlerFunc {
	data, err := json.Marshal(jwks)
	if err != nil {
		slog.Error("error serializando JWKS", "error", err)
		os.Exit(1)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(data)
	}
}
