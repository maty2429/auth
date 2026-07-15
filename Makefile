# ============================================================
# Auth Service — Makefile
# ============================================================

# Cargar variables del .env si existe (para make run, make migrate-up, etc.)
ifneq (,$(wildcard .env))
  include .env
  export
endif

BINARY     = auth-service
MAIN       = ./cmd/authservice
MIGRATIONS = ./migrations

.PHONY: help tidy generate generate-check migrate-up migrate-down migrate-status migrate-baseline seed-dev dev-setup run build fmt fmt-check vet lint lint-basic check-basic check check-ci test test-cover test-race test-integration keys compose-up compose-down docker-build docker-run docker-stop

# ──────────────────────────────────────────────
# Ayuda (target por defecto)
# ──────────────────────────────────────────────
help:
	@echo ""
	@echo "  Auth Service — comandos disponibles"
	@echo ""
	@echo "  make tidy          go mod tidy + go mod verify"
	@echo "  make generate      sqlc generate (requiere sqlc instalado)"
	@echo "  make migrate-up    aplica migraciones pendientes"
	@echo "  make migrate-down  revierte la última migración"
	@echo "  make migrate-status muestra el estado de migraciones"
	@echo "  make migrate-baseline adopta una BD dev creada manualmente"
	@echo "  make seed-dev      crea/restablece el superadmin de prueba"
	@echo "  make dev-setup     levanta dependencias + migra + seed"
	@echo "  make run           go run ./cmd/authservice (con .env cargado)"
	@echo "  make build         compila el binario"
	@echo "  make fmt           formatea el código Go"
	@echo "  make fmt-check     verifica formato Go sin modificar archivos"
	@echo "  make vet           go vet ./..."
	@echo "  make lint-basic    fmt-check + vet + test"
	@echo "  make lint          golangci-lint run ./..."
	@echo "  make check-basic   revisión local sin herramientas externas"
	@echo "  make check         revisión completa local"
	@echo "  make check-ci      revisión completa para CI"
	@echo "  make test          go test ./..."
	@echo "  make test-race     go test -race ./... (requiere CGO/gcc)"
	@echo "  make test-integration  tests Postgres/Redis con Docker Compose"
	@echo "  make keys          genera par RSA dev en certs/"
	@echo "  make compose-up    levanta Postgres/Redis locales"
	@echo "  make compose-down  detiene Postgres/Redis locales"
	@echo "  make docker-build  compila la imagen de docker"
	@echo "  make docker-run    levanta el contenedor de la aplicación"
	@echo "  make docker-stop   detiene y elimina el contenedor"
	@echo ""

# ──────────────────────────────────────────────
# Dependencias Go
# ──────────────────────────────────────────────
tidy:
	go mod tidy
	go mod verify

# ──────────────────────────────────────────────
# sqlc — genera internal/db/
# ──────────────────────────────────────────────
generate:
	sqlc generate
	@echo "✓ internal/db/ generado"

# Verificar que el código generado está al día (útil en CI)
generate-check:
	sqlc generate
	git diff --exit-code internal/db/

# ──────────────────────────────────────────────
# Migraciones versionadas (comando Go interno, sin herramientas externas)
# ──────────────────────────────────────────────
migrate-up:
	@go run ./cmd/migrate -direction up -path $(MIGRATIONS)

migrate-down:
	@go run ./cmd/migrate -direction down -path $(MIGRATIONS)

migrate-status:
	@go run ./cmd/migrate -direction status -path $(MIGRATIONS)

migrate-baseline:
	@go run ./cmd/migrate -direction baseline -path $(MIGRATIONS)

seed-dev:
	@go run ./cmd/seeddev

dev-setup: compose-up migrate-up seed-dev
	@echo "✓ Entorno auth de desarrollo listo"

# ──────────────────────────────────────────────
# Build & Run
# ──────────────────────────────────────────────
run:
	@go run $(MAIN)

build:
	go build -o $(BINARY) $(MAIN)

fmt:
	gofmt -w cmd internal scripts

fmt-check:
	@test -z "$$(gofmt -l cmd internal scripts)" || (echo "Archivos sin gofmt:" && gofmt -l cmd internal scripts && exit 1)

vet:
	go vet ./...

# ──────────────────────────────────────────────
# Tests
# ──────────────────────────────────────────────
test:
	go test ./...

test-cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out

test-race:
	go test -race ./...

test-integration: compose-up
	$(eval AUTH_TEST_DATABASE_URL := postgres://auth_test_user:auth_test_password@localhost:55432/auth_test_db?sslmode=disable)
	$(eval AUTH_TEST_REDIS_ADDR := localhost:6379)
	$(eval AUTH_TEST_REDIS_PASSWORD := redis_password_dev)
	$(eval AUTH_TEST_REDIS_DB := 15)
	AUTH_TEST_DATABASE_URL="$(AUTH_TEST_DATABASE_URL)" AUTH_TEST_REDIS_ADDR="$(AUTH_TEST_REDIS_ADDR)" AUTH_TEST_REDIS_PASSWORD="$(AUTH_TEST_REDIS_PASSWORD)" AUTH_TEST_REDIS_DB="$(AUTH_TEST_REDIS_DB)" go test -tags=integration -count=1 ./internal/integration

# ──────────────────────────────────────────────
# Lint y checks
# ──────────────────────────────────────────────
lint-basic: fmt-check vet test

lint:
	golangci-lint run ./...

deps-check:
	go mod verify

check-basic: deps-check fmt-check vet test

check: check-basic lint

check-ci: generate-check fmt-check vet lint test

# ──────────────────────────────────────────────
# Claves RSA dev
# Genera un par RSA 2048 en certs/ (gitignored)
# ──────────────────────────────────────────────
keys:
	@mkdir -p certs
	openssl genrsa -out certs/private.pem 2048
	openssl rsa -in certs/private.pem -pubout -out certs/public.pem
	@echo "✓ Par RSA generado en certs/"

compose-up:
	docker compose up -d postgres postgres-test redis

compose-down:
	docker compose down

# ──────────────────────────────────────────────
# Docker (Compilación y Ejecución de la Imagen)
# ──────────────────────────────────────────────
docker-build:
	docker build -f Dockerfile -t auth-service:latest ..
	@echo "✓ Imagen Docker compilada (auth-service:latest)"

docker-run:
	docker run -d -p 8081:8081 -p 50051:50051 --name auth-service auth-service:latest
	@echo "✓ Auth iniciado: HTTP legado 8081, gRPC 50051"

docker-stop:
	docker stop auth-service || true
	docker rm auth-service || true
	@echo "✓ Contenedor auth-service detenido y eliminado"
