# syntax=docker/dockerfile:1

# =============================================================================
# Etapa 1: Compilación
# Usamos golang:alpine porque aquí necesitamos las herramientas de compilación.
# =============================================================================
FROM golang:1.26.4-alpine AS builder

# ca-certificates se copia a la imagen final para conexiones TLS/HTTPS.
RUN apk add --no-cache ca-certificates

# Define el directorio de trabajo dentro del contenedor.
WORKDIR /app

# Copia primero go.mod Y go.sum juntos.
# Esto optimiza la cache de Docker: si las dependencias no cambian,
# Docker reutiliza esta capa sin volver a descargarlas.
# Incluir go.sum también garantiza builds reproducibles (verificación de integridad).
COPY go.mod go.sum ./

# Descarga los módulos definidos en go.mod/go.sum.
# El cache mount persiste el módulo cache entre builds (BuildKit).
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

# Copia el resto del código fuente (ya filtrado por .dockerignore).
COPY . .

# Ejecuta los tests unitarios ANTES de compilar.
# Si algún test falla, el build se detiene aquí y la imagen NO se crea.
# Los tests de integración están tras el build tag "integration" y NO corren
# aquí (necesitan Postgres/Redis reales; se corren con make test-integration).
# -count=1 deshabilita el caché de resultados para garantizar ejecución fresca.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go test -count=1 ./...

# Compila la aplicación y genera el ejecutable /app/main.
# CGO_ENABLED=0  → binario completamente estático (necesario para scratch).
# TARGETOS/TARGETARCH → los inyecta BuildKit; permite multi-arch (amd64/arm64)
#                       con docker buildx sin tocar el Dockerfile.
# -buildvcs=false → evita leer metadata de Git durante el build (.git no se copia).
# -ldflags="-w -s" → elimina tablas de debug y símbolos → binario más pequeño.
# -trimpath      → elimina rutas absolutas del host del binario → más pequeño y reproducible.
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -buildvcs=false \
    -trimpath \
    -ldflags="-w -s" \
    -o /app/main \
    ./cmd/authservice

# =============================================================================
# Etapa 2: Imagen final
# scratch es la base mínima posible:
# - No tiene shell, no tiene package manager, no tiene herramientas del sistema.
# - Solo copiamos el binario y los certificados CA necesarios para TLS/HTTPS.
# =============================================================================
FROM scratch

WORKDIR /

# Copia únicamente el binario compilado desde la etapa builder.
# Todo lo demás (código fuente, dependencias, herramientas) queda fuera de la imagen.
COPY --from=builder /app/main /main

# Copia certificados CA para conexiones TLS/HTTPS.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# Nota: NO se copia /usr/share/zoneinfo porque la app trabaja en UTC.
# Si en el futuro se necesitan zonas horarias locales, agregar:
# COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo

# Ejecuta la aplicación con un usuario numérico no root.
USER 65532:65532

# Documenta que la aplicación escucha en el puerto 8080.
EXPOSE 8080

# Comando que se ejecuta al iniciar el contenedor.
# Nota: scratch no tiene shell ni curl — el healthcheck debe definirse fuera
# (docker-compose / Kubernetes probes contra un endpoint HTTP del servicio).
ENTRYPOINT ["/main"]
