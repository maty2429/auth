# syntax=docker/dockerfile:1
# Build with the workspace root as context:
# docker build -f auth/Dockerfile -t auth-service:latest .
FROM golang:1.26.4-alpine AS builder
RUN apk add --no-cache ca-certificates
WORKDIR /workspace

COPY contracts/go.mod contracts/go.sum ./contracts/
COPY auth/go.mod auth/go.sum ./auth/
RUN --mount=type=cache,target=/go/pkg/mod cd auth && go mod download

COPY contracts ./contracts
COPY auth ./auth
WORKDIR /workspace/auth
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go test -count=1 ./...

ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -buildvcs=false -trimpath -ldflags="-w -s" -o /main ./cmd/authservice

FROM scratch
COPY --from=builder /main /main
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
EXPOSE 8081 50051
ENTRYPOINT ["/main"]
