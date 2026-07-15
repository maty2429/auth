# Auth service

Auth exposes two transports during the gateway migration:

- gRPC on `GRPC_ADDR` (`:50051` by default), used by the API gateway.
- Deprecated HTTP on `HTTP_PORT` (`8081` by default), restricted to the internal network.

Production requires mutual TLS:

```text
APP_ENV=production
GRPC_TLS_CERT_FILE=/run/secrets/auth.crt
GRPC_TLS_KEY_FILE=/run/secrets/auth.key
GRPC_TLS_CA_FILE=/run/secrets/internal-ca.crt
GRPC_TLS_CLIENT_SAN=gateway.internal
```

Auth remains the only owner of the JWT private key. The gateway obtains the
public JWKS through `AuthService.GetJWKS`.

## Base de datos y usuario de prueba

Para preparar un entorno nuevo completo:

```sh
make dev-setup
```

El comando levanta PostgreSQL/Redis, aplica las migraciones y crea de forma
idempotente un superadmin global activo con acceso a Farmacia y Bodega:

```text
email:    admin@demo.local
password: Admin1234!
```

Las credenciales se pueden cambiar con `DEV_SEED_EMAIL`,
`DEV_SEED_PASSWORD` y `DEV_SEED_NAME`. El seed está prohibido cuando
`APP_ENV=production`.

Si la base local ya fue creada manualmente antes de existir el historial de
migraciones, ejecutar una sola vez:

```sh
make migrate-baseline
make seed-dev
```

## Mobile y web

Mobile usa login directo y nunca redirecciones:

```http
POST http://localhost:8080/api/v1/auth/mobile/login
Content-Type: application/json

{"email":"admin@demo.local","password":"Admin1234!","client_id":"mobile_app","device_id":"iphone-mati","platform":"ios"}
```

La respuesta contiene access/refresh token y todos los proyectos activos con
su rol. `/api/v1/auth/login` continúa como alias compatible durante el cutover.

Web usa Authorization Code + PKCE. El backend del proyecto guarda `state` y
`code_verifier` y redirige al navegador a:

```text
GET /api/v1/auth/authorize?client_id=farmacia_web&redirect_uri=http://localhost:3000/callback&state=...&code_challenge=...&code_challenge_method=S256
```

La futura UI consulta `GET /api/v1/auth/authorization-requests/{request_id}` y
envía credenciales a `POST /api/v1/auth/authorization/login`. El backend de
Farmacia consume el código una sola vez en `POST /api/v1/auth/token`:

```json
{
  "code": "codigo-del-callback",
  "client_id": "farmacia_web",
  "client_secret": "farmacia-dev-secret-change-me",
  "redirect_uri": "http://localhost:3000/callback",
  "code_verifier": "verifier-generado-por-el-backend"
}
```

Los secretos locales se configuran con `DEV_FARMACIA_CLIENT_SECRET`,
`DEV_BODEGA_CLIENT_SECRET` y `DEV_ADMIN_CLIENT_SECRET`. `make seed-dev` muestra
los valores y persiste solamente hashes Argon2id.

La cookie `auth_sso` pertenece únicamente al origen público de Auth. Los tokens
web se entregan al backend del proyecto y nunca aparecen en el redirect.

La integración PKCE usa PostgreSQL temporal y Redis DB 15, sin tocar `auth_db`:

```sh
make test-integration
```
