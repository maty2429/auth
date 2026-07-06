# Auth Service — Diseño Final (versión corregida)

Documento consolidado con todas las decisiones tomadas y correcciones aplicadas.

**Decisiones clave de esta versión:**

- Validación de tokens: opción B (sin blacklist por token) + clave de invalidación por usuario para revocación inmediata en eventos críticos.
- Roles numéricos **globales** (catálogo único para todos los proyectos).
- Autenticación entre microservicios: JWT del usuario reenviado + service token (client credentials).
- Sin MFA/2FA (usuarios internos, decisión consciente). Mitigado con tokens cortos, bloqueo por intentos fallidos y correos de alerta.
- Modo dev de contraseña temporal: permitido solo en desarrollo, con guard **fail-closed**.

---

## 1. Alcance del Auth Service

Servicio independiente (`auth-service`) que maneja:

- Usuarios y su ciclo de vida
- Contraseñas y contraseñas temporales
- Roles por proyecto (catálogo global de roles)
- Sesiones, access tokens y refresh tokens
- Revocación e invalidación inmediata por usuario
- Service accounts para comunicación entre microservicios
- Eventos de seguridad importantes
- Correo transaccional de seguridad

**No maneja** lógica de negocio (farmacia, bodega, agenda, facturación). Los permisos finos de cada acción los decide cada microservicio a partir de `project_id` + `role_id`.

---

## 2. Usuarios y estados

Operaciones admin: crear, editar, desactivar, reactivar, bloquear, desbloquear, ver estado.

Estados:

| Estado | Significado |
|---|---|
| `PENDING_PASSWORD_CHANGE` | Solo puede cambiar su contraseña. Nada más. |
| `ACTIVE` | Operación normal. |
| `DISABLED` | Deshabilitado por admin. Se invalidan sesiones al instante (ver §8). |
| `LOCKED` | Bloqueado por intentos fallidos o por admin. |

Al pasar a `DISABLED` o `LOCKED`: revocar refresh tokens + escribir clave de invalidación por usuario (§8) + registrar evento.

---

## 3. Credenciales y contraseñas

- Algoritmo: **Argon2id**, salt único por contraseña, pepper opcional desde env/Vault.
- El password plano nunca se guarda. La contraseña temporal también va hasheada.

Campos en `credentials`:

```
password_hash
password_algo
password_params
password_changed_at
temporary_password_expires_at
must_change_password
```

### Contraseña temporal (producción)

1. Admin crea usuario → Auth genera contraseña temporal aleatoria.
2. Se envía por correo. Expira (recomendado: 72 horas).
3. Primer login → estado `PASSWORD_CHANGE_REQUIRED`, se entrega un token limitado que **solo** sirve para `POST /auth/password/change-required`.
4. Al cambiarla, la cuenta pasa a `ACTIVE` y se emiten tokens normales.

### Modo desarrollo (fail-closed)

- `AUTH_TEMP_PASSWORD_MODE=DEV_FIXED` habilita contraseña temporal predecible (ej. 4 dígitos del RUT). **Solo desarrollo.**
- Regla fail-closed: si la variable **no existe, está vacía o tiene un valor no reconocido**, el servicio asume modo producción (contraseña aleatoria).
- Si el entorno es producción (`APP_ENV=production`) y `AUTH_TEMP_PASSWORD_MODE=DEV_FIXED`, el servicio **no arranca** y loguea el motivo.

---

## 4. Roles globales por proyecto

### Catálogo global de roles

La tabla `roles` es un catálogo **sin** `project_id`. El mismo número significa lo mismo en todos los proyectos:

| role_id | nombre |
|---|---|
| 1 | super_admin |
| 2 | admin |
| 3 | editor |
| 4 | lectura |
| 5 | vendedor |
| 6 | bodeguero |

Convención: si a futuro un proyecto necesita un rol exclusivo, se asigna desde el **100 en adelante** para no colisionar con los globales.

### Asignación usuario–proyecto–rol

```
user_project_roles
- user_id
- project_id
- role_id
- status
- assigned_at
- assigned_by
```

Ejemplo:

```
usr_123 | 10 (farmacia) | 2 (admin)   | ACTIVE
usr_123 | 20 (bodega)   | 4 (lectura) | ACTIVE
```

Regla dura: **un `role_id` nunca se interpreta aislado**; siempre viaja y se valida junto a su `project_id`.

---

## 5. Tokens

### Access token (JWT)

- Firma: RSA, **RS256** (alternativa PS256). Header con `kid` obligatorio.
- Vida: **10–15 minutos**.

Claims: `iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `session_id`, `client_id`, y proyectos/roles según cliente.

`aud` por tipo de cliente (ej. `mobile_app`, `farmacia_web`): cada servicio valida que el token fue emitido para el cliente correcto.

**Mobile** (multi-proyecto):

```json
{
  "sub": "usr_123",
  "session_id": "sess_123",
  "client_id": "mobile_app",
  "aud": "mobile_app",
  "projects": [
    { "project_id": 10, "role_id": 2 },
    { "project_id": 20, "role_id": 4 }
  ],
  "iat": 1720000000,
  "exp": 1720000900,
  "jti": "..."
}
```

**Web** (un proyecto por token):

```json
{
  "sub": "usr_123",
  "session_id": "sess_456",
  "client_id": "farmacia_web",
  "aud": "farmacia_web",
  "project_id": 10,
  "role_id": 2,
  "iat": 1720000000,
  "exp": 1720000900,
  "jti": "..."
}
```

### Refresh token (opaco)

- String aleatorio seguro, **no JWT**. Se guarda **hasheado** en PostgreSQL.
- Rotación en cada uso: un refresh token se usa una sola vez.
- Vida: mobile **7 días**, web **8–24 horas**.

**Grace period anti-falsos-positivos (mobile):** al rotar, el token anterior sigue siendo aceptado durante **30–60 segundos** y devuelve el mismo par de tokens nuevos (respuesta idempotente). Esto evita matar sesiones legítimas cuando la app pierde la conexión justo después de refrescar. Pasado el grace period, el uso de un token viejo se trata como **reuso**:

- Se revoca toda la familia de refresh tokens y la sesión.
- Se escribe la clave de invalidación por usuario si corresponde.
- Se registra `REFRESH_TOKEN_REUSE_DETECTED`.

### Almacenamiento en web

- Refresh token en **cookie httpOnly + Secure + SameSite=Lax** bajo el dominio del auth. **Nunca en localStorage.**
- Access token en memoria del frontend (no persistido).
- Requiere que las webs y el auth compartan dominio raíz (`auth.tudominio.com`, `farmacia.tudominio.com`). Si a futuro hay dominios distintos, revisar CORS/SameSite antes de cambiar nada.

---

## 6. Claves RSA y JWKS

- RSA mínimo 2048 bits (4096 opcional).
- Clave privada: nunca en código, repo ni env plano. Idealmente Vault/KMS.
- Clave pública expuesta vía:

```
GET /.well-known/jwks.json
```

- Rotación cada **60–90 días**: la clave nueva firma tokens nuevos; la vieja permanece publicada en el JWKS hasta que expiren los tokens firmados con ella.
- Todos los consumidores (Gateway y microservicios) validan firma contra el JWKS con caché local de las claves públicas (refresco periódico o al ver un `kid` desconocido).

---

## 7. Sesiones

Cada login crea una sesión con:

```
session_id, user_id, client_id, device_id, device_name,
platform, ip_hash, user_agent_hash,
created_at, last_seen_at, expires_at, revoked_at
```

- Revocable individualmente o todas a la vez (logout-all).
- Opcional: límite de sesiones activas por usuario (ej. 5); al superarlo se revoca la más antigua.

---

## 8. Validación y revocación (modelo definitivo)

### Base: opción B (sin blacklist por token)

El Gateway y los microservicios validan el JWT **localmente**: firma (JWKS), `exp`, `aud`, `project_id`/`role_id` cuando aplica. **No** se consulta Redis por cada `jti`. El token es válido hasta que expira (máx. 15 min).

### Capa de invalidación inmediata por usuario

Para eventos críticos donde la ventana de 15 minutos es inaceptable (datos clínicos), se usa **una sola clave por usuario afectado**:

```
user_invalidated:{user_id} = <timestamp_del_evento>   (TTL = vida máxima del access token)
```

Se escribe cuando ocurre:

- Remoción o cambio de rol (`ROLE_REMOVED`, `ROLE_ASSIGNED` si degrada permisos)
- `USER_DISABLED`
- `ACCOUNT_LOCKED`
- `LOGOUT_ALL_SESSIONS`
- `REFRESH_TOKEN_REUSE_DETECTED`
- Cambio o reset de contraseña

Validación en el Gateway (un solo GET a Redis por request):

1. Validar JWT localmente (firma, exp, aud).
2. `GET user_invalidated:{sub}`.
   - No existe (caso normal, ~99.9% de requests): pasar.
   - Existe y `iat` del token < timestamp: **rechazar 401**. El cliente debe re-loguear o refrescar (el refresh emitirá un token con los roles actuales, o fallará si la sesión fue revocada).

Costo: Redis solo contiene claves de usuarios afectados en los últimos 15 minutos (normalmente cero o unas pocas). No crece con el volumen de tokens.

### Flujo completo al quitar un rol

1. Admin llama `DELETE /admin/users/{user_id}/roles/{project_id}/{role_id}`.
2. Auth actualiza `user_project_roles`.
3. Auth revoca los refresh tokens de las sesiones cuyo cliente dependía de ese proyecto (o todos, según política; recomendado: todos, es más simple y seguro).
4. Auth escribe `user_invalidated:{user_id}` en Redis.
5. Auth registra `ROLE_REMOVED` en `auth_security_events`.

Resultado: el usuario queda fuera **inmediatamente**, sin blacklist por token.

---

## 9. Comunicación entre microservicios

Dos credenciales viajan juntas cuando una llamada interna se origina en un usuario:

### a) Token del usuario (contexto humano)

Farmacia reenvía el **mismo access token JWT** del usuario a Bodega:

```
Authorization: Bearer <access_token_del_usuario>
```

Bodega lo valida igual que el Gateway: firma vía JWKS, `exp`, `project_id`/`role_id`, y el GET de invalidación por usuario. No necesita llamar al Auth.

### b) Service token (identidad del servicio)

Cada microservicio tiene un service account con secret. Flujo client credentials:

1. `POST /auth/service-token` con `service_account_id` + secret.
2. Auth responde un JWT corto (vida recomendada: **1 hora**) con `sub: pharmacy-service` y sus permisos (`allowed_actions`).
3. El servicio lo **cachea** hasta que expire (una llamada al Auth por servicio por hora, no por request).
4. Viaja en header separado:

```
X-Service-Token: <jwt_de_servicio>
```

Bodega valida ambos y decide:

- ¿`pharmacy-service` puede `reservar_stock`? (service token)
- ¿`usr_123` tiene rol suficiente en farmacia? (token de usuario)

### Llamadas sin usuario (jobs, cron, sincronizaciones)

Va **solo** el service token. La acción queda trazada a nombre del servicio (`billing-service corrió el cierre nocturno`), no de un humano.

### Service accounts

```
service_account_id
service_name
secret_hash          (Argon2id, igual que passwords)
allowed_services
allowed_actions
status
created_at
```

Ejemplos: `pharmacy-service`, `warehouse-service`, `billing-service`, `appointment-service`.

Descartado por ahora (decisión consciente): mTLS (operacionalmente pesado) y API keys estáticas (no expiran ni rotan).

---

## 10. Login

### Mobile (login nativo)

1. `POST /auth/login` con usuario + password.
2. Si `PENDING_PASSWORD_CHANGE` → responde `PASSWORD_CHANGE_REQUIRED` + token limitado.
3. Si OK → tokens + lista de proyectos:

```json
{
  "status": "OK",
  "user": { "id": "usr_123", "name": "Juan Pérez" },
  "projects": [
    { "project_id": 10, "project_name": "Farmacia", "role_id": 2 },
    { "project_id": 20, "project_name": "Bodega", "role_id": 4 }
  ],
  "access_token": "jwt",
  "refresh_token": "opaque",
  "expires_in": 900
}
```

4. La app muestra módulos según los proyectos recibidos.

### Web (login universal)

1. Usuario entra a `farmacia.tudominio.com` sin sesión → redirect a `auth.tudominio.com/login`.
2. Auth valida credenciales y verifica acceso a `project_id 10`.
3. Si tiene acceso → emite token enfocado al proyecto y redirige de vuelta (solo a URIs registradas en `allowed_redirect_uris` del cliente).
4. Si no tiene acceso → `{"error": "ACCESS_DENIED"}`.

---

## 11. Recuperación de contraseña

- `POST /auth/password/recovery/start`: respuesta **genérica siempre** ("si el correo existe, enviamos instrucciones") — nunca revelar si el email está registrado.
- Token de recovery: aleatorio seguro, **un solo uso**, vida **15–30 minutos**, guardado **hasheado** (igual que refresh tokens).
- `POST /auth/password/recovery/confirm`: valida token, exige contraseña nueva.
- Al completarse: invalidar el token de recovery, **revocar todas las sesiones y refresh tokens**, escribir `user_invalidated:{user_id}`, registrar `PASSWORD_RESET_COMPLETED`, enviar correo de alerta.
- Rate limit propio para recovery (por IP y por email objetivo).

---

## 12. Rate limit y protección de login

- Rate limit por IP, por usuario y por device_id.
- Contador de intentos fallidos con ventana; bloqueo temporal con backoff progresivo.
- Errores **genéricos** en login ("usuario o contraseña incorrectos") — no revelar cuál falló ni si la cuenta existe.

Claves Redis:

```
login_fail:user:{user_id}
login_fail:ip:{ip_hash}
rate_limit:login:{ip_hash}
lock:user:{user_id}
```

Al superar el umbral → `ACCOUNT_LOCKED` + correo de alerta + clave de invalidación.

---

## 13. Eventos de seguridad y estado

### `user_security_state` (estado reciente, se actualiza in-place)

```
last_login_at
last_failed_login_at
failed_login_count
locked_until
last_logout_at
last_refresh_at
```

### `auth_security_events` (historial, solo eventos importantes)

```
USER_CREATED, USER_DISABLED, USER_ENABLED
ROLE_ASSIGNED, ROLE_REMOVED
PASSWORD_CHANGED, PASSWORD_RESET_COMPLETED
SESSION_REVOKED, LOGOUT_ALL_SESSIONS
ACCOUNT_LOCKED, ACCOUNT_UNLOCKED
REFRESH_TOKEN_REUSE_DETECTED
SUSPICIOUS_LOGIN, LOGIN_FROM_NEW_DEVICE
EMAIL_CHANGED, PHONE_CHANGED
SERVICE_TOKEN_ISSUED_FAILURE   (intentos fallidos de service accounts)
```

Cada evento con: `event_type`, `user_id` (o `service_account_id`), `actor_id` (quién lo gatilló, ej. el admin), `metadata`, `created_at`. No se guarda historial de logins normales (costos controlados).

---

## 14. Correo transaccional

Se envía correo para:

- Contraseña temporal (creación de usuario)
- Recuperación de contraseña
- Alerta de cambio de contraseña
- Alerta de cuenta bloqueada

Proveedor inicial: Brevo o Resend; Amazon SES más adelante.

---

## 15. Almacenamiento

### PostgreSQL (verdad persistente)

```
users
credentials
projects
roles                  ← catálogo GLOBAL, sin project_id
user_project_roles
clients
sessions
refresh_tokens         (hasheados)
service_accounts
user_security_state
auth_security_events
password_recovery_tokens (hasheados)
```

### Redis (rápido y temporal)

```
rate_limit:login:{ip_hash}
login_fail:user:{user_id}
login_fail:ip:{ip_hash}
lock:user:{user_id}
user_invalidated:{user_id}      ← clave central de revocación inmediata (TTL 15 min)
login/password challenges
```

Nota: ya **no** existen `revoked:jti:{jti}` ni blacklist por token — reemplazados por la clave de invalidación por usuario.

---

## 16. Clientes de aplicación

```
client_id            (mobile_app, farmacia_web, bodega_web, admin_web)
client_type          (mobile | web)
project_id           (opcional; las web suelen tener uno)
allowed_redirect_uris (obligatorio para web)
status
created_at
```

- Mobile: token multi-proyecto.
- Web: token de un solo proyecto, refresh en cookie httpOnly (§5).

---

## 17. Arquitectura y Gateway

```
Mobile / Web
     ↓ HTTPS
API Gateway (público)
     ↓ gRPC / HTTP interno
Auth Service  ·  Microservicios (farmacia, bodega, ...)
```

El Gateway valida en cada request:

1. Firma del JWT (JWKS cacheado localmente)
2. `exp`, `aud`
3. `GET user_invalidated:{sub}` en Redis (§8)
4. Deja pasar; el microservicio destino valida además `project_id`/`role_id` para el endpoint concreto.

El Gateway habla con Auth por gRPC para: login, refresh, logout, revocación, administración.

---

## 18. Endpoints

### Auth

```
POST   /auth/login
POST   /auth/password/change-required
POST   /auth/password/change
POST   /auth/password/recovery/start
POST   /auth/password/recovery/confirm
POST   /auth/refresh
POST   /auth/logout
POST   /auth/logout-all
POST   /auth/service-token            ← client credentials para microservicios
GET    /auth/me
GET    /auth/sessions
DELETE /auth/sessions/{session_id}
GET    /.well-known/jwks.json
```

### Admin

```
POST   /admin/users
GET    /admin/users
PATCH  /admin/users/{user_id}
POST   /admin/users/{user_id}/disable    → revoca sesiones + invalidación inmediata
POST   /admin/users/{user_id}/enable
POST   /admin/users/{user_id}/roles      → si degrada permisos: invalidación inmediata
DELETE /admin/users/{user_id}/roles/{project_id}/{role_id}  → revoca + invalidación inmediata
GET    /admin/security-events
POST   /admin/service-accounts
PATCH  /admin/service-accounts/{id}
```

---

## 19. Resumen de decisiones (referencia rápida)

| Tema | Decisión |
|---|---|
| Hashing | Argon2id + salt único (+ pepper opcional) |
| Access token | JWT RS256, 10–15 min, `kid` + JWKS, `aud` por cliente |
| Refresh token | Opaco, hasheado, rotado, grace period 30–60 s, detección de reuso |
| Refresh en web | Cookie httpOnly + Secure + SameSite=Lax; nunca localStorage |
| Validación por request | Local (firma/exp/aud) + 1 GET `user_invalidated:{user_id}` |
| Revocación inmediata | Clave por usuario con TTL 15 min (sin blacklist por token) |
| Roles | Numéricos **globales**; roles por proyecto desde id 100 si hiciera falta |
| Entre servicios | JWT usuario reenviado + service token (client credentials, 1 h, cacheado) |
| MFA | Omitido deliberadamente (usuarios internos) |
| Modo dev password | Fail-closed; el servicio no arranca en producción con DEV_FIXED |
| Recovery | Token 1 uso, 15–30 min, hasheado, respuesta genérica, revoca sesiones |
| Logs | Solo eventos importantes + `user_security_state` para estado reciente |
| Storage | PostgreSQL persistente, Redis temporal |
