# auth-service

Stores user credentials (login + BCrypt hash) in its own database and issues JWT tokens
that `user-service` (and the next services) use for authorization.

## Endpoints

| Method | Path                         | Body                          | Response                                                   |
|--------|------------------------------|-------------------------------|------------------------------------------------------------|
| POST   | `/api/v1/auth/credentials`   | `{login, password, userId}`   | `201` saved credentials, role `USER`, ADMIN token required |
| DELETE | `/api/v1/auth/credentials/{userId}` | -                      | `204`, ADMIN token required, idempotent (registration rollback) |
| POST   | `/api/v1/auth/login`         | `{login, password}`           | `{accessToken, refreshToken, tokenType, expiresIn}`        |
| POST   | `/api/v1/auth/refresh`       | `{refreshToken}`              | new token pair                                             |
| POST   | `/api/v1/auth/validate`      | `{token}`                     | `{valid, login, userId, role, expiresAt}`                  |
| GET    | `/.well-known/jwks.json`     | -                             | public keys (JWKS) to verify tokens                        |

Errors are returned as `ApiError`: `400` validation, `401` wrong login/password or invalid token,
`403` not enough rights, `409` login or userId already taken.

## Tokens

RS256-signed JWT. Claims: `sub` (login), `userId`, `role` (`ADMIN` / `USER`), `type` (`access` / `refresh`),
`iss`, `iat`, `exp`, `jti`. Access token lives 15 minutes, refresh token 7 days
(`JWT_ACCESS_TOKEN_TTL`, `JWT_REFRESH_TOKEN_TTL`).

Only auth-service has the private key (`JWT_PRIVATE_KEY`). Other services download the public key from
`/.well-known/jwks.json`, cache it and verify tokens locally, without a call to auth-service per request.
Generate the key with:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform DER | base64 -w0
```

Without `JWT_PRIVATE_KEY` a temporary key is generated on startup, so tokens do not survive a restart.
That is fine for local runs, not for several instances.

## Account provisioning

The `userId` of credentials decides whose data a token gives access to, so it is accepted only from an admin:

1. Admin logs in and calls `POST user-service /api/v1/users`, which creates a profile and returns its `id`.
2. Admin calls `POST auth-service /api/v1/auth/credentials` with that `id` as `userId`.
3. The user calls `POST auth-service /api/v1/auth/login` and sends `Authorization: Bearer <accessToken>`
   to user-service.

The admin account is created on startup from `ADMIN_LOGIN` / `ADMIN_PASSWORD` (it has no `userId`).

## Health probes

`/actuator/health/liveness` and `/actuator/health/readiness` (Spring Boot Actuator) are public, no token is needed. Readiness also checks the database (`db`). Kubernetes uses them as liveness and readiness probes, the manifests are in the `k8s` repository.

## Run

```bash
cp .env.example .env   # fill JWT_PRIVATE_KEY and ADMIN_PASSWORD
docker compose up --build
```

Locally (`local` profile) the app expects PostgreSQL on `localhost:5433`, database `auth_service`.
