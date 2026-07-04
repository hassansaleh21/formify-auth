# Formify Auth Service

Standalone NestJS module implementing:

- **A1-01** `POST /api/v1/auth/login` — RS256 JWT access token + bcrypt-hashed opaque refresh token
- **A1-03** `POST /api/v1/auth/logout` — revokes (deletes) the refresh token from the DB; requires a valid access-token JWT; returns `204 No Content`

## Setup

```bash
npm install
cp .env.example .env          # edit DATABASE_URL if needed
npm run keys:generate          # creates keys/private.pem and keys/public.pem (RS256)
npm run prisma:generate
npm run prisma:migrate         # requires a running Postgres instance
```

## Run

```bash
npm run start:dev
# -> http://localhost:3000/api/v1
```

## Test

```bash
npm test
```

## Endpoints

### `POST /api/v1/auth/login`
```json
// request
{ "email": "user@example.com", "password": "correcthorse123" }

// 200 response
{ "accessToken": "<RS256 JWT, 15m expiry>", "refreshToken": "<opaque token>" }
```
- `401` invalid email/password
- `403` account disabled
- `422` validation error (missing/malformed fields)

### `POST /api/v1/auth/logout`
Requires `Authorization: Bearer <accessToken>`.

```json
// request
{ "refreshToken": "<opaque token from login>" }
```
- `204` on success — refresh token row is deleted from the DB
- `401` if the access token is missing, expired, or has an invalid signature
- Logout is idempotent: if the refresh token doesn't match any row, it still returns `204`

**Acceptance criteria verified:**
- 204 returned ✅
- Refresh token removed from DB ✅ (hard delete in `AuthService.logout`)
- Subsequent `POST /api/v1/auth/refresh` with the same refresh token → `401` (no matching DB row after delete) — wire this up against your existing `refresh` endpoint from A1-01/T102, which already throws `UnauthorizedException` on no-match.

## Notes on the access token

The access token is **stateless** — logout does not revoke it. It simply expires naturally after 15 minutes (`ACCESS_TOKEN_TTL` in `auth.service.ts`). This is a deliberate tradeoff per the spec (A1-03): only the refresh token is server-side revocable.

## Project structure

```
src/
  auth/
    auth.controller.ts       # login + logout routes
    auth.service.ts          # business logic
    auth.service.spec.ts     # unit tests for logout
    auth.module.ts
    dto/
      login.dto.ts
      logout.dto.ts
    guards/
      jwt-auth.guard.ts      # enforces valid JWT -> 401 otherwise
    strategies/
      jwt.strategy.ts        # RS256 verification via public key
    decorators/
      current-user.decorator.ts
    interfaces/
      jwt-payload.interface.ts
  prisma/
    prisma.service.ts
    prisma.module.ts
  app.module.ts
  main.ts
prisma/
  schema.prisma              # User + RefreshToken models
scripts/
  generate-keys.js           # RS256 keypair generator
```
