# botAuth

Production-ready authentication service built with Go, PostgreSQL, and Ed25519.

## Features

- **JWT Access Tokens** — Ed25519 (EdDSA) signed, 15-minute expiration
- **Refresh Token Rotation** — Database-backed, 256-bit random tokens with sliding 30-day expiration
- **Token Reuse Detection** — Revokes all user sessions on refresh token reuse (theft mitigation)
- **Key Rotation** — Multiple Ed25519 signing keys with JWKS endpoint
- **JWKS Endpoint** — `/.well-known/jwks.json` for external token verification
- **Security Hardened** — bcrypt passwords, SHA-256 token hashing, constant-time comparison, security headers

## Architecture

```
cmd/
  server/
    main.go              # Entry point, dependency injection, graceful shutdown
internal/
  config/
    config.go            # Environment-based configuration
  database/
    postgres.go          # PostgreSQL connection with retry and pool tuning
  domain/
    user.go              # User entity
    token.go             # RefreshToken and TokenPair entities
    signing_key.go       # Ed25519 SigningKey entity
    errors.go            # Domain-level errors
  handler/
    auth_handler.go      # HTTP handlers for all endpoints
    middleware.go         # Logging, security headers, CORS
  repository/
    interfaces.go        # Repository contracts
    postgres_user.go     # User PostgreSQL implementation
    postgres_refresh_token.go  # RefreshToken PostgreSQL implementation
  service/
    auth_service.go      # Core auth business logic
    jwt_service.go       # JWT signing and verification (Ed25519)
    key_manager.go       # Ed25519 key rotation management
    jwks.go              # JWKS response builder
    service_test.go      # Unit tests
migrations/
  000001_create_users.up.sql
  000001_create_users.down.sql
  000002_create_refresh_tokens.up.sql
  000002_create_refresh_tokens.down.sql
```

## Quick Start

### 1. Start PostgreSQL

```bash
docker-compose up -d
```

### 2. Run Migrations

```bash
# Install golang-migrate if not already installed
brew install golang-migrate

# Run migrations
migrate -database "postgres://postgres:postgres@localhost:5432/botauth?sslmode=disable" -path migrations up
```

### 3. Build and Run

```bash
# Build
go build -o bin/botauth ./cmd/server

# Run
./bin/botauth

# Or using Make
make docker-up  # starts PostgreSQL + runs migrations
make run        # builds and runs the server
```

### 4. Environment Variables

| Variable | Default | Description |
|---|---|---|
| `SERVER_PORT` | `8080` | HTTP server port |
| `DB_HOST` | `localhost` | PostgreSQL host |
| `DB_PORT` | `5432` | PostgreSQL port |
| `DB_USER` | `postgres` | PostgreSQL user |
| `DB_PASSWORD` | `postgres` | PostgreSQL password |
| `DB_NAME` | `botauth` | PostgreSQL database name |
| `DB_SSL_MODE` | `disable` | PostgreSQL SSL mode |

## API Endpoints

### POST /register

Register a new user.

```bash
curl -X POST http://localhost:8080/register \
  -H "Content-Type: application/json" \
  -d '{"username": "alice", "password": "securepass123"}'
```

Response:
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "alice",
  "message": "User registered successfully"
}
```

### POST /login

Authenticate and receive tokens.

```bash
curl -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username": "alice", "password": "securepass123"}'
```

Response:
```json
{
  "access_token": "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6IjRYb2...",
  "refresh_token": "a1b2c3d4e5f6...(64 hex chars)...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

### POST /refresh

Rotate refresh token and get new access token.

```bash
curl -X POST http://localhost:8080/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "a1b2c3d4e5f6..."}'
```

Response: same as `/login`

### GET /.well-known/jwks.json

Retrieve all valid public keys for external token verification.

```bash
curl http://localhost:8080/.well-known/jwks.json
```

Response:
```json
{
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "x": "base64url-encoded-public-key",
      "kid": "unique-key-id",
      "use": "sig",
      "alg": "EdDSA"
    }
  ]
}
```

### GET /health

Health check endpoint.

```bash
curl http://localhost:8080/health
```

## Security Design

### Access Tokens
- **Algorithm**: Ed25519 (EdDSA) — fast, small keys, highly secure
- **Expiration**: 15 minutes (non-extendable without refresh)
- **Claims**: `sub` (user ID), `exp`, `iat`, `iss`
- **Header**: includes `kid` for key rotation support
- **Verification**: signature checked before claims processing

### Refresh Tokens
- **Size**: 256-bit (32 bytes) from `crypto/rand`
- **Storage**: SHA-256 hash only — raw token never stored
- **Expiration**: 30 days with sliding window
- **Rotation**: each use invalidates the old token and issues a new one
- **Reuse Detection**: using a revoked token triggers full session revocation

### Key Rotation
- Multiple Ed25519 keys supported simultaneously
- Only one active key for signing new tokens
- Old keys remain valid for 15 minutes (matching access token TTL)
- JWKS endpoint exposes all valid public keys
- Expired keys are cleaned up automatically

### Password Storage
- bcrypt with cost factor 12
- Constant-time comparison via bcrypt internals

### HTTP Security
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Content-Security-Policy: default-src 'none'`
- `Strict-Transport-Security: max-age=31536000`

## Testing

```bash
# Run all tests with race detection
go test -v -race ./...

# Run tests with coverage
go test -v -race -cover ./...
```

## License

MIT