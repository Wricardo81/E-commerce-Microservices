# Technical documentation

## Requirements and topology

Use .NET 10 SDK (repository SDK configuration), Docker with Linux containers and Docker Compose v2. The verified SDK is 10.0.404. Gateway (8080), Inventory (8081), Sales (8082), SQL Server and RabbitMQ communicate on the Compose network. Only the Gateway is published to the host at `127.0.0.1:8080`.

## Private configuration

Copy `.env.example` to `.env` only if it does not already exist. Configure all eight values privately:

| Variable | Purpose |
| --- | --- |
| MSSQL_SA_PASSWORD | SQL Server administrator password |
| INVENTORY_CONNECTION_STRING | Inventory database connection |
| SALES_CONNECTION_STRING | Sales database connection |
| JWT_SIGNING_KEY | Base64 signing key, at least 32 random decoded bytes |
| AUTH_EMAIL | Authorized demonstration account |
| AUTH_PASSWORD_HASH | Identity V3 hash |
| JWT_ISSUER | JWT issuer |
| JWT_AUDIENCE | JWT audience |

Use the internal SQL hostname `sqlserver` and appropriate database names. Keep credentials out of Git and shared logs. JWT settings must agree across services. See the [hash generator](tools/PasswordHashGenerator/README.md).

## Local execution

From this directory, check existing container names and port conflicts before starting. The complete live infrastructure workflow has not been verified.

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
# Configure private values before proceeding.
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

Stop only this project's services with `docker compose stop`.

## Routing and authentication

YARP routes `/inventory/{**catch-all}` and `/sales/{**catch-all}` to the respective services, removing the prefix. Both routes require authorization. `POST /auth/login` is anonymous at the Gateway but login is disabled by default. For an authorized local demonstration, explicitly inject `Auth__LoginEnabled=true` into the SalesService process using private configuration. A host .env entry alone does not necessarily inject this setting.

Login accepts JSON fields `email` and `password`. Successful verification issues a JWT; protected requests use the Authorization Bearer header. Responses include 200, 400, 401, 413, 415, 429 and 503 depending on the outcome. Authentication responses prevent caching.

Identity V3 uses PBKDF2-HMAC-SHA512, 210,000 iterations, 16-byte salt and 32-byte subkey. The supported binary hash is 61 bytes (84 canonical Base64 characters). JWT uses HS256, explicit issuer/audience/signature/lifetime validation, 15-minute lifetime and 30-second clock skew. Restart after changing private authentication settings.

## Resource protection and proxy trust

The fixed 60-second window allows five requests per network peer and 30 globally. Up to 1,024 IP partitions are tracked; password verification concurrency is limited to two with no queue. Login body limit is 16 KiB. Quota rejection returns 429 with Retry-After; KDF saturation returns 429 without an invented retry duration.

SalesService uses the immediate peer address, not arbitrary forwarded headers. Clients behind YARP can share the five-request quota. Limits are process-local, reset on restart and permit boundary bursts. A trusted proxy or edge limiter and distributed controls remain future work.

The Inventory HTTP client forwards the request-specific JWT, disables redirects and distinguishes missing products from upstream failures.

## Build and tests

```powershell
dotnet restore "E-commerce Microservices.sln"
dotnet build "E-commerce Microservices.sln" -c Release --no-restore
dotnet test tests/SalesService.Auth.Tests/SalesService.Auth.Tests.csproj -c Release
dotnet build tools/PasswordHashGenerator/PasswordHashGenerator.csproj -c Release
```

See [testing evidence](tests/README.md). Use approved Linux execution if Windows application control blocks tests; do not disable host security.

## Remaining work

Full SQL Server/RabbitMQ integration, database migrations, transactional consistency, message idempotency, broader domain tests, TLS, production secret management, multi-user identity, observability, container image audits and recovery procedures remain pending. The single-account demonstration is not a production identity system. Rotate or revoke any real or reused historical credentials. Current-file sanitization does not erase history.
