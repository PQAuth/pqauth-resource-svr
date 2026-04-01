# pqauth-resource-svr

Resource server token validation for the PQAuth SDK. Validates OAuth 2.0 Bearer tokens issued by `pqauth-auth-svr` — including tokens signed with post-quantum algorithms — using local key verification, JWKS, or token introspection.

Ships with drop-in [Fiber](https://gofiber.io) middleware for zero-boilerplate protected endpoints.

## Features

- **Three validation modes** — local keys, remote JWKS (with automatic refresh), and introspection (RFC 7662)
- **Post-quantum support** — validates ML-DSA, SLH-DSA, and Falcon-signed tokens out of the box
- **PQ fallback** — can fall back to introspection for algorithms without a local verification key
- **Token caching** — configurable positive/negative TTL cache to reduce latency on repeated requests
- **Fiber middleware** — `Protect()` and `RequireScopes()` for route-level access control
- **Framework-agnostic core** — `ValidateToken()` works with any HTTP framework

## Installation

```bash
go get github.com/PQAuth/pqauth-resource-svr
```

> **Note:** Falcon algorithms require CGO. Your build environment needs `gcc` and `musl-dev` (Alpine) or `build-essential` (Debian/Ubuntu).

## Quick start

### With Fiber middleware

```go
package main

import (
    "github.com/PQAuth/pqauth-core/jwt"
    rs "github.com/PQAuth/pqauth-resource-svr/oauth"
    rsconfig "github.com/PQAuth/pqauth-resource-svr/oauth/config"
    "github.com/gofiber/fiber/v2"
)

func main() {
    cfg := rsconfig.DefaultResourceServerConfig()
    cfg.RequiredIssuer   = "https://auth.example.com"
    cfg.RequiredAudience = []string{"https://api.example.com"}

    // Validate using JWKS (fetched from the auth server)
    cfg.JWKSEndpoint   = "https://auth.example.com/.well-known/jwks.json"
    cfg.JWKSManager    = jwt.NewJWKSManager()

    handler, err := rs.NewResourceServerHandler(cfg, jwt.NewJWTHelper())
    if err != nil {
        panic(err)
    }
    defer handler.Cleanup()

    app := fiber.New()

    // All routes under /api require a valid token
    api := app.Group("/api", handler.Protect())

    api.Get("/profile", func(c *fiber.Ctx) error {
        token := rs.TokenFromContext(c)
        return c.JSON(fiber.Map{"user": token.Subject})
    })

    // Require specific scopes
    api.Get("/admin", handler.RequireScopes("admin"), func(c *fiber.Ctx) error {
        return c.JSON(fiber.Map{"message": "welcome, admin"})
    })

    app.Listen(":9090")
}
```

### Without a framework

```go
cfg := rsconfig.DefaultResourceServerConfig()
cfg.RequiredIssuer   = "https://auth.example.com"
cfg.RequiredAudience = []string{"https://api.example.com"}
cfg.JWKSEndpoint     = "https://auth.example.com/.well-known/jwks.json"
cfg.JWKSManager      = jwt.NewJWKSManager()

handler, _ := rs.NewResourceServerHandler(cfg, jwt.NewJWTHelper())

result, err := handler.ValidateToken(bearerToken)
if err != nil || !result.Active {
    http.Error(w, "unauthorized", 401)
    return
}

fmt.Println("Subject:", result.Subject)
fmt.Println("Scopes:", result.Scope)
```

## Validation modes

Configure one or more modes — by default, the first successful validation is accepted (OR logic). Set `RequireAllValidationModes = true` for AND logic.

### Local keys

Best for highest-performance single-cluster deployments where you can share the public key.

```go
cfg.AddVerificationKey("key-id", &jwt.VerificationKey{
    Key: publicKey, Algorithm: cryptography.ML_DSA_65,
})
```

### JWKS (recommended for production)

Fetches public keys from the auth server's JWKS endpoint. Keys are cached and refreshed automatically.

```go
cfg.JWKSEndpoint          = "https://auth.example.com/.well-known/jwks.json"
cfg.JWKSManager           = jwt.NewJWKSManager()
cfg.JWKSRefreshInterval   = 1 * time.Hour
cfg.JWKSMinRefreshInterval = 5 * time.Minute
```

### Introspection

Calls the auth server's introspection endpoint (RFC 7662). Works for opaque tokens and as a PQ fallback.

```go
cfg.IntrospectionEndpoint  = "https://auth.example.com/oauth/introspect"
cfg.IntrospectionClientID  = "my-resource-server"
cfg.IntrospectionSecret    = "secret"
```

### Introspection fallback for PQ algorithms

If the resource server does not have the verification key for a post-quantum algorithm, it can fall back to introspection automatically.

```go
cfg.IntrospectionFallbackOnUnknownAlg = true
```

## Configuration

```go
cfg := rsconfig.DefaultResourceServerConfig()

// Identity
cfg.RequiredIssuer   = "https://auth.example.com"
cfg.RequiredAudience = []string{"https://api.example.com"}
cfg.RequiredScope    = []string{"api:read"}   // optional global scope requirement

// Algorithms
cfg.AllowedAlgorithms = []string{
    "ML-DSA-65", "ML-DSA-44", "RS256", "ES256",
}

// Clock skew tolerance
cfg.ClockSkew = 30 * time.Second

// Token cache
cfg.EnableCache          = true
cfg.CachePositiveTTL     = 5 * time.Minute   // valid tokens
cfg.CacheNegativeTTL     = 30 * time.Second  // invalid tokens
cfg.CacheCleanupInterval = 10 * time.Minute

// Network
cfg.RequestTimeout = 10 * time.Second
cfg.MaxRetries     = 3
cfg.RetryBackoff   = 500 * time.Millisecond
```

## TokenValidationResult

```go
type TokenValidationResult struct {
    Active    bool
    Subject   string
    Audience  []string
    Scope     []string
    Issuer    string
    ExpiresAt time.Time
    IssuedAt  time.Time
    JWTID     string
    Extra     map[string]interface{}  // additional claims (e.g. "alg")
}
```

## Middleware reference

```go
// Protect — validates Bearer token; stores result in Fiber context
handler.Protect() fiber.Handler

// RequireScopes — fails with 403 if any scope is missing
handler.RequireScopes("read", "write") fiber.Handler

// Retrieve the validated token inside a handler
token := rs.TokenFromContext(c)  // *TokenValidationResult or nil
```

## Related modules

| Module | Description |
|---|---|
| [`pqauth-core`](https://github.com/PQAuth/pqauth-core) | Cryptographic primitives and JWT utilities |
| [`pqauth-auth-svr`](https://github.com/PQAuth/-auth-svr) | OAuth 2.0 Authorization Server |
| [`pqauth-svr-core`](https://github.com/PQAuth/-svr-core) | Database and cache abstractions |
| [`pqauth-client`](https://github.com/PQAuth/pqauth-client) | OAuth 2.0 client SDK |

## License

MIT
