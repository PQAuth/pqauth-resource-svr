package oauth

import (
	"github.com/PQAuth/pqauth-resource-svr/oauth/config"
	"github.com/PQAuth/pqauth-resource-svr/oauth/services/resource"

	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/gofiber/fiber/v2"
)

// tokenContextKey is the Locals key used to pass the validated token between middlewares and handlers.
const tokenContextKey = "pqauth_token"

// ResourceServerHandler is the main handler for resource server operations.
// It provides a unified interface for token validation with multiple validation modes.
type ResourceServerHandler struct {
	config  *config.ResourceServerConfig
	jwt     jwt.JWTHelper
	service resource.IResourceServerService
}

// NewResourceServerHandler creates a new resource server handler.
//
// The handler supports three validation modes that can be configured independently:
//  1. Local validation using verification keys
//  2. Remote validation via introspection endpoint
//  3. JWKS-based validation
//
// By default (OR semantics), configured modes are tried in order until one succeeds.
// Set RequireAllValidationModes in the config for AND semantics, where every
// configured mode must independently confirm the token is valid.
// The handler automatically handles caching to minimize validation overhead.
//
// Example usage with local keys:
//
//	cfg := config.DefaultResourceServerConfig()
//	cfg.RequiredIssuer = "https://auth.example.com"
//	cfg.RequiredAudience = []string{"https://api.example.com"}
//
//	verificationKey := jwtHelper.CreateVerificationKey(publicKey, "ML-DSA-65")
//	cfg.AddVerificationKey("key-1", verificationKey)
//
//	handler, err := NewResourceServerHandler(cfg, jwtHelper)
//
// Example usage with JWKS:
//
//	cfg := config.DefaultResourceServerConfig()
//	cfg.JWKSEndpoint = "https://auth.example.com/.well-known/jwks.json"
//	cfg.JWKSManager = jwksManager
//
//	handler, err := NewResourceServerHandler(cfg, jwtHelper)
//
// Example usage with introspection:
//
//	cfg := config.DefaultResourceServerConfig()
//	cfg.IntrospectionEndpoint = "https://auth.example.com/oauth2/introspect"
//	cfg.IntrospectionClientID = "resource-server-client"
//	cfg.IntrospectionSecret = "secret"
//
//	handler, err := NewResourceServerHandler(cfg, jwtHelper)
func NewResourceServerHandler(
	cfg *config.ResourceServerConfig,
	jwtHelper jwt.JWTHelper,
) (*ResourceServerHandler, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	service, err := resource.NewResourceServerService(cfg, jwtHelper)
	if err != nil {
		return nil, err
	}

	return &ResourceServerHandler{
		config:  cfg,
		jwt:     jwtHelper,
		service: service,
	}, nil
}

// ValidateToken validates an access token and returns token information.
//
// Tries all configured validation modes in order until one succeeds.
// Results are cached according to the cache configuration.
func (h *ResourceServerHandler) ValidateToken(token string) (*models.TokenValidationResult, error) {
	return h.service.ValidateToken(token)
}

// ValidateTokenWithScopes validates a token and verifies it has all required scopes.
func (h *ResourceServerHandler) ValidateTokenWithScopes(token string, requiredScopes []string) (*models.TokenValidationResult, error) {
	return h.service.ValidateTokenWithScopes(token, requiredScopes)
}

// ExtractTokenFromHeader extracts the Bearer token from an Authorization header value.
// Returns an empty string if the header is missing or malformed.
func (h *ResourceServerHandler) ExtractTokenFromHeader(authHeader string) string {
	const prefix = "Bearer "
	if len(authHeader) <= len(prefix) {
		return ""
	}
	if authHeader[:len(prefix)] != prefix {
		return ""
	}
	return authHeader[len(prefix):]
}

// InvalidateTokenCache removes a specific token from the validation cache,
// forcing re-validation on the next request.
func (h *ResourceServerHandler) InvalidateTokenCache(token string) error {
	return h.service.InvalidateCache(token)
}

// ClearCache clears all cached validation results.
func (h *ResourceServerHandler) ClearCache() error {
	return h.service.ClearCache()
}

// RefreshJWKS manually triggers a refresh of the JWKS from the authorization server.
func (h *ResourceServerHandler) RefreshJWKS() error {
	return h.service.RefreshJWKS()
}

// GetConfig returns the resource server configuration.
func (h *ResourceServerHandler) GetConfig() *config.ResourceServerConfig {
	return h.config
}

// Cleanup stops all background routines (cache cleanup, JWKS refresh).
// Call this on application shutdown.
//
//	defer handler.Cleanup()
func (h *ResourceServerHandler) Cleanup() {
	if s, ok := h.service.(*resource.ResourceServerService); ok {
		s.Cleanup()
	}
}

// Protect returns a Fiber middleware that validates the Bearer token on every request.
// On success it stores the TokenValidationResult in Locals so downstream handlers
// can access it via TokenFromContext.
//
// Example:
//
//	app.Use("/api", handler.Protect())
//
//	app.Get("/api/profile", func(c *fiber.Ctx) error {
//	    token := oauth.TokenFromContext(c)
//	    return c.JSON(fiber.Map{"user": token.Subject})
//	})
func (h *ResourceServerHandler) Protect() fiber.Handler {
	return func(c *fiber.Ctx) error {
		token := h.ExtractTokenFromHeader(c.Get("Authorization"))
		if token == "" {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error":             "invalid_token",
				"error_description": "missing or invalid Authorization header",
			})
		}

		result, err := h.ValidateToken(token)
		if err != nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error":             "invalid_token",
				"error_description": err.Error(),
			})
		}

		c.Locals(tokenContextKey, result)
		return c.Next()
	}
}

// RequireScopes returns a Fiber middleware that enforces scope-based access control.
// Must be used after Protect() — it reads the token result that Protect() stored in Locals.
//
// Example — require a single scope:
//
//	app.Get("/api/admin", handler.Protect(), handler.RequireScopes("admin"), adminHandler)
//
// Example — require multiple scopes:
//
//	app.Post("/api/posts", handler.Protect(), handler.RequireScopes("posts:write"), createPost)
func (h *ResourceServerHandler) RequireScopes(scopes ...string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		result, ok := c.Locals(tokenContextKey).(*models.TokenValidationResult)
		if !ok || result == nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error":             "invalid_token",
				"error_description": "no token in context — ensure Protect() middleware runs first",
			})
		}

		scopeSet := make(map[string]bool, len(result.Scope))
		for _, s := range result.Scope {
			scopeSet[s] = true
		}

		for _, required := range scopes {
			if !scopeSet[required] {
				return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
					"error":             "insufficient_scope",
					"error_description": "token is missing required scope: " + required,
				})
			}
		}

		return c.Next()
	}
}

// TokenFromContext retrieves the validated TokenValidationResult stored by Protect().
// Returns nil if called outside of a Protect()-guarded route.
//
// Example:
//
//	func profileHandler(c *fiber.Ctx) error {
//	    token := oauth.TokenFromContext(c)
//	    return c.JSON(fiber.Map{
//	        "user_id": token.Subject,
//	        "scope":   token.Scope,
//	    })
//	}
func TokenFromContext(c *fiber.Ctx) *models.TokenValidationResult {
	result, _ := c.Locals(tokenContextKey).(*models.TokenValidationResult)
	return result
}
