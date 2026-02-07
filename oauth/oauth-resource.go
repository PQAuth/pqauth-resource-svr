package oauth

import (
	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-core/oauth/config"
	"github.com/PQAuth/pqauth-core/oauth/services/resource"
)

// ResourceServerHandler is the main handler for resource server operations
// It provides a unified interface for token validation with multiple validation modes
type ResourceServerHandler struct {
	config  *config.ResourceServerConfig
	jwt     jwt.JWTHelper
	service resource.IResourceServerService
}

// NewResourceServerHandler creates a new resource server handler
//
// The handler supports three validation modes that can be configured independently:
// 1. Local validation using verification keys
// 2. Remote validation via introspection endpoint
// 3. JWKS-based validation
//
// All configured modes will be tried in order until one succeeds.
// The handler automatically handles caching to minimize validation overhead.
//
// Example usage with local keys:
//
//	cfg := config.DefaultResourceServerConfig()
//	cfg.RequiredIssuer = "https://auth.example.com"
//	cfg.RequiredAudience = []string{"https://api.example.com"}
//
//	// Add verification key
//	verificationKey := jwtHelper.CreateVerificationKey(publicKey, "RS256")
//	cfg.AddVerificationKey("key-1", verificationKey)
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
//
// Example usage with JWKS:
//
//	cfg := config.DefaultResourceServerConfig()
//	cfg.JWKSEndpoint = "https://auth.example.com/.well-known/jwks.json"
//	cfg.JWKSManager = jwksManager
//
//	handler, err := NewResourceServerHandler(cfg, jwtHelper)
func NewResourceServerHandler(
	cfg *config.ResourceServerConfig,
	jwtHelper jwt.JWTHelper,
) (*ResourceServerHandler, error) {
	// Validate configuration
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	// Create service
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

// ValidateToken validates an access token and returns token information
//
// This method tries all configured validation modes in order:
// 1. Local validation with verification keys (if configured)
// 2. JWKS validation (if configured)
// 3. Introspection validation (if configured)
//
// The first successful validation result is returned.
// Results are cached according to the cache configuration.
//
// Returns TokenValidationResult containing token claims if valid, error otherwise.
//
// Example:
//
//	result, err := handler.ValidateToken("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...")
//	if err != nil {
//	    // Token is invalid
//	    return err
//	}
//	// Token is valid, use result.Subject, result.Scope, etc.
//	userID := result.Subject
func (h *ResourceServerHandler) ValidateToken(token string) (*models.TokenValidationResult, error) {
	return h.service.ValidateToken(token)
}

// ValidateTokenWithScopes validates a token and verifies it has all required scopes
//
// This is useful for protecting API endpoints that require specific permissions.
// If the token is valid but doesn't have all required scopes, an access denied error is returned.
//
// Example:
//
//	// Protect an admin endpoint
//	result, err := handler.ValidateTokenWithScopes(token, []string{"admin", "write"})
//	if err != nil {
//	    // Token is invalid or missing required scopes
//	    return http.StatusForbidden
//	}
func (h *ResourceServerHandler) ValidateTokenWithScopes(token string, requiredScopes []string) (*models.TokenValidationResult, error) {
	return h.service.ValidateTokenWithScopes(token, requiredScopes)
}

// ExtractTokenFromHeader extracts the Bearer token from an Authorization header
//
// The header value should be in the format: "Bearer <token>"
// Returns the token string without the "Bearer " prefix, or empty string if invalid.
//
// Example:
//
//	token := handler.ExtractTokenFromHeader(req.Header.Get("Authorization"))
//	if token == "" {
//	    return errors.New("missing or invalid authorization header")
//	}
//	result, err := handler.ValidateToken(token)
func (h *ResourceServerHandler) ExtractTokenFromHeader(authHeader string) string {
	if authHeader == "" {
		return ""
	}

	const prefix = "Bearer "
	if len(authHeader) < len(prefix) {
		return ""
	}

	if authHeader[:len(prefix)] != prefix {
		return ""
	}

	return authHeader[len(prefix):]
}

// InvalidateTokenCache invalidates the cached validation result for a specific token
//
// This is useful when you know a token has been revoked and want to force
// re-validation on the next request instead of serving cached results.
//
// Example:
//
//	// After revoking a token in the authorization server
//	err := handler.InvalidateTokenCache(token)
func (h *ResourceServerHandler) InvalidateTokenCache(token string) error {
	return h.service.InvalidateCache(token)
}

// ClearCache clears all cached validation results
//
// This is useful during maintenance or when you want to force re-validation
// of all tokens (e.g., after a security incident).
//
// Example:
//
//	err := handler.ClearCache()
func (h *ResourceServerHandler) ClearCache() error {
	return h.service.ClearCache()
}

// RefreshJWKS manually triggers a refresh of the JWKS from the authorization server
//
// This is useful when you know the authorization server has rotated keys
// and you want to fetch the new keys immediately instead of waiting for
// the automatic refresh interval.
//
// Example:
//
//	err := handler.RefreshJWKS()
func (h *ResourceServerHandler) RefreshJWKS() error {
	return h.service.RefreshJWKS()
}

// GetConfig returns the resource server configuration
// Use this to inspect or modify the configuration at runtime
func (h *ResourceServerHandler) GetConfig() *config.ResourceServerConfig {
	return h.config
}

// Cleanup stops all background routines (cache cleanup, JWKS refresh)
// Should be called when shutting down the resource server to ensure
// graceful cleanup of goroutines.
//
// Example:
//
//	defer handler.Cleanup()
func (h *ResourceServerHandler) Cleanup() {
	if s, ok := h.service.(*resource.ResourceServerService); ok {
		s.Cleanup()
	}
}

// Middleware functions for common web frameworks

// HTTPMiddleware returns a standard http.Handler middleware that validates tokens
// and adds the validation result to the request context
//
// Example with standard library:
//
//	http.Handle("/api/", handler.HTTPMiddleware(http.HandlerFunc(apiHandler)))
//
// Access the validation result in your handler:
//
//	func apiHandler(w http.ResponseWriter, r *http.Request) {
//	    result := r.Context().Value("token_validation").(*models.TokenValidationResult)
//	    userID := result.Subject
//	    // ...
//	}
//
/* Uncomment when needed:
func (h *ResourceServerHandler) HTTPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Extract token from Authorization header
		token := h.ExtractTokenFromHeader(r.Header.Get("Authorization"))
		if token == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		// Validate token
		result, err := h.ValidateToken(token)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		// Add validation result to context
		ctx := context.WithValue(r.Context(), "token_validation", result)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
*/

// RequireScopes returns a middleware that checks for required scopes
// Use this after HTTPMiddleware to enforce scope-based access control
//
// Example:
//
//	adminAPI := handler.RequireScopes([]string{"admin"})(http.HandlerFunc(adminHandler))
//	http.Handle("/admin/", handler.HTTPMiddleware(adminAPI))
//
/* Uncomment when needed:
func (h *ResourceServerHandler) RequireScopes(requiredScopes []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Get validation result from context
			result, ok := r.Context().Value("token_validation").(*models.TokenValidationResult)
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			// Check scopes
			scopeMap := make(map[string]bool)
			for _, scope := range result.Scope {
				scopeMap[scope] = true
			}

			for _, required := range requiredScopes {
				if !scopeMap[required] {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}
*/
