package config

import (
	"time"

	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-svr-core/utils"
)

// ResourceServerConfig holds configuration for resource server token validation
type ResourceServerConfig struct {
	// Validation mode configuration - at least one must be configured
	// All configured modes will be tried in order until one succeeds

	// Local validation using verification keys
	VerificationKeys map[string]*jwt.VerificationKey // Map of key ID to verification key

	// Introspection endpoint configuration
	IntrospectionEndpoint string // Authorization server introspection endpoint URL
	IntrospectionClientID string // Client ID for introspection authentication
	IntrospectionSecret   string // Client secret for introspection authentication

	// JWKS endpoint configuration
	JWKSEndpoint string          // Authorization server JWKS endpoint URL
	JWKSManager  jwt.JWKSManager // JWKS manager for key management

	// Validation options
	RequiredAudience  []string      // Required audience values
	RequiredIssuer    string        // Required issuer value
	RequiredScope     []string      // Required scopes (at least one must be present)
	AllowedAlgorithms []string      // Allowed signing algorithms
	ClockSkew         time.Duration // Clock skew tolerance (default: 30 seconds)

	// Caching configuration
	EnableCache          bool          // Enable validation result caching
	CachePositiveTTL     time.Duration // TTL for valid tokens (default: 5 minutes, max: token expiry)
	CacheNegativeTTL     time.Duration // TTL for invalid tokens (default: 1 minute)
	CacheCleanupInterval time.Duration // How often to cleanup expired cache entries (default: 10 minutes)

	// Network configuration (for introspection and JWKS)
	RequestTimeout time.Duration // HTTP request timeout (default: 10 seconds)
	MaxRetries     int           // Maximum retry attempts (default: 3)
	RetryBackoff   time.Duration // Backoff duration between retries (default: 1 second)

	// JWKS refresh configuration
	JWKSRefreshInterval    time.Duration // How often to refresh JWKS (default: 1 hour)
	JWKSMinRefreshInterval time.Duration // Minimum time between JWKS refreshes (default: 5 minutes)
}

// DefaultResourceServerConfig returns a configuration with secure defaults
func DefaultResourceServerConfig() *ResourceServerConfig {
	return &ResourceServerConfig{
		VerificationKeys:       make(map[string]*jwt.VerificationKey),
		ClockSkew:              30 * time.Second,
		EnableCache:            true,
		CachePositiveTTL:       5 * time.Minute,
		CacheNegativeTTL:       1 * time.Minute,
		CacheCleanupInterval:   10 * time.Minute,
		RequestTimeout:         10 * time.Second,
		MaxRetries:             3,
		RetryBackoff:           1 * time.Second,
		JWKSRefreshInterval:    1 * time.Hour,
		JWKSMinRefreshInterval: 5 * time.Minute,
		AllowedAlgorithms:      []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"},
	}
}

// Validate checks if the resource server configuration is valid
func (c *ResourceServerConfig) Validate() error {
	// At least one validation mode must be configured
	hasLocalKeys := len(c.VerificationKeys) > 0
	hasIntrospection := c.IntrospectionEndpoint != ""
	hasJWKS := c.JWKSEndpoint != "" || c.JWKSManager != nil

	if !hasLocalKeys && !hasIntrospection && !hasJWKS {
		return &utils.OAuthError{
			Code:        "invalid_configuration",
			Description: "at least one validation mode must be configured (verification keys, introspection, or JWKS)",
		}
	}

	// Validate introspection configuration
	if hasIntrospection {
		if c.IntrospectionClientID == "" {
			return &utils.OAuthError{
				Code:        "invalid_configuration",
				Description: "introspection client ID is required when introspection endpoint is configured",
			}
		}
		if c.IntrospectionSecret == "" {
			return &utils.OAuthError{
				Code:        "invalid_configuration",
				Description: "introspection client secret is required when introspection endpoint is configured",
			}
		}
	}

	// Validate cache configuration
	if c.EnableCache {
		if c.CachePositiveTTL <= 0 {
			c.CachePositiveTTL = 5 * time.Minute
		}
		if c.CacheNegativeTTL <= 0 {
			c.CacheNegativeTTL = 1 * time.Minute
		}
	}

	// Set defaults for network configuration
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 10 * time.Second
	}
	if c.MaxRetries <= 0 {
		c.MaxRetries = 3
	}
	if c.RetryBackoff <= 0 {
		c.RetryBackoff = 1 * time.Second
	}

	return nil
}

// AddVerificationKey adds a verification key to the configuration
func (c *ResourceServerConfig) AddVerificationKey(keyID string, key *jwt.VerificationKey) {
	if c.VerificationKeys == nil {
		c.VerificationKeys = make(map[string]*jwt.VerificationKey)
	}
	c.VerificationKeys[keyID] = key
}

// HasLocalValidation returns true if local key validation is configured
func (c *ResourceServerConfig) HasLocalValidation() bool {
	return len(c.VerificationKeys) > 0
}

// HasIntrospection returns true if introspection validation is configured
func (c *ResourceServerConfig) HasIntrospection() bool {
	return c.IntrospectionEndpoint != ""
}

// HasJWKS returns true if JWKS validation is configured
func (c *ResourceServerConfig) HasJWKS() bool {
	return c.JWKSEndpoint != "" || c.JWKSManager != nil
}
