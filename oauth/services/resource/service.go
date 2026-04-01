package resource

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/PQAuth/pqauth-resource-svr/oauth/config"

	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
)

// IResourceServerService defines the interface for resource server token validation
type IResourceServerService interface {
	// ValidateToken validates an access token using configured validation modes
	// Returns token information if valid, error otherwise
	ValidateToken(token string) (*models.TokenValidationResult, error)

	// ValidateTokenWithScopes validates a token and checks if it has required scopes
	ValidateTokenWithScopes(token string, requiredScopes []string) (*models.TokenValidationResult, error)

	// InvalidateCache invalidates cached validation results for a specific token
	InvalidateCache(token string) error

	// ClearCache clears all cached validation results
	ClearCache() error

	// RefreshJWKS manually triggers a JWKS refresh
	RefreshJWKS() error
}

// ResourceServerService implements token validation for resource servers
type ResourceServerService struct {
	config *config.ResourceServerConfig
	jwt    jwt.JWTHelper

	// Cache for validation results
	cache            *validationCache
	cacheMutex       sync.RWMutex
	cacheCleanupStop chan struct{}

	// HTTP client for introspection and JWKS
	httpClient *http.Client

	// JWKS state
	jwksMutex       sync.RWMutex
	lastJWKSRefresh time.Time
	jwksRefreshStop chan struct{}

	// Lifecycle management — prevents double-close panics and ensures goroutines
	// have fully exited before Cleanup() returns.
	cleanupOnce sync.Once
	wg          sync.WaitGroup
}

// validationCache stores cached validation results
type validationCache struct {
	entries map[string]*cacheEntry
	mutex   sync.RWMutex
}

type cacheEntry struct {
	result    *models.TokenValidationResult
	err       error
	expiresAt time.Time
}

// NewResourceServerService creates a new resource server service
func NewResourceServerService(
	cfg *config.ResourceServerConfig,
	jwtHelper jwt.JWTHelper,
) (*ResourceServerService, error) {
	// Validate configuration
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	service := &ResourceServerService{
		config: cfg,
		jwt:    jwtHelper,
		httpClient: &http.Client{
			Timeout: cfg.RequestTimeout,
		},
		cache: &validationCache{
			entries: make(map[string]*cacheEntry),
		},
		cacheCleanupStop: make(chan struct{}),
		jwksRefreshStop:  make(chan struct{}),
	}

	// Start cache cleanup routine if caching is enabled
	if cfg.EnableCache {
		service.wg.Add(1)
		go service.cacheCleanupRoutine()
	}

	// Start JWKS refresh routine if JWKS is configured
	if cfg.HasJWKS() && cfg.JWKSRefreshInterval > 0 {
		service.wg.Add(1)
		go service.jwksRefreshRoutine()
	}

	return service, nil
}

// ValidateToken validates an access token using all configured validation modes.
//
// When RequireAllValidationModes is false (default — OR semantics): modes are
// tried in order (local keys → JWKS → introspection) and the first successful
// result is accepted.
//
// When RequireAllValidationModes is true (AND semantics): every configured mode
// must independently confirm the token is valid. Use this for high-security
// deployments that want defence-in-depth verification.
func (s *ResourceServerService) ValidateToken(token string) (*models.TokenValidationResult, error) {
	if token == "" {
		return nil, utils.NewInvalidTokenError("token is required")
	}

	// Remove "Bearer " prefix if present
	token = strings.TrimPrefix(token, "Bearer ")

	// Check cache first
	if s.config.EnableCache {
		if result, err, found := s.getCachedResult(token); found {
			return result, err
		}
	}

	var result *models.TokenValidationResult
	var err error

	if s.config.RequireAllValidationModes {
		result, err = s.validateWithAllModes(token)
	} else {
		result, err = s.validateWithAnyMode(token)
	}

	s.cacheResult(token, result, err)
	return result, err
}

// validateWithAnyMode tries each configured validation mode in order and returns
// the first successful result (OR semantics).
func (s *ResourceServerService) validateWithAnyMode(token string) (*models.TokenValidationResult, error) {
	var lastErr error
	localKeyNotFound := false

	// 1. Try local validation with verification keys
	if s.config.HasLocalValidation() {
		result, err := s.validateWithLocalKeys(token)
		if err == nil {
			return result, nil
		}
		lastErr = err
		// Detect "key not found" failures so we can apply IntrospectionFallbackOnUnknownAlg.
		if strings.Contains(err.Error(), "verification key not found") {
			localKeyNotFound = true
		}
	}

	// IntrospectionFallbackOnUnknownAlg: when local verification failed because
	// no key exists for the JWT's kid/alg (typical for PQC tokens on a
	// classical-only resource server), skip straight to introspection so the
	// authorisation server can authoritatively verify the token.
	if localKeyNotFound && s.config.IntrospectionFallbackOnUnknownAlg && s.config.HasIntrospection() {
		result, err := s.validateWithIntrospection(token)
		if err != nil {
			return nil, err
		}
		return result, nil
	}

	// 2. Try JWKS validation
	if s.config.HasJWKS() {
		result, err := s.validateWithJWKS(token)
		if err == nil {
			return result, nil
		}
		lastErr = err
	}

	// 3. Try introspection validation
	if s.config.HasIntrospection() {
		result, err := s.validateWithIntrospection(token)
		if err == nil {
			return result, nil
		}
		lastErr = err
	}

	if lastErr == nil {
		lastErr = utils.NewInvalidTokenError("no validation mode succeeded")
	}
	return nil, lastErr
}

// validateWithAllModes requires every configured validation mode to succeed
// (AND semantics). The result from the first configured mode is returned;
// remaining modes are used purely for cross-verification.
func (s *ResourceServerService) validateWithAllModes(token string) (*models.TokenValidationResult, error) {
	var result *models.TokenValidationResult

	if s.config.HasLocalValidation() {
		r, err := s.validateWithLocalKeys(token)
		if err != nil {
			return nil, err
		}
		if result == nil {
			result = r
		}
	}

	if s.config.HasJWKS() {
		r, err := s.validateWithJWKS(token)
		if err != nil {
			return nil, err
		}
		if result == nil {
			result = r
		}
	}

	if s.config.HasIntrospection() {
		r, err := s.validateWithIntrospection(token)
		if err != nil {
			return nil, err
		}
		if result == nil {
			result = r
		}
	}

	// Guard against misconfiguration: if no mode ran (should be caught by
	// config.Validate, but defended here too), reject rather than silently
	// returning nil which the caller would treat as a valid token.
	if result == nil {
		return nil, utils.NewInvalidTokenError("no validation mode succeeded")
	}

	return result, nil
}

// ValidateTokenWithScopes validates a token and checks required scopes
func (s *ResourceServerService) ValidateTokenWithScopes(token string, requiredScopes []string) (*models.TokenValidationResult, error) {
	result, err := s.ValidateToken(token)
	if err != nil {
		return nil, err
	}

	// Check if token has all required scopes
	if len(requiredScopes) > 0 {
		tokenScopes := make(map[string]bool)
		for _, scope := range result.Scope {
			tokenScopes[scope] = true
		}

		for _, required := range requiredScopes {
			if !tokenScopes[required] {
				return nil, utils.NewAccessDeniedError(
					fmt.Sprintf("token missing required scope: %s", required),
				)
			}
		}
	}

	return result, nil
}

// validateWithLocalKeys validates token using local verification keys
func (s *ResourceServerService) validateWithLocalKeys(token string) (*models.TokenValidationResult, error) {
	// Decode token to get kid from header
	decodedToken, err := s.jwt.Decode(token)
	if err != nil {
		return nil, utils.NewInvalidTokenError("failed to decode token")
	}

	// Get verification key
	kid := decodedToken.Header.KeyID
	verificationKey, ok := s.config.VerificationKeys[kid]
	if !ok {
		return nil, utils.NewInvalidTokenError("verification key not found for kid: " + kid)
	}

	// Validate token
	validationOpts := &jwt.ValidationOptions{
		Issuer:         s.config.RequiredIssuer,
		Audience:       s.config.RequiredAudience,
		ClockTolerance: s.config.ClockSkew,
		RequireExp:     true,
		Algorithms:     s.config.AllowedAlgorithms,
	}

	jwtToken, err := s.jwt.Verify(token, verificationKey, validationOpts)
	if err != nil {
		return nil, utils.NewInvalidTokenError("token verification failed: " + err.Error())
	}

	return s.claimsToValidationResult(jwtToken.Payload.Claims)
}

// validateWithJWKS validates token using JWKS
func (s *ResourceServerService) validateWithJWKS(token string) (*models.TokenValidationResult, error) {
	// Ensure JWKS is fresh
	if err := s.ensureJWKSFresh(); err != nil {
		return nil, err
	}

	// Get JWKS manager
	jwksManager := s.config.JWKSManager
	if jwksManager == nil {
		return nil, utils.NewInvalidTokenError("JWKS manager not configured")
	}

	// Validate token
	validationOpts := &jwt.ValidationOptions{
		Issuer:         s.config.RequiredIssuer,
		Audience:       s.config.RequiredAudience,
		ClockTolerance: s.config.ClockSkew,
		RequireExp:     true,
		Algorithms:     s.config.AllowedAlgorithms,
	}

	jwtToken, err := s.jwt.VerifyWithJWKS(token, jwksManager, validationOpts)
	if err != nil {
		return nil, utils.NewInvalidTokenError("JWKS verification failed: " + err.Error())
	}

	return s.claimsToValidationResult(jwtToken.Payload.Claims)
}

// validateWithIntrospection validates token using introspection endpoint
func (s *ResourceServerService) validateWithIntrospection(token string) (*models.TokenValidationResult, error) {
	// Prepare introspection request
	data := fmt.Sprintf("token=%s&token_type_hint=access_token", token)
	req, err := http.NewRequest("POST", s.config.IntrospectionEndpoint, bytes.NewBufferString(data))
	if err != nil {
		return nil, utils.NewInvalidTokenError("failed to create introspection request")
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(s.config.IntrospectionClientID, s.config.IntrospectionSecret)

	// Execute request with retries
	var resp *http.Response
	for attempt := 0; attempt <= s.config.MaxRetries; attempt++ {
		if attempt > 0 {
			time.Sleep(s.config.RetryBackoff * time.Duration(attempt))
		}

		resp, err = s.httpClient.Do(req)
		if err == nil {
			break
		}
	}

	if err != nil {
		return nil, utils.NewInvalidTokenError("introspection request failed: " + err.Error())
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, utils.NewInvalidTokenError(fmt.Sprintf("introspection returned status %d", resp.StatusCode))
	}

	// Parse introspection response
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, utils.NewInvalidTokenError("failed to read introspection response")
	}

	var introspectionResult map[string]any
	if err := json.Unmarshal(body, &introspectionResult); err != nil {
		return nil, utils.NewInvalidTokenError("failed to parse introspection response")
	}

	// Check if token is active
	active, ok := introspectionResult["active"].(bool)
	if !ok || !active {
		return nil, utils.NewInvalidTokenError("token is not active")
	}

	return s.introspectionToValidationResult(introspectionResult)
}

// claimsToValidationResult converts JWT claims to validation result
func (s *ResourceServerService) claimsToValidationResult(claims map[string]any) (*models.TokenValidationResult, error) {
	result := &models.TokenValidationResult{
		Active: true,
		Extra:  make(map[string]any),
	}

	// Extract standard claims
	if sub, ok := claims["sub"].(string); ok {
		result.Subject = sub
	}
	if clientID, ok := claims["client_id"].(string); ok {
		result.ClientID = clientID
	}
	if iss, ok := claims["iss"].(string); ok {
		result.Issuer = iss
	}

	// Extract scope
	if scopeStr, ok := claims["scope"].(string); ok {
		result.Scope = strings.Fields(scopeStr)
	} else if scopeArr, ok := claims["scope"].([]any); ok {
		for _, s := range scopeArr {
			if str, ok := s.(string); ok {
				result.Scope = append(result.Scope, str)
			}
		}
	}

	// Extract expiration
	if exp, ok := claims["exp"].(float64); ok {
		result.ExpiresAt = time.Unix(int64(exp), 0)
	}

	// Extract issued at
	if iat, ok := claims["iat"].(float64); ok {
		result.IssuedAt = time.Unix(int64(iat), 0)
	}

	// Store all other claims in Extra
	for k, v := range claims {
		if k != "sub" && k != "client_id" && k != "iss" && k != "scope" && k != "exp" && k != "iat" {
			result.Extra[k] = v
		}
	}

	// Validate required audience
	if len(s.config.RequiredAudience) > 0 {
		if aud, ok := claims["aud"]; ok {
			audMatch := false
			switch v := aud.(type) {
			case string:
				for _, required := range s.config.RequiredAudience {
					if v == required {
						audMatch = true
						break
					}
				}
			case []any:
				for _, a := range v {
					if audStr, ok := a.(string); ok {
						for _, required := range s.config.RequiredAudience {
							if audStr == required {
								audMatch = true
								break
							}
						}
					}
				}
			}
			if !audMatch {
				return nil, utils.NewInvalidTokenError("token audience does not match required audience")
			}
		}
	}

	// Validate required scopes
	if len(s.config.RequiredScope) > 0 {
		scopeMap := make(map[string]bool)
		for _, scope := range result.Scope {
			scopeMap[scope] = true
		}
		for _, required := range s.config.RequiredScope {
			if !scopeMap[required] {
				return nil, utils.NewAccessDeniedError("token missing required scope: " + required)
			}
		}
	}

	return result, nil
}

// introspectionToValidationResult converts introspection response to validation result
func (s *ResourceServerService) introspectionToValidationResult(introspection map[string]any) (*models.TokenValidationResult, error) {
	result := &models.TokenValidationResult{
		Active: true,
		Extra:  make(map[string]any),
	}

	// Extract standard fields
	if sub, ok := introspection["sub"].(string); ok {
		result.Subject = sub
	}
	if clientID, ok := introspection["client_id"].(string); ok {
		result.ClientID = clientID
	}
	if iss, ok := introspection["iss"].(string); ok {
		result.Issuer = iss
	}

	// Extract scope
	if scopeStr, ok := introspection["scope"].(string); ok {
		result.Scope = strings.Fields(scopeStr)
	}

	// Extract expiration
	if exp, ok := introspection["exp"].(float64); ok {
		result.ExpiresAt = time.Unix(int64(exp), 0)
	}

	// Extract issued at
	if iat, ok := introspection["iat"].(float64); ok {
		result.IssuedAt = time.Unix(int64(iat), 0)
	}

	// Store all other fields in Extra
	for k, v := range introspection {
		if k != "active" && k != "sub" && k != "client_id" && k != "iss" && k != "scope" && k != "exp" && k != "iat" {
			result.Extra[k] = v
		}
	}

	return result, nil
}

// Cache management

func (s *ResourceServerService) getCachedResult(token string) (*models.TokenValidationResult, error, bool) {
	s.cacheMutex.RLock()
	defer s.cacheMutex.RUnlock()

	s.cache.mutex.RLock()
	entry, found := s.cache.entries[token]
	s.cache.mutex.RUnlock()

	if !found {
		return nil, nil, false
	}

	// Check if cache entry is expired
	if time.Now().After(entry.expiresAt) {
		return nil, nil, false
	}

	return entry.result, entry.err, true
}

func (s *ResourceServerService) cacheResult(token string, result *models.TokenValidationResult, err error) {
	if !s.config.EnableCache {
		return
	}

	s.cacheMutex.Lock()
	defer s.cacheMutex.Unlock()

	// Determine cache TTL
	var ttl time.Duration
	if err != nil {
		ttl = s.config.CacheNegativeTTL
	} else {
		ttl = s.config.CachePositiveTTL
		// Don't cache beyond token expiration
		if !result.ExpiresAt.IsZero() {
			timeUntilExpiry := time.Until(result.ExpiresAt)
			if timeUntilExpiry < ttl {
				ttl = timeUntilExpiry
			}
		}
	}

	entry := &cacheEntry{
		result:    result,
		err:       err,
		expiresAt: time.Now().Add(ttl),
	}

	s.cache.mutex.Lock()
	s.cache.entries[token] = entry
	s.cache.mutex.Unlock()
}

func (s *ResourceServerService) InvalidateCache(token string) error {
	s.cacheMutex.Lock()
	defer s.cacheMutex.Unlock()

	s.cache.mutex.Lock()
	delete(s.cache.entries, token)
	s.cache.mutex.Unlock()

	return nil
}

func (s *ResourceServerService) ClearCache() error {
	s.cacheMutex.Lock()
	defer s.cacheMutex.Unlock()

	s.cache.mutex.Lock()
	s.cache.entries = make(map[string]*cacheEntry)
	s.cache.mutex.Unlock()

	return nil
}

func (s *ResourceServerService) cacheCleanupRoutine() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.config.CacheCleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			s.cleanupExpiredCache()
		case <-s.cacheCleanupStop:
			return
		}
	}
}

func (s *ResourceServerService) cleanupExpiredCache() {
	s.cacheMutex.Lock()
	defer s.cacheMutex.Unlock()

	s.cache.mutex.Lock()
	defer s.cache.mutex.Unlock()

	now := time.Now()
	for token, entry := range s.cache.entries {
		if now.After(entry.expiresAt) {
			delete(s.cache.entries, token)
		}
	}
}

// JWKS management

func (s *ResourceServerService) ensureJWKSFresh() error {
	s.jwksMutex.RLock()
	lastRefresh := s.lastJWKSRefresh
	s.jwksMutex.RUnlock()

	// Check if we need to refresh
	if time.Since(lastRefresh) < s.config.JWKSMinRefreshInterval {
		return nil // JWKS is fresh enough
	}

	// Trigger refresh
	return s.RefreshJWKS()
}

func (s *ResourceServerService) RefreshJWKS() error {
	if !s.config.HasJWKS() || s.config.JWKSEndpoint == "" {
		return nil // No JWKS endpoint configured
	}

	s.jwksMutex.Lock()
	defer s.jwksMutex.Unlock()

	// Fetch JWKS
	resp, err := s.httpClient.Get(s.config.JWKSEndpoint)
	if err != nil {
		return fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS endpoint returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read JWKS response: %w", err)
	}

	// Update JWKS manager
	if s.config.JWKSManager != nil {
		if err := s.config.JWKSManager.FromJSON(body); err != nil {
			return fmt.Errorf("failed to parse JWKS: %w", err)
		}
	}

	s.lastJWKSRefresh = time.Now()
	return nil
}

func (s *ResourceServerService) jwksRefreshRoutine() {
	defer s.wg.Done()
	// Do initial fetch
	_ = s.RefreshJWKS()

	ticker := time.NewTicker(s.config.JWKSRefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			_ = s.RefreshJWKS()
		case <-s.jwksRefreshStop:
			return
		}
	}
}

// Cleanup stops all background routines and blocks until they have exited.
// Safe to call multiple times — subsequent calls are no-ops.
func (s *ResourceServerService) Cleanup() {
	s.cleanupOnce.Do(func() {
		close(s.cacheCleanupStop)
		if s.config.HasJWKS() {
			close(s.jwksRefreshStop)
		}
		s.wg.Wait()
	})
}
