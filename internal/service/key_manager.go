package service

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"

	"github.com/chen/botAuth/internal/domain"
	"github.com/google/uuid"
)

// KeyManager manages Ed25519 signing keys with rotation support.
// SECURITY: All key operations are protected by a mutex to prevent race conditions.
// Only one key is active for signing at any time, but multiple keys may be valid
// for verification (to support tokens signed before rotation).
type KeyManager struct {
	mu   sync.RWMutex
	keys map[string]*domain.SigningKey // keyed by Key ID (kid)
}

// NewKeyManager creates a new KeyManager and generates the initial active signing key.
func NewKeyManager() (*KeyManager, error) {
	km := &KeyManager{
		keys: make(map[string]*domain.SigningKey),
	}
	// Generate the initial signing key
	if _, err := km.GenerateKey(); err != nil {
		return nil, fmt.Errorf("failed to generate initial signing key: %w", err)
	}
	return km, nil
}

// GenerateKey creates a new Ed25519 key pair and sets it as the active signing key.
// All previously active keys are marked inactive and given an expiry.
// SECURITY: Old keys expire only after the maximum token lifetime (15 min for access tokens),
// ensuring all tokens signed with the old key can still be verified until they naturally expire.
func (km *KeyManager) GenerateKey() (*domain.SigningKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ed25519 key generation failed: %w", err)
	}

	kid := generateKeyID()

	km.mu.Lock()
	defer km.mu.Unlock()

	// Mark all existing keys as inactive and set expiry.
	// SECURITY: Expiry is set to 15 minutes from now — matching access token TTL.
	// This ensures tokens signed with the old key can still be verified until they expire.
	expiresAt := time.Now().UTC().Add(15 * time.Minute)
	for _, k := range km.keys {
		if k.Active {
			k.Active = false
			k.ExpiresAt = &expiresAt
		}
	}

	newKey := &domain.SigningKey{
		ID:         kid,
		PrivateKey: priv,
		PublicKey:  pub,
		Active:     true,
		CreatedAt:  time.Now().UTC(),
	}

	km.keys[kid] = newKey
	return newKey, nil
}

// GetActiveKey returns the currently active signing key.
func (km *KeyManager) GetActiveKey() (*domain.SigningKey, error) {
	km.mu.RLock()
	defer km.mu.RUnlock()

	for _, k := range km.keys {
		if k.Active {
			return k, nil
		}
	}
	return nil, domain.ErrNoActiveSigningKey
}

// GetKey retrieves a key by its Key ID (kid).
// Used during JWT verification to find the correct public key.
func (km *KeyManager) GetKey(kid string) (*domain.SigningKey, error) {
	km.mu.RLock()
	defer km.mu.RUnlock()

	key, exists := km.keys[kid]
	if !exists {
		return nil, fmt.Errorf("key not found: %s", kid)
	}
	return key, nil
}

// GetAllValidKeys returns all keys that are still valid for token verification.
// This is used by the JWKS endpoint to expose all public keys.
func (km *KeyManager) GetAllValidKeys() []*domain.SigningKey {
	km.mu.RLock()
	defer km.mu.RUnlock()

	var valid []*domain.SigningKey
	for _, k := range km.keys {
		if k.IsValid() {
			valid = append(valid, k)
		}
	}
	return valid
}

// CleanupExpiredKeys removes keys that have expired beyond their grace period.
// SECURITY: Only removes keys after enough time has passed that no valid tokens
// could still reference them.
func (km *KeyManager) CleanupExpiredKeys() int {
	km.mu.Lock()
	defer km.mu.Unlock()

	removed := 0
	for kid, k := range km.keys {
		if !k.IsValid() {
			delete(km.keys, kid)
			removed++
		}
	}
	return removed
}

// generateKeyID creates a URL-safe, unique key identifier.
func generateKeyID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// Fallback to UUID if crypto/rand fails (extremely unlikely)
		return uuid.New().String()
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
