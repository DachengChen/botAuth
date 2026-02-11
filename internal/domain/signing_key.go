package domain

import (
	"crypto/ed25519"
	"time"
)

// SigningKey represents an Ed25519 signing key used for JWT operations.
// SECURITY: Key rotation is supported — only one key is "active" for signing,
// but multiple keys may be valid for verification (via JWKS).
// Old keys are retained until all tokens signed with them have expired.
type SigningKey struct {
	ID         string             `json:"kid"` // Key ID used in JWT "kid" header
	PrivateKey ed25519.PrivateKey `json:"-"`   // Never exposed
	PublicKey  ed25519.PublicKey  `json:"public_key"`
	Active     bool               `json:"active"` // Only one key is active for signing
	CreatedAt  time.Time          `json:"created_at"`
	ExpiresAt  *time.Time         `json:"expires_at,omitempty"` // Set when rotated out
}

// IsValid checks if the key can still be used for token verification.
// A key is valid if it has no expiry set, or if the expiry is in the future.
func (sk *SigningKey) IsValid() bool {
	if sk.ExpiresAt == nil {
		return true
	}
	return time.Now().UTC().Before(*sk.ExpiresAt)
}
