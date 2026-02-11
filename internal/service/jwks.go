package service

import (
	"crypto/ed25519"
	"encoding/base64"
	"math/big"
)

// JWKSKey represents a single key in the JWKS response.
// Follows RFC 8037 (CFRG Elliptic Curve Diffie-Hellman and Signatures).
type JWKSKey struct {
	Kty string `json:"kty"` // Key type: "OKP" for Ed25519
	Crv string `json:"crv"` // Curve: "Ed25519"
	X   string `json:"x"`   // Public key (base64url-encoded)
	Kid string `json:"kid"` // Key ID
	Use string `json:"use"` // Key usage: "sig" for signature verification
	Alg string `json:"alg"` // Algorithm: "EdDSA"
}

// JWKSResponse represents the JSON Web Key Set response.
type JWKSResponse struct {
	Keys []JWKSKey `json:"keys"`
}

// GetJWKS returns the JWKS response containing all valid public keys.
// SECURITY: Only public keys are exposed. Private keys never leave the server.
// All currently valid keys are included so that tokens signed with recently
// rotated keys can still be verified by clients.
func (s *JWTService) GetJWKS() JWKSResponse {
	validKeys := s.keyManager.GetAllValidKeys()
	jwksKeys := make([]JWKSKey, 0, len(validKeys))

	for _, key := range validKeys {
		jwksKey := JWKSKey{
			Kty: "OKP",
			Crv: "Ed25519",
			X:   encodeEd25519PublicKey(key.PublicKey),
			Kid: key.ID,
			Use: "sig",
			Alg: "EdDSA",
		}
		jwksKeys = append(jwksKeys, jwksKey)
	}

	return JWKSResponse{Keys: jwksKeys}
}

// encodeEd25519PublicKey encodes an Ed25519 public key as base64url per RFC 8037.
// The public key is the raw 32-byte key, encoded directly.
func encodeEd25519PublicKey(pubKey ed25519.PublicKey) string {
	return base64.RawURLEncoding.EncodeToString(pubKey)
}

// unused but kept for potential RSA JWKS support in the future.
func bigIntToBase64URL(n *big.Int) string {
	return base64.RawURLEncoding.EncodeToString(n.Bytes())
}
