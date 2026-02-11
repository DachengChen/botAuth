package service

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/chen/botAuth/internal/domain"
	"github.com/google/uuid"
)

const (
	// AccessTokenTTL defines the access token expiration duration.
	// SECURITY: Short-lived tokens limit the damage window if a token is compromised.
	AccessTokenTTL = 15 * time.Minute

	// TokenIssuer identifies this service as the token issuer.
	TokenIssuer = "botAuth"
)

// JWTService handles JWT creation and verification using Ed25519.
type JWTService struct {
	keyManager *KeyManager
}

// NewJWTService creates a new JWTService.
func NewJWTService(km *KeyManager) *JWTService {
	return &JWTService{keyManager: km}
}

// jwtHeader represents the JWT header.
type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"` // Key ID for key rotation support
}

// jwtClaims represents the JWT claims payload.
type jwtClaims struct {
	Sub string `json:"sub"` // Subject (user ID)
	Exp int64  `json:"exp"` // Expiration time (Unix timestamp)
	Iat int64  `json:"iat"` // Issued at (Unix timestamp)
	Iss string `json:"iss"` // Issuer
}

// GenerateAccessToken creates a signed JWT access token for the given user.
// SECURITY: Uses Ed25519 (EdDSA) — a highly secure, fast signature scheme.
// The "kid" header enables key rotation without invalidating existing tokens.
func (s *JWTService) GenerateAccessToken(userID uuid.UUID) (string, error) {
	activeKey, err := s.keyManager.GetActiveKey()
	if err != nil {
		return "", err
	}

	now := time.Now().UTC()

	header := jwtHeader{
		Alg: "EdDSA",
		Typ: "JWT",
		Kid: activeKey.ID,
	}

	claims := jwtClaims{
		Sub: userID.String(),
		Exp: now.Add(AccessTokenTTL).Unix(),
		Iat: now.Unix(),
		Iss: TokenIssuer,
	}

	// Encode header
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("failed to marshal JWT header: %w", err)
	}
	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)

	// Encode claims
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("failed to marshal JWT claims: %w", err)
	}
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)

	// Create signing input: header.payload
	signingInput := headerB64 + "." + claimsB64

	// Sign with Ed25519 private key
	signature := ed25519.Sign(activeKey.PrivateKey, []byte(signingInput))
	signatureB64 := base64.RawURLEncoding.EncodeToString(signature)

	// Construct final JWT: header.payload.signature
	return signingInput + "." + signatureB64, nil
}

// VerifyAccessToken verifies and parses a JWT access token.
// Returns the claims if valid, or an error explaining why the token is invalid.
// SECURITY: Verifies signature first, then checks expiration.
func (s *JWTService) VerifyAccessToken(tokenString string) (*jwtClaims, error) {
	// Split the token into parts
	parts, err := splitToken(tokenString)
	if err != nil {
		return nil, err
	}

	// Decode header to get the kid
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT header encoding: %w", err)
	}

	var header jwtHeader
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("invalid JWT header: %w", err)
	}

	if header.Alg != "EdDSA" {
		return nil, fmt.Errorf("unsupported algorithm: %s", header.Alg)
	}

	// Look up the signing key by kid
	key, err := s.keyManager.GetKey(header.Kid)
	if err != nil {
		return nil, fmt.Errorf("unknown signing key: %w", err)
	}

	// Verify signature
	// SECURITY: Signature verification happens BEFORE any claims processing
	// to prevent processing of tampered tokens.
	signingInput := parts[0] + "." + parts[1]
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("invalid signature encoding: %w", err)
	}

	if !ed25519.Verify(key.PublicKey, []byte(signingInput), signature) {
		return nil, fmt.Errorf("invalid token signature")
	}

	// Decode and validate claims
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid claims encoding: %w", err)
	}

	var claims jwtClaims
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		return nil, fmt.Errorf("invalid claims: %w", err)
	}

	// Check expiration
	// SECURITY: Tokens that have expired must be rejected. There is no grace period.
	if time.Now().UTC().Unix() > claims.Exp {
		return nil, domain.ErrTokenExpired
	}

	return &claims, nil
}

// splitToken splits a JWT token string into its three parts.
func splitToken(token string) ([3]string, error) {
	var parts [3]string
	partIdx := 0
	start := 0

	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			if partIdx >= 2 {
				return parts, fmt.Errorf("invalid token format: too many parts")
			}
			parts[partIdx] = token[start:i]
			partIdx++
			start = i + 1
		}
	}

	if partIdx != 2 {
		return parts, fmt.Errorf("invalid token format: expected 3 parts, got %d", partIdx+1)
	}
	parts[2] = token[start:]

	return parts, nil
}
