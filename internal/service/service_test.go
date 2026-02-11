package service

import (
	"testing"
	"time"

	"github.com/chen/botAuth/internal/domain"
	"github.com/google/uuid"
)

func TestKeyManager_GenerateAndRetrieve(t *testing.T) {
	km, err := NewKeyManager()
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}

	// Should have one active key
	activeKey, err := km.GetActiveKey()
	if err != nil {
		t.Fatalf("GetActiveKey failed: %v", err)
	}
	if !activeKey.Active {
		t.Error("Expected key to be active")
	}

	// Should be retrievable by kid
	retrieved, err := km.GetKey(activeKey.ID)
	if err != nil {
		t.Fatalf("GetKey failed: %v", err)
	}
	if retrieved.ID != activeKey.ID {
		t.Error("Retrieved key ID mismatch")
	}
}

func TestKeyManager_Rotation(t *testing.T) {
	km, err := NewKeyManager()
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}

	originalKey, _ := km.GetActiveKey()

	// Rotate key
	newKey, err := km.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey (rotation) failed: %v", err)
	}

	// New key should be active
	if !newKey.Active {
		t.Error("New key should be active")
	}

	// Original key should no longer be active
	oldKey, _ := km.GetKey(originalKey.ID)
	if oldKey.Active {
		t.Error("Original key should be inactive after rotation")
	}
	if oldKey.ExpiresAt == nil {
		t.Error("Original key should have expiry set after rotation")
	}

	// Both keys should be valid (old key hasn't expired yet)
	validKeys := km.GetAllValidKeys()
	if len(validKeys) != 2 {
		t.Errorf("Expected 2 valid keys, got %d", len(validKeys))
	}
}

func TestKeyManager_CleanupExpiredKeys(t *testing.T) {
	km := &KeyManager{
		keys: make(map[string]*domain.SigningKey),
	}

	// Add an already-expired key
	expiredTime := time.Now().UTC().Add(-1 * time.Hour)
	km.keys["expired"] = &domain.SigningKey{
		ID:        "expired",
		Active:    false,
		ExpiresAt: &expiredTime,
		CreatedAt: time.Now().UTC().Add(-2 * time.Hour),
	}

	// Add a valid key
	km.keys["valid"] = &domain.SigningKey{
		ID:        "valid",
		Active:    true,
		CreatedAt: time.Now().UTC(),
	}

	removed := km.CleanupExpiredKeys()
	if removed != 1 {
		t.Errorf("Expected 1 removed key, got %d", removed)
	}

	if _, err := km.GetKey("expired"); err == nil {
		t.Error("Expired key should have been removed")
	}
	if _, err := km.GetKey("valid"); err != nil {
		t.Error("Valid key should still exist")
	}
}

func TestJWTService_GenerateAndVerify(t *testing.T) {
	km, err := NewKeyManager()
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}
	jwtSvc := NewJWTService(km)

	userID := uuid.New()

	// Generate token
	token, err := jwtSvc.GenerateAccessToken(userID)
	if err != nil {
		t.Fatalf("GenerateAccessToken failed: %v", err)
	}
	if token == "" {
		t.Fatal("Token should not be empty")
	}

	// Verify token
	claims, err := jwtSvc.VerifyAccessToken(token)
	if err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}

	if claims.Sub != userID.String() {
		t.Errorf("Expected sub=%s, got %s", userID.String(), claims.Sub)
	}
	if claims.Iss != TokenIssuer {
		t.Errorf("Expected iss=%s, got %s", TokenIssuer, claims.Iss)
	}
	if claims.Exp <= claims.Iat {
		t.Error("Expiration should be after issued-at")
	}
}

func TestJWTService_VerifyAfterRotation(t *testing.T) {
	km, err := NewKeyManager()
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}
	jwtSvc := NewJWTService(km)

	userID := uuid.New()

	// Generate token with original key
	token, err := jwtSvc.GenerateAccessToken(userID)
	if err != nil {
		t.Fatalf("GenerateAccessToken failed: %v", err)
	}

	// Rotate key
	if _, err := km.GenerateKey(); err != nil {
		t.Fatalf("Key rotation failed: %v", err)
	}

	// Token signed with old key should still verify (old key is still valid)
	claims, err := jwtSvc.VerifyAccessToken(token)
	if err != nil {
		t.Fatalf("Token should still verify after rotation: %v", err)
	}
	if claims.Sub != userID.String() {
		t.Errorf("Expected sub=%s, got %s", userID.String(), claims.Sub)
	}
}

func TestJWTService_InvalidToken(t *testing.T) {
	km, err := NewKeyManager()
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}
	jwtSvc := NewJWTService(km)

	// Tampered token
	_, err = jwtSvc.VerifyAccessToken("invalid.token.here")
	if err == nil {
		t.Error("Should reject invalid token")
	}

	// Malformed token
	_, err = jwtSvc.VerifyAccessToken("not-a-jwt")
	if err == nil {
		t.Error("Should reject malformed token")
	}
}

func TestJWKS(t *testing.T) {
	km, err := NewKeyManager()
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}
	jwtSvc := NewJWTService(km)

	jwks := jwtSvc.GetJWKS()
	if len(jwks.Keys) != 1 {
		t.Errorf("Expected 1 JWKS key, got %d", len(jwks.Keys))
	}

	key := jwks.Keys[0]
	if key.Kty != "OKP" {
		t.Errorf("Expected kty=OKP, got %s", key.Kty)
	}
	if key.Crv != "Ed25519" {
		t.Errorf("Expected crv=Ed25519, got %s", key.Crv)
	}
	if key.Alg != "EdDSA" {
		t.Errorf("Expected alg=EdDSA, got %s", key.Alg)
	}
	if key.Use != "sig" {
		t.Errorf("Expected use=sig, got %s", key.Use)
	}
	if key.X == "" {
		t.Error("Public key X should not be empty")
	}

	// After rotation, should have 2 keys
	if _, err := km.GenerateKey(); err != nil {
		t.Fatalf("Key rotation failed: %v", err)
	}

	jwks = jwtSvc.GetJWKS()
	if len(jwks.Keys) != 2 {
		t.Errorf("Expected 2 JWKS keys after rotation, got %d", len(jwks.Keys))
	}
}

func TestSplitToken(t *testing.T) {
	tests := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{"valid", "a.b.c", false},
		{"too few", "a.b", true},
		{"too many", "a.b.c.d", true},
		{"no dots", "abc", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := splitToken(tt.token)
			if (err != nil) != tt.wantErr {
				t.Errorf("splitToken(%q) error = %v, wantErr %v", tt.token, err, tt.wantErr)
			}
		})
	}
}

func TestHashToken(t *testing.T) {
	hash1 := hashToken("test-token-1")
	hash2 := hashToken("test-token-2")
	hash1Again := hashToken("test-token-1")

	if hash1 == hash2 {
		t.Error("Different tokens should produce different hashes")
	}
	if hash1 != hash1Again {
		t.Error("Same token should produce same hash")
	}
	if len(hash1) != 64 {
		t.Errorf("SHA-256 hex hash should be 64 chars, got %d", len(hash1))
	}
}

func TestConstantTimeCompare(t *testing.T) {
	if !ConstantTimeCompare("hello", "hello") {
		t.Error("Same strings should match")
	}
	if ConstantTimeCompare("hello", "world") {
		t.Error("Different strings should not match")
	}
}
