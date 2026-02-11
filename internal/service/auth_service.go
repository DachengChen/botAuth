package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"time"

	"github.com/chen/botAuth/internal/domain"
	"github.com/chen/botAuth/internal/repository"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const (
	// RefreshTokenTTL defines the refresh token expiration duration.
	RefreshTokenTTL = 30 * 24 * time.Hour // 30 days

	// RefreshTokenBytes is the size of the random refresh token (256 bits = 32 bytes).
	// SECURITY: 256-bit entropy provides sufficient resistance against brute-force attacks.
	RefreshTokenBytes = 32

	// BcryptCost defines the bcrypt cost factor for password hashing.
	// SECURITY: Cost of 12 provides a good balance between security and performance.
	BcryptCost = 12
)

// AuthService implements the core authentication business logic.
type AuthService struct {
	userRepo         repository.UserRepository
	refreshTokenRepo repository.RefreshTokenRepository
	jwtService       *JWTService
}

// NewAuthService creates a new AuthService.
func NewAuthService(
	userRepo repository.UserRepository,
	refreshTokenRepo repository.RefreshTokenRepository,
	jwtService *JWTService,
) *AuthService {
	return &AuthService{
		userRepo:         userRepo,
		refreshTokenRepo: refreshTokenRepo,
		jwtService:       jwtService,
	}
}

// Login authenticates a user and returns a token pair (access + refresh tokens).
// SECURITY: Uses bcrypt for password verification — timing-safe by design.
func (s *AuthService) Login(ctx context.Context, username, password string) (*domain.TokenPair, error) {
	// Look up user by username
	user, err := s.userRepo.GetByUsername(ctx, username)
	if err != nil {
		// SECURITY: Return generic error to prevent username enumeration.
		return nil, domain.ErrInvalidCredentials
	}

	// Verify password using bcrypt
	// SECURITY: bcrypt.CompareHashAndPassword is constant-time.
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		return nil, domain.ErrInvalidCredentials
	}

	return s.generateTokenPair(ctx, user.ID)
}

// RefreshTokens validates a refresh token, rotates it, and issues a new token pair.
//
// SECURITY: This implements refresh token rotation with reuse detection.
// Flow:
//  1. Hash the incoming raw token
//  2. Look up the hash in the database
//  3. If found AND revoked → token reuse detected → revoke ALL user tokens (nuclear option)
//  4. If found AND expired → reject, force re-login
//  5. If valid → revoke the old token, issue a new pair with fresh 30-day expiry
//
// This protects against token theft: if an attacker steals a refresh token and uses it
// after the legitimate user has already refreshed, the reuse is detected and all sessions
// are terminated.
func (s *AuthService) RefreshTokens(ctx context.Context, rawRefreshToken string) (*domain.TokenPair, error) {
	// Hash the incoming token
	tokenHash := hashToken(rawRefreshToken)

	// Look up the token by hash
	storedToken, err := s.refreshTokenRepo.GetByTokenHash(ctx, tokenHash)
	if err != nil {
		return nil, domain.ErrTokenNotFound
	}

	// SECURITY: Check if the token has been revoked (reuse detection).
	// If a revoked token is presented, it means someone is using a token that was
	// already rotated — this is a strong signal of token theft.
	if storedToken.Revoked {
		// Revoke ALL tokens for this user immediately
		if revokeErr := s.refreshTokenRepo.RevokeAllByUserID(ctx, storedToken.UserID); revokeErr != nil {
			log.Printf("SECURITY: failed to revoke all tokens for user %s: %v", storedToken.UserID, revokeErr)
		}
		log.Printf("SECURITY: refresh token reuse detected for user %s — all sessions revoked", storedToken.UserID)
		return nil, domain.ErrTokenReuse
	}

	// Check expiration
	if storedToken.IsExpired() {
		return nil, domain.ErrTokenExpired
	}

	// Revoke the current refresh token (it's been used, rotate it)
	if err := s.refreshTokenRepo.RevokeByID(ctx, storedToken.ID); err != nil {
		return nil, fmt.Errorf("failed to revoke old refresh token: %w", err)
	}

	// Issue a new token pair with fresh expiration (sliding expiration)
	return s.generateTokenPair(ctx, storedToken.UserID)
}

// Register creates a new user with a hashed password.
// SECURITY: Passwords are hashed with bcrypt before storage.
func (s *AuthService) Register(ctx context.Context, username, password string) (*domain.User, error) {
	// Hash password with bcrypt
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	user := &domain.User{
		ID:           uuid.New(),
		Username:     username,
		PasswordHash: string(hashedPassword),
	}

	if err := s.userRepo.Create(ctx, user); err != nil {
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	return user, nil
}

// generateTokenPair creates a new access token and refresh token pair.
func (s *AuthService) generateTokenPair(ctx context.Context, userID uuid.UUID) (*domain.TokenPair, error) {
	// Generate access token (JWT signed with Ed25519)
	accessToken, err := s.jwtService.GenerateAccessToken(userID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	// Generate refresh token (256-bit random)
	rawRefreshToken, err := generateRefreshToken()
	if err != nil {
		return nil, fmt.Errorf("failed to generate refresh token: %w", err)
	}

	// Hash the refresh token before storing
	tokenHash := hashToken(rawRefreshToken)

	// Store hashed refresh token in database
	now := time.Now().UTC()
	refreshToken := &domain.RefreshToken{
		ID:        uuid.New(),
		UserID:    userID,
		TokenHash: tokenHash,
		ExpiresAt: now.Add(RefreshTokenTTL), // Sliding expiration: 30 days from each refresh
		Revoked:   false,
		CreatedAt: now,
	}

	if err := s.refreshTokenRepo.Create(ctx, refreshToken); err != nil {
		return nil, fmt.Errorf("failed to store refresh token: %w", err)
	}

	return &domain.TokenPair{
		AccessToken:  accessToken,
		RefreshToken: rawRefreshToken, // Raw token sent to client; only hash is stored
		TokenType:    "Bearer",
		ExpiresIn:    int(AccessTokenTTL.Seconds()),
	}, nil
}

// generateRefreshToken generates a cryptographically secure random refresh token.
// SECURITY: Uses crypto/rand for 256-bit entropy, encoded as hex for safe transport.
func generateRefreshToken() (string, error) {
	b := make([]byte, RefreshTokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// hashToken computes SHA-256 hash of a token string.
// SECURITY: We store only the hash — if the database is compromised,
// the attacker cannot recover the original token.
func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// ConstantTimeCompare provides constant-time string comparison.
// SECURITY: Prevents timing attacks when comparing token hashes.
// Even though SHA-256 hashes are not secret, constant-time comparison
// is a defense-in-depth measure.
func ConstantTimeCompare(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
