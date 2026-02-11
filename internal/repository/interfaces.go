package repository

import (
	"context"

	"github.com/chen/botAuth/internal/domain"
	"github.com/google/uuid"
)

// UserRepository defines the interface for user persistence operations.
type UserRepository interface {
	// GetByID retrieves a user by their unique ID.
	GetByID(ctx context.Context, id uuid.UUID) (*domain.User, error)
	// GetByUsername retrieves a user by their username.
	GetByUsername(ctx context.Context, username string) (*domain.User, error)
	// Create persists a new user.
	Create(ctx context.Context, user *domain.User) error
}

// RefreshTokenRepository defines the interface for refresh token persistence.
type RefreshTokenRepository interface {
	// Create stores a new refresh token record (hash only, never raw token).
	Create(ctx context.Context, token *domain.RefreshToken) error
	// GetByTokenHash retrieves a refresh token by its SHA-256 hash.
	// SECURITY: Uses constant-time comparison at the application layer.
	GetByTokenHash(ctx context.Context, tokenHash string) (*domain.RefreshToken, error)
	// RevokeByID marks a specific refresh token as revoked.
	RevokeByID(ctx context.Context, id uuid.UUID) error
	// RevokeAllByUserID revokes all refresh tokens for a user.
	// SECURITY: Called when token reuse is detected — potential session hijacking.
	RevokeAllByUserID(ctx context.Context, userID uuid.UUID) error
	// DeleteExpired removes all expired refresh tokens (housekeeping).
	DeleteExpired(ctx context.Context) (int64, error)
}
