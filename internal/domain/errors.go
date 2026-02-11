package domain

import "errors"

var (
	// ErrInvalidCredentials is returned when login credentials are incorrect.
	ErrInvalidCredentials = errors.New("invalid credentials")

	// ErrTokenExpired is returned when a token has expired.
	ErrTokenExpired = errors.New("token has expired")

	// ErrTokenRevoked is returned when a refresh token has been revoked.
	ErrTokenRevoked = errors.New("token has been revoked")

	// ErrTokenReuse is returned when a previously rotated refresh token is reused.
	// SECURITY: This indicates a potential token theft — we revoke all user sessions.
	ErrTokenReuse = errors.New("refresh token reuse detected — session revoked")

	// ErrTokenNotFound is returned when a refresh token is not found in the database.
	ErrTokenNotFound = errors.New("refresh token not found")

	// ErrUserNotFound is returned when a user is not found.
	ErrUserNotFound = errors.New("user not found")

	// ErrNoActiveSigningKey is returned when no active signing key is available.
	ErrNoActiveSigningKey = errors.New("no active signing key available")
)
