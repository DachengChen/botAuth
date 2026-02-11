package domain

import "github.com/google/uuid"

// User represents a user in the system.
// In a real-world scenario, this would include fields like email, password_hash, etc.
// For this auth service, we keep it minimal — the focus is on token management.
type User struct {
	ID       uuid.UUID `json:"id"`
	Username string    `json:"username"`
	// PasswordHash stores bcrypt-hashed password.
	// SECURITY: Never store plaintext passwords.
	PasswordHash string `json:"-"`
}
