package handler

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/chen/botAuth/internal/domain"
	"github.com/chen/botAuth/internal/service"
)

// AuthHandler handles HTTP requests for authentication endpoints.
type AuthHandler struct {
	authService *service.AuthService
	jwtService  *service.JWTService
}

// NewAuthHandler creates a new AuthHandler.
func NewAuthHandler(authService *service.AuthService, jwtService *service.JWTService) *AuthHandler {
	return &AuthHandler{
		authService: authService,
		jwtService:  jwtService,
	}
}

// RegisterRoutes registers all auth-related HTTP routes.
func (h *AuthHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /register", h.handleRegister)
	mux.HandleFunc("POST /login", h.handleLogin)
	mux.HandleFunc("POST /refresh", h.handleRefresh)
	mux.HandleFunc("GET /.well-known/jwks.json", h.handleJWKS)
	mux.HandleFunc("GET /health", h.handleHealth)
}

// loginRequest represents the JSON body for login.
type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// registerRequest represents the JSON body for registration.
type registerRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// refreshRequest represents the JSON body for token refresh.
type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// errorResponse represents a JSON error response.
type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

// handleRegister handles POST /register
func (h *AuthHandler) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid JSON body")
		return
	}

	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "Username and password are required")
		return
	}

	if len(req.Password) < 8 {
		writeError(w, http.StatusBadRequest, "invalid_request", "Password must be at least 8 characters")
		return
	}

	user, err := h.authService.Register(r.Context(), req.Username, req.Password)
	if err != nil {
		log.Printf("Registration failed for user %s: %v", req.Username, err)
		writeError(w, http.StatusConflict, "user_exists", "Username already taken")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"id":       user.ID,
		"username": user.Username,
		"message":  "User registered successfully",
	})
}

// handleLogin handles POST /login
// Returns an access token + refresh token pair.
func (h *AuthHandler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid JSON body")
		return
	}

	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "Username and password are required")
		return
	}

	// SECURITY: Generic error message to prevent username/password enumeration.
	tokenPair, err := h.authService.Login(r.Context(), req.Username, req.Password)
	if err != nil {
		// Log the actual error server-side for debugging
		log.Printf("Login failed for user %s: %v", req.Username, err)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password")
		return
	}

	writeJSON(w, http.StatusOK, tokenPair)
}

// handleRefresh handles POST /refresh
// Validates the refresh token, rotates it, and returns a new token pair.
//
// SECURITY: This endpoint implements refresh token rotation.
// Each refresh invalidates the old token and issues both a new access token
// and a new refresh token (sliding expiration).
func (h *AuthHandler) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid JSON body")
		return
	}

	if req.RefreshToken == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "Refresh token is required")
		return
	}

	tokenPair, err := h.authService.RefreshTokens(r.Context(), req.RefreshToken)
	if err != nil {
		log.Printf("Refresh failed: %v", err)

		switch err {
		case domain.ErrTokenReuse:
			// SECURITY: Token reuse detected — potential session hijacking.
			// Return 401 and force re-login. All sessions have been revoked.
			writeError(w, http.StatusUnauthorized, "token_reuse", "Refresh token reuse detected. All sessions have been revoked. Please log in again.")
		case domain.ErrTokenExpired:
			// Refresh token expired — user must log in again.
			writeError(w, http.StatusUnauthorized, "token_expired", "Refresh token has expired. Please log in again.")
		case domain.ErrTokenNotFound:
			writeError(w, http.StatusUnauthorized, "invalid_token", "Invalid refresh token.")
		default:
			writeError(w, http.StatusInternalServerError, "server_error", "An internal error occurred.")
		}
		return
	}

	writeJSON(w, http.StatusOK, tokenPair)
}

// handleJWKS handles GET /.well-known/jwks.json
// Returns all currently valid public keys in JWKS format.
// SECURITY: Only public keys are exposed. This endpoint enables
// external services to verify JWTs without sharing the private key.
func (h *AuthHandler) handleJWKS(w http.ResponseWriter, r *http.Request) {
	jwks := h.jwtService.GetJWKS()

	// Set cache headers — JWKS shouldn't be cached for too long
	// because keys can rotate at any time.
	w.Header().Set("Cache-Control", "public, max-age=300") // 5 minutes
	writeJSON(w, http.StatusOK, jwks)
}

// handleHealth handles GET /health
func (h *AuthHandler) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "healthy"})
}

// writeJSON writes a JSON response with the given status code.
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("Failed to write JSON response: %v", err)
	}
}

// writeError writes a JSON error response.
func writeError(w http.ResponseWriter, status int, errCode, message string) {
	writeJSON(w, status, errorResponse{
		Error:   errCode,
		Message: message,
	})
}
