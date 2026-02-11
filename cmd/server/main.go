package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/chen/botAuth/internal/config"
	"github.com/chen/botAuth/internal/database"
	"github.com/chen/botAuth/internal/handler"
	"github.com/chen/botAuth/internal/repository"
	"github.com/chen/botAuth/internal/service"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("Starting botAuth service...")

	// Load configuration
	cfg := config.Load()

	// Connect to PostgreSQL
	db, err := database.Connect(cfg.DatabaseURL())
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer db.Close()

	// Initialize key manager with Ed25519 signing keys
	keyManager, err := service.NewKeyManager()
	if err != nil {
		log.Fatalf("Failed to initialize key manager: %v", err)
	}
	log.Println("Ed25519 key manager initialized")

	// Initialize repositories
	userRepo := repository.NewPostgresUserRepository(db)
	refreshTokenRepo := repository.NewPostgresRefreshTokenRepository(db)

	// Initialize services
	jwtService := service.NewJWTService(keyManager)
	authService := service.NewAuthService(userRepo, refreshTokenRepo, jwtService)

	// Initialize HTTP handler
	authHandler := handler.NewAuthHandler(authService, jwtService)

	// Setup router
	mux := http.NewServeMux()
	authHandler.RegisterRoutes(mux)

	// Apply middleware stack
	var httpHandler http.Handler = mux
	httpHandler = handler.CORSMiddleware(httpHandler)
	httpHandler = handler.SecurityHeadersMiddleware(httpHandler)
	httpHandler = handler.LoggingMiddleware(httpHandler)

	// Configure HTTP server
	server := &http.Server{
		Addr:         ":" + cfg.ServerPort,
		Handler:      httpHandler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// Start server in a goroutine
	go func() {
		log.Printf("Server listening on port %s", cfg.ServerPort)
		log.Println("Endpoints:")
		log.Println("  POST /register              - Register a new user")
		log.Println("  POST /login                 - Login and get tokens")
		log.Println("  POST /refresh               - Refresh access token")
		log.Println("  GET  /.well-known/jwks.json - JWKS public keys")
		log.Println("  GET  /health                - Health check")

		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	// Graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down server...")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Fatalf("Server forced to shutdown: %v", err)
	}

	log.Println("Server stopped gracefully")
}
