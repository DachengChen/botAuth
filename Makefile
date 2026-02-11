GO := /Users/chen/.goenv/versions/1.24.0/bin/go
DB_URL := postgres://docker:docker@localhost:5432/bot_auth?sslmode=disable

.PHONY: build run dev test migrate-up migrate-down migrate-create clean

# Build the server binary
build:
	$(GO) build -o bin/botauth ./cmd/server

# Run the server locally
run: build
	./bin/botauth

# Run with hot-reload (air)
dev:
	/Users/chen/go/1.24.0/bin/air

# Run tests
test:
	$(GO) test -v -race -cover ./...

# Run database migrations up
migrate-up:
	migrate -database "$(DB_URL)" -path migrations up

# Run database migrations down
migrate-down:
	migrate -database "$(DB_URL)" -path migrations down

# Create a new migration
migrate-create:
	@read -p "Enter migration name: " name; \
	migrate create -ext sql -dir migrations -seq $$name

# Clean build artifacts
clean:
	rm -rf bin/ tmp/

# Install dependencies
deps:
	$(GO) mod tidy
	$(GO) mod download

# Lint (requires golangci-lint)
lint:
	golangci-lint run ./...
