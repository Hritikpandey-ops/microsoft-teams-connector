.PHONY: build run test clean docker help

# Default target
all: build

# Build the application
build:
	@echo "Building application..."
	@go build -ldflags="-w -s" -o bin/teams-monitor .
	@echo "Build complete!"

# Run the application
run:
	@echo "Starting Teams Security Monitor..."
	@echo "Dashboard: http://localhost:8080"
	@PORT=8080 ENVIRONMENT=demo go run main.go

# Run in development mode with live reload 
dev:
	@echo "Starting development mode..."
	@air

# Run tests
test:
	@echo "Running tests..."
	@go test -v ./...

# Build Docker image
docker:
	@echo "Building Docker image..."
	@docker build -t teams-security-monitor:latest .
	@echo "Docker image built!"

# Run with Docker Compose
docker-run:
	@echo "Starting with Docker Compose..."
	@docker-compose up -d
	@echo "Dashboard: http://localhost:8080"

# Stop Docker Compose
docker-stop:
	@echo "Stopping Docker containers..."
	@docker-compose down

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	@rm -rf bin/
	@docker system prune -f
	@echo "Clean complete!"


# Show help
help:
	@echo "Teams Security Monitor - Available Commands:"
	@echo ""
	@echo "  build      - Build the application binary"
	@echo "  run        - Run the application locally"
	@echo "  dev        - Run in development mode with live reload"
	@echo "  test       - Run all tests"
	@echo "  docker     - Build Docker image"
	@echo "  docker-run - Run with Docker Compose"
	@echo "  docker-stop- Stop Docker containers"
	@echo "  clean      - Clean build artifacts"
	@echo "  help       - Show this help message"
	@echo ""
	@echo "Quick start:"
	@echo "  make deps && make run"
