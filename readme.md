# Teams Security Monitor - Offline Demo

A comprehensive, production-ready Microsoft Teams Security Monitor that detects secrets and API keys in messages using Go. This offline demo version showcases all features without requiring Microsoft 365 or Azure dependencies.

## Features

### Core Security Features
-  **Real-time Secret Detection** - Monitors messages for 15+ types of secrets
-  **Instant Alerting** - Automated notifications for security team
-  **Pattern Recognition** - Advanced regex patterns for API keys, tokens, passwords
-  **False Positive Filtering** - Smart detection to avoid test/example secrets
-  **Severity Classification** - HIGH/MEDIUM/LOW risk categorization

### Dashboard & Analytics
-  **Interactive Dashboard** - Real-time statistics and visualizations
-  **Chart Analytics** - Secrets by type, channel, and time analysis
-  **Detection History** - Complete audit trail of all detections
-  **Responsive Design** - Works on desktop, tablet, and mobile
-  **Live Updates** - WebSocket-powered real-time data updates

### Technology Stack
- **Backend**: Go 1.23, Gorilla Mux, WebSockets
- **Frontend**: HTML5, CSS3, JavaScript ES6, Chart.js
- **Containerization**: Docker, Docker Compose
- **Architecture**: Clean separation of concerns, testable code
- **Security**: Input validation, output encoding, secure defaults

##  Quick Start

### Prerequisites
- Go 1.23 or higher
- Docker (optional)
- Modern web browser

### Method 1: Quick Start (Recommended)
# 1. Clone the repository
git clone https://github.com/your-username/teams-security-monitor.git
cd teams-security-monitor

# 2. Install Go dependencies
go mod tidy

# 3. Run the application
go run main.go

# 4. Open dashboard
# Navigate to http://localhost:8080 in your browser

### Method 2: Docker Installation
# 1. Clone the repository
git clone https://github.com/your-username/teams-security-monitor.git
cd teams-security-monitor

# 2. Build and run with Docker Compose
docker-compose up -d

# 3. Verify installation
docker-compose ps
docker-compose logs teams-monitor

# 4. Access dashboard
# Navigate to http://localhost:8080

### Method 3: Production Build
# 1. Build production binary
make build

# 2. Run the binary
./bin/teams-monitor

# Alternative: Cross-platform builds
make build-all  # Builds for Linux, Windows, macOS

### Verification Steps
# 1. Check application health
curl http://localhost:8080/health

# Expected response: HTTP 200 OK

# 2. Test API endpoints
curl http://localhost:8080/api/secrets

# Expected response: JSON with empty secrets data

# 3. Verify dashboard loading
# Open http://localhost:8080 in browser
# Should see dashboard with "Start Demo" button

