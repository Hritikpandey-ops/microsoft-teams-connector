package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Hritikpandey-ops/teams-security-monitor/config"
	"github.com/Hritikpandey-ops/teams-security-monitor/handlers"
	"github.com/Hritikpandey-ops/teams-security-monitor/services"

	"github.com/gorilla/mux"
	"github.com/sirupsen/logrus"
)

func main() {
	// Setup logging
	logrus.SetLevel(logrus.InfoLevel)
	logrus.SetFormatter(&logrus.TextFormatter{
		FullTimestamp: true,
	})

	logrus.Info("Starting Teams Security Monitor (Offline Demo)")

	// Load configuration
	cfg := config.NewConfig()

	// Initialize services
	detector := services.NewDetector()
	mockTeams := services.NewMockTeamsService()
	alerter := services.NewAlerter()

	// Initialize handlers
	webhookHandler := handlers.NewWebhookHandler(detector, alerter)
	dashboardHandler := handlers.NewDashboardHandler(detector)
	simulatorHandler := handlers.NewSimulatorHandler(mockTeams, webhookHandler)

	// Setup routes
	router := mux.NewRouter()

	// API routes
	router.HandleFunc("/webhook", webhookHandler.HandleWebhook).Methods("POST")
	router.HandleFunc("/api/secrets", dashboardHandler.GetSecrets).Methods("GET")
	router.HandleFunc("/api/simulate", simulatorHandler.SimulateMessage).Methods("POST")
	router.HandleFunc("/api/start-demo", simulatorHandler.StartDemo).Methods("POST")
	router.HandleFunc("/api/stop-demo", simulatorHandler.StopDemo).Methods("POST")

	// Dashboard
	router.HandleFunc("/", dashboardHandler.Dashboard).Methods("GET")

	// Health check
	router.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	}).Methods("GET")

	// Static files
	router.PathPrefix("/static/").Handler(http.StripPrefix("/static/", http.FileServer(http.Dir("./static/"))))

	// WebSocket for real-time updates
	router.HandleFunc("/ws", dashboardHandler.HandleWebSocket)

	// Create server
	srv := &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
	}

	// Start background demo if enabled
	go func() {
		time.Sleep(5 * time.Second)
		logrus.Info("Starting background message simulation...")
		simulatorHandler.StartBackgroundDemo()
	}()

	// Start server
	go func() {
		logrus.Infof("Server starting on http://localhost:%s", cfg.Port)
		logrus.Info("Dashboard available at: http://localhost:" + cfg.Port)
		logrus.Info("API endpoints available at: http://localhost:" + cfg.Port + "/api/")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logrus.Fatalf("Server failed to start: %v", err)
		}
	}()

	// Wait for interrupt signal
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	<-c

	// Graceful shutdown
	logrus.Info("Shutting down server...")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		logrus.Fatalf("Server shutdown failed: %v", err)
	}

	logrus.Info("Server stopped gracefully")
}
