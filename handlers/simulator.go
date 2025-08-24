package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/Hritikpandey-ops/teams-security-monitor/models"
	"github.com/Hritikpandey-ops/teams-security-monitor/services"

	"github.com/sirupsen/logrus"
)

type SimulatorHandler struct {
	mockTeams      *services.MockTeamsService
	webhookHandler *WebhookHandler
	isRunning      bool
	stopChan       chan bool
	mutex          sync.RWMutex
}

func NewSimulatorHandler(mockTeams *services.MockTeamsService, webhookHandler *WebhookHandler) *SimulatorHandler {
	return &SimulatorHandler{
		mockTeams:      mockTeams,
		webhookHandler: webhookHandler,
		stopChan:       make(chan bool),
	}
}

func (sh *SimulatorHandler) SimulateMessage(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Content string `json:"content"`
		Channel string `json:"channel"`
		User    string `json:"user"`
	}

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	// Create mock message
	message := models.MockMessage{
		ID:        fmt.Sprintf("msg_%d", time.Now().Unix()),
		Channel:   request.Channel,
		User:      request.User,
		Content:   request.Content,
		Timestamp: time.Now(),
	}

	// Process the message
	sh.processMessage(message)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Message processed",
	})
}

func (sh *SimulatorHandler) StartDemo(w http.ResponseWriter, r *http.Request) {
	sh.mutex.Lock()
	defer sh.mutex.Unlock()

	if sh.isRunning {
		http.Error(w, "Demo already running", http.StatusConflict)
		return
	}

	sh.isRunning = true
	sh.stopChan = make(chan bool)

	go sh.runDemo()

	logrus.Info("Demo simulation started")

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Demo started",
	})
}

func (sh *SimulatorHandler) StopDemo(w http.ResponseWriter, r *http.Request) {
	sh.mutex.Lock()
	defer sh.mutex.Unlock()

	if !sh.isRunning {
		http.Error(w, "Demo not running", http.StatusConflict)
		return
	}

	sh.isRunning = false
	close(sh.stopChan)

	logrus.Info("Demo simulation stopped")

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Demo stopped",
	})
}

func (sh *SimulatorHandler) StartBackgroundDemo() {
	time.Sleep(10 * time.Second) // Wait for initial setup

	sh.mutex.Lock()
	if sh.isRunning {
		sh.mutex.Unlock()
		return
	}
	sh.isRunning = true
	sh.stopChan = make(chan bool)
	sh.mutex.Unlock()

	logrus.Info("Starting background demo simulation")
	sh.runDemo()
}

func (sh *SimulatorHandler) runDemo() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sh.stopChan:
			return
		case <-ticker.C:
			sh.generateRandomMessage()
		}
	}
}

func (sh *SimulatorHandler) generateRandomMessage() {
	message := sh.mockTeams.GenerateRealisticMessage()

	logrus.Infof("📝 Simulating message from %s in #%s", message.User, message.Channel)

	sh.processMessage(message)
}

func (sh *SimulatorHandler) processMessage(message models.MockMessage) {
	// Create webhook payload
	payload := map[string]interface{}{
		"value": []map[string]interface{}{
			{
				"changeType": "created",
				"resource":   fmt.Sprintf("/teams/demo-team/channels/%s/messages/%s", message.Channel, message.ID),
				"resourceData": map[string]interface{}{
					"@odata.type": "#Microsoft.Graph.ChatMessage",
					"id":          message.ID,
				},
				"clientState": "teams-security-monitor",
				"messageData": map[string]interface{}{
					"content": message.Content,
					"channel": message.Channel,
					"user":    message.User,
				},
			},
		},
	}

	// Convert to JSON
	jsonPayload, _ := json.Marshal(payload)

	req, _ := http.NewRequest("POST", "http://localhost:8080/webhook", bytes.NewBuffer(jsonPayload))
	req.Header.Set("Content-Type", "application/json")

	sh.simulateWebhookCall(jsonPayload)
}

func (sh *SimulatorHandler) simulateWebhookCall(payload []byte) {
	// Create a mock HTTP request
	req, _ := http.NewRequest("POST", "/webhook", bytes.NewBuffer(payload))
	req.Header.Set("Content-Type", "application/json")

	// Create a mock response writer
	rw := &mockResponseWriter{}

	// Call the webhook handler
	sh.webhookHandler.HandleWebhook(rw, req)
}

type mockResponseWriter struct {
	statusCode int
	body       []byte
}

func (m *mockResponseWriter) Header() http.Header {
	return make(http.Header)
}

func (m *mockResponseWriter) Write(data []byte) (int, error) {
	m.body = data
	return len(data), nil
}

func (m *mockResponseWriter) WriteHeader(statusCode int) {
	m.statusCode = statusCode
}
