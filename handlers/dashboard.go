package handlers

import (
	"encoding/json"
	"html/template" // Ensure you import the 'html/template' package
	"net/http"
	"time"

	"github.com/Hritikpandey-ops/teams-security-monitor/models"
	"github.com/Hritikpandey-ops/teams-security-monitor/services"

	"github.com/gorilla/websocket"
	"github.com/sirupsen/logrus"
)

type DashboardTemplateData struct {
	models.DashboardData
	SecretsByTypeJSON    template.JS
	SecretsByChannelJSON template.JS
}

type DashboardHandler struct {
	detector *services.Detector
	template *template.Template
	upgrader websocket.Upgrader
	clients  map[*websocket.Conn]bool
}

func NewDashboardHandler(detector *services.Detector) *DashboardHandler {
	tmpl, err := template.ParseFiles("templates/dashboard.html")
	if err != nil {
		logrus.Fatalf("Failed to parse dashboard template: %v", err)
	}

	return &DashboardHandler{
		detector: detector,
		template: tmpl,
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
		clients: make(map[*websocket.Conn]bool),
	}
}

func (dh *DashboardHandler) Dashboard(w http.ResponseWriter, r *http.Request) {

	dashboardData := dh.detector.GetDashboardData()

	secretsByTypeBytes, err := json.Marshal(dashboardData.SecretsByType)
	if err != nil || len(dashboardData.SecretsByType) == 0 {
		secretsByTypeBytes = []byte("{}")
	}

	secretsByChannelBytes, err := json.Marshal(dashboardData.SecretsByChannel)
	if err != nil || len(dashboardData.SecretsByChannel) == 0 {
		// Do the same for the other map to ensure robustness.
		secretsByChannelBytes = []byte("{}")
	}

	templateData := DashboardTemplateData{
		DashboardData:        dashboardData,
		SecretsByTypeJSON:    template.JS(secretsByTypeBytes),
		SecretsByChannelJSON: template.JS(secretsByChannelBytes),
	}

	if err := dh.template.Execute(w, templateData); err != nil {
		logrus.Errorf("Failed to execute dashboard template: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
}

func (dh *DashboardHandler) GetSecrets(w http.ResponseWriter, r *http.Request) {
	data := dh.detector.GetDashboardData()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(data); err != nil {
		logrus.Errorf("Failed to encode dashboard data: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
	}
}

func (dh *DashboardHandler) HandleWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, err := dh.upgrader.Upgrade(w, r, nil)
	if err != nil {
		logrus.Errorf("Failed to upgrade websocket: %v", err)
		return
	}

	// Clean up when this function exits
	defer func() {
		delete(dh.clients, conn)
		conn.Close()
	}()

	dh.clients[conn] = true
	logrus.Info("🔌 WebSocket client connected")

	detectionCh := dh.detector.Subscribe()
	data := dh.detector.GetDashboardData()
	dh.sendToClient(conn, "dashboard_update", data)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case detection, ok := <-detectionCh:
			if !ok {
				return
			}
			dh.sendToClient(conn, "new_detection", detection)
			updatedData := dh.detector.GetDashboardData()
			dh.sendToClient(conn, "dashboard_update", updatedData)
		case <-ticker.C:
			data := dh.detector.GetDashboardData()
			dh.sendToClient(conn, "dashboard_update", data)
		}
	}
}

func (dh *DashboardHandler) sendToClient(conn *websocket.Conn, msgType string, data interface{}) {
	message := models.WebSocketMessage{
		Type: msgType,
		Data: data,
	}

	conn.SetWriteDeadline(time.Now().Add(10 * time.Second))

	if err := conn.WriteJSON(message); err != nil {
		logrus.Debugf("Client disconnected, removing from list: %v", err)

		delete(dh.clients, conn)
		conn.Close()
	}
}
