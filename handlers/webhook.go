package handlers

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/Hritikpandey-ops/teams-security-monitor/services"

	"github.com/sirupsen/logrus"
)

type WebhookHandler struct {
	detector *services.Detector
	alerter  *services.Alerter
}

func NewWebhookHandler(detector *services.Detector, alerter *services.Alerter) *WebhookHandler {
	return &WebhookHandler{
		detector: detector,
		alerter:  alerter,
	}
}

func (wh *WebhookHandler) HandleWebhook(w http.ResponseWriter, r *http.Request) {
	logrus.Infof("Webhook notification received from simulated Teams")

	body, err := io.ReadAll(r.Body)
	if err != nil {
		logrus.Errorf("Failed to read webhook body: %v", err)
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	logrus.Infof("Raw webhook body: %s", string(body))

	// Parse the simulated webhook payload
	var payload map[string]interface{}
	if err := json.Unmarshal(body, &payload); err != nil {
		logrus.Errorf("Failed to parse webhook payload: %v", err)
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	pretty, _ := json.MarshalIndent(payload, "", "  ")
	logrus.Infof("Parsed webhook payload:\n%s", string(pretty))

	// Extract message data from payload
	if values, ok := payload["value"].([]interface{}); ok && len(values) > 0 {
		if value, ok := values[0].(map[string]interface{}); ok {
			wh.processWebhookNotification(value)
		}
	}

	w.WriteHeader(http.StatusOK)
	w.Write([]byte("OK"))
}

func (wh *WebhookHandler) processWebhookNotification(notification map[string]interface{}) {
	// Extract resource information
	resource, _ := notification["resource"].(string)
	logrus.Infof("Processing notification for resource: %s", resource)

	if messageData, exists := notification["messageData"]; exists {
		if msgMap, ok := messageData.(map[string]interface{}); ok {
			content, _ := msgMap["content"].(string)
			channel, _ := msgMap["channel"].(string)
			user, _ := msgMap["user"].(string)

			logrus.Infof("messageData extracted → content: %s | channel: %s | user: %s",
				content, channel, user)

			if content != "" {
				// Scan for secrets
				detections := wh.detector.ScanMessage(content, channel, user)

				// Send alerts
				if len(detections) > 0 {
					go wh.alerter.ProcessDetections(detections)
				}
			}
		}
	}
}
