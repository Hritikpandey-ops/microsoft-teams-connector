package services

import (
	"fmt"
	"sync"
	"time"

	"github.com/Hritikpandey-ops/teams-security-monitor/models"

	"github.com/sirupsen/logrus"
)

type Alerter struct {
	alertsSent    int
	lastAlert     time.Time
	alertCooldown time.Duration
	mutex         sync.RWMutex
	subscribers   []chan models.SecretDetection
}

func NewAlerter() *Alerter {
	return &Alerter{
		alertCooldown: 5 * time.Second,
		subscribers:   make([]chan models.SecretDetection, 0),
	}
}

func (a *Alerter) Subscribe() chan models.SecretDetection {
	a.mutex.Lock()
	defer a.mutex.Unlock()

	ch := make(chan models.SecretDetection, 100)
	a.subscribers = append(a.subscribers, ch)
	return ch
}

func (a *Alerter) ProcessDetections(detections []models.SecretDetection) {
	if len(detections) == 0 {
		return
	}

	a.mutex.Lock()
	defer a.mutex.Unlock()

	if time.Since(a.lastAlert) < a.alertCooldown {
		logrus.Warnf("⏰ Alert cooldown active, skipping %d detections", len(detections))
		return
	}

	for _, detection := range detections {
		a.sendMockAlert(detection)

		for _, ch := range a.subscribers {
			select {
			case ch <- detection:
			default:
				// Channel is full, skip
			}
		}

		a.alertsSent++
		time.Sleep(500 * time.Millisecond)
	}

	a.lastAlert = time.Now()
}

func (a *Alerter) sendMockAlert(detection models.SecretDetection) {
	alertMessage := fmt.Sprintf(`
 SECURITY ALERT - Secret Detected 

Type: %s
Channel: %s  
User: %s
Time: %s
Masked Value: %s
Severity: %s

This is a simulated alert that would be sent to the security team in a real Teams environment.
    `,
		detection.Type,
		detection.Channel,
		detection.User,
		detection.Timestamp.Format("2006-01-02 15:04:05"),
		detection.MaskedValue,
		detection.Severity,
	)

	logrus.Warnf("Mock Alert Sent: %s secret detected from %s", detection.Type, detection.User)
	logrus.Debugf("Alert content: %s", alertMessage)
}

func (a *Alerter) GetAlertCount() int {
	a.mutex.RLock()
	defer a.mutex.RUnlock()
	return a.alertsSent
}
