package services

import (
	"crypto/md5"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Hritikpandey-ops/teams-security-monitor/models"
	"github.com/sirupsen/logrus"
)

type Detector struct {
	patterns    map[string]*regexp.Regexp
	detections  []models.SecretDetection
	mutex       sync.RWMutex
	subscribers []chan models.SecretDetection
}

func NewDetector() *Detector {
	patterns := map[string]*regexp.Regexp{
		// AWS
		"AWS_ACCESS_KEY": regexp.MustCompile(`(?i)(AKIA[0-9A-Z]{16}|PLACEHOLDER[_-]?AWS[_-]?KEY)`),
		"AWS_SECRET_KEY": regexp.MustCompile(`(?i)([A-Za-z0-9/+=]{40}|PLACEHOLDER[_-]?AWS[_-]?SECRET)`),

		// GitHub
		"GITHUB_TOKEN": regexp.MustCompile(`(?i)(ghp_[0-9a-zA-Z]{36}|PLACEHOLDER[_-]?GITHUB[_-]?TOKEN)`),
		"GITHUB_OAUTH": regexp.MustCompile(`(?i)(gho_[0-9a-zA-Z]{36}|PLACEHOLDER[_-]?GITHUB[_-]?OAUTH)`),

		// Slack / Discord
		"SLACK_TOKEN":   regexp.MustCompile(`(?i)(xox[baprs]-[0-9a-zA-Z]{10,48}|PLACEHOLDER[_-]?SLACK[_-]?TOKEN)`),
		"DISCORD_TOKEN": regexp.MustCompile(`(?i)([MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}|PLACEHOLDER[_-]?DISCORD[_-]?TOKEN)`),

		// JWT
		"JWT_TOKEN": regexp.MustCompile(`(eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*|PLACEHOLDER[_-]?JWT)`),

		// Generic API keys
		"API_KEY": regexp.MustCompile(`(?i)(api[_-]?key\s*[:=]\s*['"]?[0-9a-zA-Z]{32,45}['"]?|PLACEHOLDER[_-]?API[_-]?KEY)`),

		// Private keys
		"PRIVATE_KEY": regexp.MustCompile(`(-----BEGIN [A-Z]+ PRIVATE KEY-----|PLACEHOLDER[_-]?PRIVATE[_-]?KEY)`),

		// Google
		"GOOGLE_API_KEY": regexp.MustCompile(`(AIza[0-9A-Za-z-_]{35}|PLACEHOLDER[_-]?GOOGLE[_-]?API[_-]?KEY)`),

		// Stripe
		"STRIPE_KEY": regexp.MustCompile(`(?i)(sk_live_[0-9a-zA-Z]{24}|PLACEHOLDER[_-]?STRIPE[_-]?KEY)`),

		// Twilio
		"TWILIO_SID": regexp.MustCompile(`(AC[0-9a-fA-F]{32}|PLACEHOLDER[_-]?TWILIO[_-]?SID)`),

		// Mailgun
		"MAILGUN_KEY": regexp.MustCompile(`(key-[0-9a-zA-Z]{32}|PLACEHOLDER[_-]?MAILGUN[_-]?KEY)`),

		// SendGrid
		"SENDGRID_KEY": regexp.MustCompile(`(SG\.[0-9A-Za-z-_]{22}\.[0-9A-Za-z-_]{43}|PLACEHOLDER[_-]?SENDGRID[_-]?KEY)`),

		// Database URLs
		"DATABASE_URL": regexp.MustCompile(`(?i)((mongodb|mysql|postgresql)://[^\s]+|PLACEHOLDER[_-]?(DB|DATABASE)[_-]?URL)`),

		// Docker
		"DOCKER_TOKEN": regexp.MustCompile(`(?i)(dckr_pat_[a-zA-Z0-9_-]{36}|PLACEHOLDER[_-]?DOCKER[_-]?TOKEN)`),
	}

	return &Detector{
		patterns:    patterns,
		detections:  make([]models.SecretDetection, 0),
		subscribers: make([]chan models.SecretDetection, 0),
	}
}

func (d *Detector) Subscribe() chan models.SecretDetection {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	ch := make(chan models.SecretDetection, 100)
	d.subscribers = append(d.subscribers, ch)
	return ch
}

func (d *Detector) notifySubscribers(detection models.SecretDetection) {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	for _, ch := range d.subscribers {
		select {
		case ch <- detection:
		default:
			// Channel is full, skip
		}
	}
}

func (d *Detector) ScanMessage(content, channel, user string) []models.SecretDetection {
	var detections []models.SecretDetection

	// Skip if message is too large
	if len(content) > 5000 {
		logrus.Warnf("Message too large (%d chars), truncating for scan", len(content))
		content = content[:5000]
	}

	for secretType, pattern := range d.patterns {
		matches := pattern.FindAllString(content, -1)

		for _, match := range matches {
			detection := models.SecretDetection{
				ID:          d.generateID(match, channel, user),
				Channel:     channel,
				User:        user,
				Timestamp:   time.Now(),
				Type:        secretType,
				Value:       match,
				MaskedValue: d.maskSecret(match),
				Message:     d.truncateMessage(content, 200),
				Severity:    d.getSeverity(secretType),
			}

			detections = append(detections, detection)
		}
	}

	if len(detections) > 0 {
		d.mutex.Lock()
		d.detections = append(d.detections, detections...)
		d.mutex.Unlock()

		logrus.Warnf("Detected %d secrets in message from %s in %s", len(detections), user, channel)

		// Notify subscribers
		for _, detection := range detections {
			d.notifySubscribers(detection)
		}
	}

	return detections
}

func (d *Detector) maskSecret(secret string) string {
	if len(secret) <= 8 {
		return strings.Repeat("*", len(secret))
	}

	start := secret[:4]
	end := secret[len(secret)-4:]
	middle := strings.Repeat("*", len(secret)-8)

	return start + middle + end
}

func (d *Detector) getSeverity(secretType string) string {
	highRisk := map[string]bool{
		"AWS_ACCESS_KEY": true,
		"AWS_SECRET_KEY": true,
		"PRIVATE_KEY":    true,
		"STRIPE_KEY":     true,
		"DATABASE_URL":   true,
	}

	mediumRisk := map[string]bool{
		"GITHUB_TOKEN":   true,
		"SLACK_TOKEN":    true,
		"API_KEY":        true,
		"GOOGLE_API_KEY": true,
	}

	if highRisk[secretType] {
		return "HIGH"
	} else if mediumRisk[secretType] {
		return "MEDIUM"
	}

	return "LOW"
}

func (d *Detector) truncateMessage(message string, maxLength int) string {
	if len(message) <= maxLength {
		return message
	}
	return message[:maxLength] + "..."
}

func (d *Detector) generateID(secret, channel, user string) string {
	data := fmt.Sprintf("%s:%s:%s:%d", secret, channel, user, time.Now().Unix())
	return fmt.Sprintf("%x", md5.Sum([]byte(data)))[:8]
}

func (d *Detector) GetAllDetections() []models.SecretDetection {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	detections := make([]models.SecretDetection, len(d.detections))
	copy(detections, d.detections)

	return detections
}

func (d *Detector) GetDashboardData() models.DashboardData {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	today := time.Now().Truncate(24 * time.Hour)
	secretsByType := make(map[string]int)
	secretsByChannel := make(map[string]int)
	secretsToday := 0

	for _, detection := range d.detections {
		secretsByType[detection.Type]++
		secretsByChannel[detection.Channel]++

		if detection.Timestamp.After(today) {
			secretsToday++
		}
	}

	// Get 10 most recent detections
	recent := make([]models.SecretDetection, 0)
	start := len(d.detections) - 10
	if start < 0 {
		start = 0
	}

	for i := len(d.detections) - 1; i >= start; i-- {
		recent = append(recent, d.detections[i])
	}

	return models.DashboardData{
		TotalSecrets:     len(d.detections),
		SecretsToday:     secretsToday,
		RecentSecrets:    recent,
		SecretsByType:    secretsByType,
		SecretsByChannel: secretsByChannel,
		AlertsSent:       len(d.detections),
		Status:           "Active",
	}
}
