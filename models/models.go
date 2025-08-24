package models

import (
	"time"
)

type SecretDetection struct {
	ID          string    `json:"id"`
	Channel     string    `json:"channel"`
	User        string    `json:"user"`
	Timestamp   time.Time `json:"timestamp"`
	Type        string    `json:"type"`
	Value       string    `json:"value"`
	MaskedValue string    `json:"masked_value"`
	Message     string    `json:"message"`
	Severity    string    `json:"severity"`
}

type DashboardData struct {
	TotalSecrets     int               `json:"total_secrets"`
	SecretsToday     int               `json:"secrets_today"`
	RecentSecrets    []SecretDetection `json:"recent_secrets"`
	SecretsByType    map[string]int    `json:"secrets_by_type"`
	SecretsByChannel map[string]int    `json:"secrets_by_channel"`
	AlertsSent       int               `json:"alerts_sent"`
	Status           string            `json:"status"`
}

type MockMessage struct {
	ID        string    `json:"id"`
	Channel   string    `json:"channel"`
	User      string    `json:"user"`
	Content   string    `json:"content"`
	Timestamp time.Time `json:"timestamp"`
}

type MockUser struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Department string `json:"department"`
	Role       string `json:"role"`
}

type WebSocketMessage struct {
	Type string      `json:"type"`
	Data interface{} `json:"data"`
}
