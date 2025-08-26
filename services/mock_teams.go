package services

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"time"

	"github.com/Hritikpandey-ops/teams-security-monitor/models"
)

type MockTeamsService struct {
	users    []models.MockUser
	channels []string
}

func NewMockTeamsService() *MockTeamsService {
	return &MockTeamsService{
		users: []models.MockUser{
			{ID: "u1", Name: "Alice Johnson", Department: "Engineering", Role: "Senior Developer"},
			{ID: "u2", Name: "Bob Smith", Department: "DevOps", Role: "Platform Engineer"},
			{ID: "u3", Name: "Carol Davis", Department: "Engineering", Role: "Frontend Developer"},
			{ID: "u4", Name: "David Wilson", Department: "Security", Role: "Security Analyst"},
			{ID: "u5", Name: "Eva Brown", Department: "Engineering", Role: "Backend Developer"},
			{ID: "u6", Name: "Frank Miller", Department: "DevOps", Role: "Infrastructure Engineer"},
		},
		channels: []string{
			"general",
			"engineering",
			"devops-alerts",
			"random",
			"development",
			"security-team",
		},
	}
}

func (mts *MockTeamsService) GenerateRealisticMessage() models.MockMessage {
	user := mts.users[rand.Intn(len(mts.users))]
	channel := mts.channels[rand.Intn(len(mts.channels))]

	messageTypes := []func() string{
		mts.generateNormalMessage,
		mts.generateCodeShareMessage,
		mts.generateConfigMessage,
		mts.generateSecretLeakMessage,
		mts.generateSecretLeakMessage,
		mts.generateAPIDiscussionMessage,
	}

	content := messageTypes[rand.Intn(len(messageTypes))]()

	return models.MockMessage{
		ID:        generateRandomID(),
		Channel:   channel,
		User:      user.Name,
		Content:   content,
		Timestamp: time.Now(),
	}
}

func (mts *MockTeamsService) generateNormalMessage() string {
	messages := []string{
		"Good morning team! How's everyone doing today?",
		"The deployment went smoothly yesterday. Great work everyone!",
		"Can someone review my PR when you get a chance?",
		"Meeting at 2 PM today to discuss the new feature.",
		"I'll be working on the authentication module this week.",
		"The server performance looks good after the optimizations.",
		"Remember to update your local environment with the latest changes.",
	}
	return messages[rand.Intn(len(messages))]
}

func (mts *MockTeamsService) generateCodeShareMessage() string {
	codeSnippets := []string{
		"Here's the SQL query I was working on:\nSELECT * FROM users WHERE active = 1;",
		"Quick bash script for deployment:\n#!/bin/bash\necho 'Deploying application...'",
		"Python function for data processing:\ndef process_data(data):\n    return data.strip().lower()",
		"CSS fix for the button styling:\n.btn-primary { background-color: #007bff; }",
	}
	return codeSnippets[rand.Intn(len(codeSnippets))]
}

func (mts *MockTeamsService) generateConfigMessage() string {
	configs := []string{
		"Updated the nginx config:\nserver {\n  listen 80;\n  server_name example.com;\n}",
		"Docker compose configuration:\nversion: '3.8'\nservices:\n  web:\n    image: nginx",
		"Environment variables for staging:\nNODE_ENV=staging\nPORT=3000",
	}
	return configs[rand.Intn(len(configs))]
}

func (mts *MockTeamsService) generateSecretLeakMessage() string {
	// Replaced all secrets with safe placeholders
	secrets := []string{
		"I'm having trouble with AWS. My access key is PLACEHOLDER_AWS_KEY",
		"The API key for the service is PLACEHOLDER_API_KEY",
		"GitHub token: PLACEHOLDER_GITHUB_TOKEN",
		"Database connection: PLACEHOLDER_DB_URL",
		"Slack webhook: PLACEHOLDER_SLACK_TOKEN",
		"JWT token for testing: PLACEHOLDER_JWT_TOKEN",
		"Google API key: PLACEHOLDER_GOOGLE_API_KEY",
		"Stripe key: PLACEHOLDER_STRIPE_KEY",
		"Docker registry token: PLACEHOLDER_DOCKER_TOKEN",
		"Private key: PLACEHOLDER_PRIVATE_KEY",
	}
	return secrets[rand.Intn(len(secrets))]
}

func (mts *MockTeamsService) generateAPIDiscussionMessage() string {
	discussions := []string{
		"The REST API endpoint is working fine. Response time under 200ms.",
		"We should implement rate limiting for the public API.",
		"GraphQL schema has been updated with the new user fields.",
		"Webhook integration is complete. Testing with staging environment.",
		"OAuth flow needs some adjustments for the mobile app.",
	}
	return discussions[rand.Intn(len(discussions))]
}

func generateRandomID() string {
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8)
	for i := range b {
		b[i] = charset[rand.Intn(len(charset))]
	}
	return string(b)
}

func (mts *MockTeamsService) GetMockData() ([]models.MockUser, []string) {
	return mts.users, mts.channels
}

func (mts *MockTeamsService) SimulateWebhookPayload(message models.MockMessage) []byte {
	payload := map[string]interface{}{
		"value": []map[string]interface{}{
			{
				"changeType": "created",
				"resource":   fmt.Sprintf("/teams/mock-team/channels/%s/messages/%s", message.Channel, message.ID),
				"resourceData": map[string]interface{}{
					"@odata.type": "#Microsoft.Graph.ChatMessage",
					"id":          message.ID,
				},
				"clientState": "teams-security-monitor",
			},
		},
	}

	data, _ := json.Marshal(payload)
	return data
}
