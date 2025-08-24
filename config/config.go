package config

import (
	"os"
)

type Config struct {
	Port        string
	Environment string
	DemoMode    bool
}

func NewConfig() *Config {
	return &Config{
		Port:        getEnv("PORT", "8080"),
		Environment: getEnv("ENVIRONMENT", "demo"),
		DemoMode:    true,
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
