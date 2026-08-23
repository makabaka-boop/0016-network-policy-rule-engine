package config

import (
	"fmt"
	"os"
)

// Config holds all runtime configuration resolved from environment variables.
type Config struct {
	Port        string
	DatabaseURL string
	EnableCORS  bool
}

// Load reads configuration from environment variables, applying sensible
// defaults for the network policy rule engine service.
func Load() (*Config, error) {
	cfg := &Config{
		Port:        getEnv("PORT", "8080"),
		DatabaseURL: getEnv("DATABASE_URL", ""),
		EnableCORS:  getEnv("ENABLE_CORS", "false") == "true",
	}
	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("DATABASE_URL is required")
	}
	return cfg, nil
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}
