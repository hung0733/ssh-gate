package config

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime configuration for the SSH Gate broker.
type Config struct {
	ListenAddr        string
	AdminListenAddr   string
	DataDir           string
	LLMToken          string
	ApproverToken     string
	AdminToken        string
	DefaultTTL        time.Duration
	MaxTTL            time.Duration
	RequestTimeout    time.Duration
	NotifyType        string
	NtfyURL           string
	NtfyTopic         string
	NtfyToken         string
	TelegramBotToken  string
	TelegramChatID    string
	WebhookURL            string
	FCMServiceAccountFile string
	AppDeepLinkBase       string
}

// LoadFromEnv loads configuration from environment variables and validates required secrets.
func LoadFromEnv() (*Config, error) {
	cfg := &Config{
		ListenAddr:       getEnv("LISTEN_ADDR", ":8080"),
		AdminListenAddr:  getEnv("ADMIN_LISTEN_ADDR", ":8081"),
		DataDir:          getEnv("DATA_DIR", "/data"),
		LLMToken:         strings.TrimSpace(os.Getenv("LLM_TOKEN")),
		ApproverToken:    strings.TrimSpace(os.Getenv("APPROVER_TOKEN")),
		AdminToken:       strings.TrimSpace(os.Getenv("ADMIN_TOKEN")),
		DefaultTTL:       time.Duration(getEnvInt("DEFAULT_TTL_SECONDS", 300)) * time.Second,
		MaxTTL:           time.Duration(getEnvInt("MAX_TTL_SECONDS", 900)) * time.Second,
		RequestTimeout:   time.Duration(getEnvInt("REQUEST_TIMEOUT_SECONDS", 120)) * time.Second,
		NotifyType:       strings.ToLower(getEnv("NOTIFY_TYPE", "none")),
		NtfyURL:          strings.TrimRight(getEnv("NTFY_URL", "https://ntfy.sh"), "/"),
		NtfyTopic:        strings.TrimSpace(os.Getenv("NTFY_TOPIC")),
		NtfyToken:        strings.TrimSpace(os.Getenv("NTFY_TOKEN")),
		TelegramBotToken: strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN")),
		TelegramChatID:   strings.TrimSpace(os.Getenv("TELEGRAM_CHAT_ID")),
		WebhookURL:            strings.TrimSpace(os.Getenv("WEBHOOK_URL")),
		FCMServiceAccountFile: strings.TrimSpace(os.Getenv("FCM_SERVICE_ACCOUNT_FILE")),
		AppDeepLinkBase:       strings.TrimRight(getEnv("APP_DEEP_LINK_BASE", "sshgate://request"), "/"),
	}

	if cfg.LLMToken == "" {
		return nil, errors.New("LLM_TOKEN must be set")
	}
	if cfg.ApproverToken == "" {
		return nil, errors.New("APPROVER_TOKEN must be set")
	}
	if cfg.AdminToken == "" {
		return nil, errors.New("ADMIN_TOKEN must be set")
	}
	if cfg.DefaultTTL <= 0 || cfg.MaxTTL <= 0 || cfg.DefaultTTL > cfg.MaxTTL {
		return nil, errors.New("invalid DEFAULT_TTL_SECONDS or MAX_TTL_SECONDS")
	}
	if cfg.RequestTimeout <= 0 {
		return nil, errors.New("REQUEST_TIMEOUT_SECONDS must be positive")
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
