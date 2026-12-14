package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"ssh-gate/broker/internal/config"
	"ssh-gate/broker/internal/store"
)

// Notifier dispatches wakeup notifications when a new SSH access request arrives.
type Notifier interface {
	NotifyRequest(ctx context.Context, req store.AccessRequest) error
}

// NewFromConfig builds a Notifier from broker configuration.
func NewFromConfig(cfg *config.Config, tokens DeviceTokenSource) Notifier {
	client := &http.Client{Timeout: 8 * time.Second}
	switch cfg.NotifyType {
	case "fcm":
		if cfg.FCMServiceAccountFile == "" {
			return NoopNotifier{}
		}
		fcm, err := NewFCMNotifier(cfg.FCMServiceAccountFile, tokens)
		if err != nil {
			log.Printf("failed to initialize FCM notifier: %v", err)
			return NoopNotifier{}
		}
		return fcm
	case "ntfy":
		if cfg.NtfyTopic == "" {
			return NoopNotifier{}
		}
		return &NtfyNotifier{
			client:       client,
			url:          fmt.Sprintf("%s/%s", cfg.NtfyURL, cfg.NtfyTopic),
			token:        cfg.NtfyToken,
			deepLinkBase: cfg.AppDeepLinkBase,
		}
	case "telegram":
		if cfg.TelegramBotToken == "" || cfg.TelegramChatID == "" {
			return NoopNotifier{}
		}
		return &TelegramNotifier{
			client:       client,
			botToken:     cfg.TelegramBotToken,
			chatID:       cfg.TelegramChatID,
			deepLinkBase: cfg.AppDeepLinkBase,
		}
	case "webhook":
		if cfg.WebhookURL == "" {
			return NoopNotifier{}
		}
		return &WebhookNotifier{
			client:       client,
			url:          cfg.WebhookURL,
			deepLinkBase: cfg.AppDeepLinkBase,
		}
	default:
		return NoopNotifier{}
	}
}

type NoopNotifier struct{}

func (NoopNotifier) NotifyRequest(context.Context, store.AccessRequest) error {
	return nil
}

type NtfyNotifier struct {
	client       *http.Client
	url          string
	token        string
	deepLinkBase string
}

func (n *NtfyNotifier) NotifyRequest(ctx context.Context, req store.AccessRequest) error {
	prefix := ""
	if req.Privileged {
		prefix = "[ROOT] "
	}
	body := fmt.Sprintf("Target: %s (%s)\nTTL: %ds\nReason: %s",
		req.ServerID, req.Principal, req.TTLSeconds, req.Reason)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, strings.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Title", fmt.Sprintf("%sSSH Approval: %s", prefix, req.ServerID))
	httpReq.Header.Set("Priority", "high")
	httpReq.Header.Set("Tags", "key,lock")
	httpReq.Header.Set("Click", fmt.Sprintf("%s/%s", n.deepLinkBase, req.ID))
	if n.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+n.token)
	}
	resp, err := n.client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy returned status %d", resp.StatusCode)
	}
	return nil
}

type TelegramNotifier struct {
	client       *http.Client
	botToken     string
	chatID       string
	deepLinkBase string
}

func (t *TelegramNotifier) NotifyRequest(ctx context.Context, req store.AccessRequest) error {
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", t.botToken)
	prefix := ""
	if req.Privileged {
		prefix = "[ROOT] "
	}
	text := fmt.Sprintf(
		"%sSSH Access Request\nTarget: %s (%s)\nTTL: %ds\nReason: %s\nOpen App: %s/%s",
		prefix, req.ServerID, req.Principal, req.TTLSeconds, req.Reason, t.deepLinkBase, req.ID,
	)
	payload, err := json.Marshal(map[string]string{
		"chat_id": t.chatID,
		"text":    text,
	})
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := t.client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram returned status %d", resp.StatusCode)
	}
	return nil
}

type WebhookNotifier struct {
	client       *http.Client
	url          string
	deepLinkBase string
}

func (w *WebhookNotifier) NotifyRequest(ctx context.Context, req store.AccessRequest) error {
	payload, err := json.Marshal(map[string]any{
		"event":       "ssh_access_request",
		"request_id":  req.ID,
		"server_id":   req.ServerID,
		"principal":   req.Principal,
		"privileged":  req.Privileged,
		"ttl_seconds": req.TTLSeconds,
		"reason":      req.Reason,
		"deep_link":   fmt.Sprintf("%s/%s", w.deepLinkBase, req.ID),
	})
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := w.client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}
