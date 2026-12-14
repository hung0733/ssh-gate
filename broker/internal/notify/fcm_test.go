package notify

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ssh-gate/broker/internal/store"
)

type memTokenSource struct {
	mu     sync.Mutex
	tokens map[string]struct{}
}

func (m *memTokenSource) ListDeviceTokens() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.tokens))
	for t := range m.tokens {
		out = append(out, t)
	}
	return out
}

func (m *memTokenSource) DeleteDeviceToken(token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.tokens, token)
	return nil
}

func TestFCMNotifier_SendAndPruneUnregistered(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})

	var gotBearer string
	var gotRequestID string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"mock-access-tok","expires_in":3600}`))
		case "/v1/projects/test-proj/messages:send":
			gotBearer = r.Header.Get("Authorization")
			var payload struct {
				Message struct {
					Token string            `json:"token"`
					Data  map[string]string `json:"data"`
				} `json:"message"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode fcm body: %v", err)
			}
			gotRequestID = payload.Message.Data["request_id"]
			if payload.Message.Token == "stale-tok" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"projects/test-proj/messages/1"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	saPath := filepath.Join(t.TempDir(), "sa.json")
	saJSON, _ := json.Marshal(map[string]string{
		"project_id":   "test-proj",
		"client_email": "test@test-proj.iam.gserviceaccount.com",
		"private_key":  string(pemBytes),
		"token_uri":    srv.URL + "/token",
	})
	if err := os.WriteFile(saPath, saJSON, 0o600); err != nil {
		t.Fatalf("write sa: %v", err)
	}

	ts := &memTokenSource{
		tokens: map[string]struct{}{
			"valid-tok": {},
			"stale-tok": {},
		},
	}

	notifier, err := NewFCMNotifier(saPath, ts)
	if err != nil {
		t.Fatalf("NewFCMNotifier: %v", err)
	}
	notifier.sendBaseURL = srv.URL

	err = notifier.NotifyRequest(context.Background(), store.AccessRequest{
		ID:         "req_123",
		ServerID:   "prod-1",
		Principal:  "llm@prod-1",
		TTLSeconds: 300,
		Reason:     "check logs",
	})
	if err != nil {
		t.Fatalf("NotifyRequest: %v", err)
	}

	if gotBearer != "Bearer mock-access-tok" {
		t.Fatalf("unexpected bearer: %q", gotBearer)
	}
	if gotRequestID != "req_123" {
		t.Fatalf("unexpected request_id: %q", gotRequestID)
	}
	remaining := ts.ListDeviceTokens()
	if len(remaining) != 1 || remaining[0] != "valid-tok" || strings.Contains(remaining[0], "stale") {
		t.Fatalf("expected stale token pruned, got: %v", remaining)
	}
}
