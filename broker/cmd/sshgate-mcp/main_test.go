package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServeMCP_InitializeToolsListAndListTargets(t *testing.T) {
	mockBroker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/targets" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"targets":[{"server_id":"main-service-server","host":"192.168.1.251","port":22,"target_linux_user":"hung0733"}]}`))
	}))
	defer mockBroker.Close()

	cfg := &mcpConfig{
		brokerURL: mockBroker.URL,
		llmToken:  "test-tok",
		client:    mockBroker.Client(),
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sshgate_list_targets","arguments":{}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := serve(strings.NewReader(input), &out, cfg); err != nil {
		t.Fatalf("serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses, got %d: %s", len(lines), out.String())
	}

	var r1, r2, r3 jsonRPCResponse
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil || r1.Error != nil {
		t.Fatalf("initialize failed: %s", lines[0])
	}
	if err := json.Unmarshal([]byte(lines[1]), &r2); err != nil || !strings.Contains(lines[1], "sshgate_exec") {
		t.Fatalf("tools/list failed: %s", lines[1])
	}
	if err := json.Unmarshal([]byte(lines[2]), &r3); err != nil || !strings.Contains(lines[2], "main-service-server") {
		t.Fatalf("tools/call failed: %s", lines[2])
	}
}
