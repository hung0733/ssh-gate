package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type mcpConfig struct {
	brokerURL string
	llmToken  string
	client    *http.Client
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func main() {
	brokerURL := flag.String("broker", getEnv("SSHGATE_BROKER_URL", "http://192.168.1.251:8480"), "SSH Gate broker base URL")
	token := flag.String("token", os.Getenv("SSHGATE_LLM_TOKEN"), "SSH Gate LLM bearer token")
	envFile := flag.String("env-file", "", "Optional path to .env file containing LLM_TOKEN")
	flag.Parse()

	resolvedToken := strings.TrimSpace(*token)
	if resolvedToken == "" && strings.TrimSpace(*envFile) != "" {
		if t, err := readEnvKey(*envFile, "LLM_TOKEN"); err == nil {
			resolvedToken = t
		} else {
			fmt.Fprintf(os.Stderr, "sshgate-mcp: failed to read %s: %v\n", *envFile, err)
		}
	}
	if resolvedToken == "" {
		fmt.Fprintln(os.Stderr, "sshgate-mcp: --token, SSHGATE_LLM_TOKEN, or --env-file with LLM_TOKEN is required")
		os.Exit(1)
	}

	cfg := &mcpConfig{
		brokerURL: strings.TrimRight(strings.TrimSpace(*brokerURL), "/"),
		llmToken:  resolvedToken,
		client:    &http.Client{Timeout: 70 * time.Second},
	}

	if err := serve(os.Stdin, os.Stdout, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "sshgate-mcp error: %v\n", err)
		os.Exit(1)
	}
}

func serve(in io.Reader, out io.Writer, cfg *mcpConfig) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req jsonRPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(jsonRPCResponse{
				JSONRPC: "2.0",
				Error:   &jsonRPCError{Code: -32700, Message: "parse error"},
			})
			continue
		}

		// Notifications have no ID and expect no response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}

		resp := handleRequest(req, cfg)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func handleRequest(req jsonRPCRequest, cfg *mcpConfig) jsonRPCResponse {
	switch req.Method {
	case "initialize":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "sshgate-mcp",
					"version": "1.0.0",
				},
			},
		}
	case "ping":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": listTools(),
			},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "invalid tools/call params"},
			}
		}
		text, isErr := callTool(params.Name, params.Arguments, cfg)
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": text},
				},
				"isError": isErr,
			},
		}
	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func listTools() []map[string]any {
	return []map[string]any{
		{
			"name":        "sshgate_list_targets",
			"description": "List available target servers registered in SSH Gate.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "sshgate_exec",
			"description": "Request temporary human-approved SSH certificate access to a target server and execute a shell command.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"server_id": map[string]any{
						"type":        "string",
						"description": "Target server_id from sshgate_list_targets.",
					},
					"command": map[string]any{
						"type":        "string",
						"description": "Shell command to execute on the target server.",
					},
					"reason": map[string]any{
						"type":        "string",
						"description": "Clear human-readable reason shown on the approver mobile prompt.",
					},
					"ttl_seconds": map[string]any{
						"type":        "integer",
						"description": "Requested certificate validity in seconds (default 300).",
					},
					"privileged": map[string]any{
						"type":        "boolean",
						"description": "Set true only when root/sudo privilege (llm-root@server) is strictly required; triggers a red warning on the human approver device.",
					},
				},
				"required": []string{"server_id", "command", "reason"},
			},
		},
	}
}

func callTool(name string, rawArgs json.RawMessage, cfg *mcpConfig) (string, bool) {
	switch name {
	case "sshgate_list_targets":
		out, err := doListTargets(cfg)
		if err != nil {
			return err.Error(), true
		}
		return out, false
	case "sshgate_exec":
		var args struct {
			ServerID   string `json:"server_id"`
			Command    string `json:"command"`
			Reason     string `json:"reason"`
			TTLSeconds int    `json:"ttl_seconds"`
			Privileged bool   `json:"privileged"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		out, err := doExec(cfg, args.ServerID, args.Command, args.Reason, args.TTLSeconds, args.Privileged)
		if err != nil {
			return err.Error(), true
		}
		return out, false
	default:
		return fmt.Sprintf("unknown tool: %s", name), true
	}
}

func doListTargets(cfg *mcpConfig) (string, error) {
	req, err := http.NewRequest(http.MethodGet, cfg.brokerURL+"/api/v1/targets", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.llmToken)
	resp, err := cfg.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("broker returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return strings.TrimSpace(string(body)), nil
}

func doExec(cfg *mcpConfig, serverID, command, reason string, ttl int, privileged bool) (string, error) {
	if strings.TrimSpace(serverID) == "" || strings.TrimSpace(command) == "" || strings.TrimSpace(reason) == "" {
		return "", errors.New("server_id, command, and reason are required")
	}
	if ttl <= 0 {
		ttl = 300
	}

	tmpDir, err := os.MkdirTemp("", "sshgate-mcp-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	pubAuthorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	privPEM, err := ssh.MarshalPrivateKey(priv, "sshgate-mcp-ephemeral")
	if err != nil {
		return "", err
	}
	keyPath := filepath.Join(tmpDir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(privPEM), 0o600); err != nil {
		return "", err
	}

	payload, _ := json.Marshal(map[string]any{
		"server_id":   serverID,
		"public_key":  pubAuthorized,
		"reason":      reason,
		"ttl_seconds": ttl,
		"privileged":  privileged,
	})
	httpReq, err := http.NewRequest(http.MethodPost, cfg.brokerURL+"/api/v1/requests", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Authorization", "Bearer "+cfg.llmToken)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := cfg.client.Do(httpReq)
	if err != nil {
		return "", err
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("create request failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}

	var ar struct {
		ID              string `json:"id"`
		Host            string `json:"host"`
		Port            int    `json:"port"`
		TargetLinuxUser string `json:"target_linux_user"`
		Status          string `json:"status"`
		Certificate     string `json:"certificate"`
	}
	if err := json.Unmarshal(bodyBytes, &ar); err != nil {
		return "", err
	}

	for ar.Status == "pending" {
		pollReq, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/v1/requests/%s?wait=30", cfg.brokerURL, ar.ID), nil)
		if err != nil {
			return "", err
		}
		pollReq.Header.Set("Authorization", "Bearer "+cfg.llmToken)
		pollResp, err := cfg.client.Do(pollReq)
		if err != nil {
			return "", err
		}
		pollBytes, _ := io.ReadAll(pollResp.Body)
		pollResp.Body.Close()
		if pollResp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("poll failed (%d): %s", pollResp.StatusCode, strings.TrimSpace(string(pollBytes)))
		}
		if err := json.Unmarshal(pollBytes, &ar); err != nil {
			return "", err
		}
	}

	if ar.Status != "approved" || ar.Certificate == "" {
		return "", fmt.Errorf("access request %s ended with status %q", ar.ID, ar.Status)
	}

	certPath := keyPath + "-cert.pub"
	if err := os.WriteFile(certPath, []byte(ar.Certificate+"\n"), 0o600); err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(ttl)*time.Second)
	defer cancel()

	sshArgs := []string{
		"-i", keyPath,
		"-o", "CertificateFile=" + certPath,
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-p", fmt.Sprintf("%d", ar.Port),
		fmt.Sprintf("%s@%s", ar.TargetLinuxUser, ar.Host),
		command,
	}

	cmd := exec.CommandContext(ctx, "ssh", sshArgs...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()

	exitCode := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			return "", fmt.Errorf("ssh execution error: %w (stderr: %s)", runErr, strings.TrimSpace(errBuf.String()))
		}
	}

	result := map[string]any{
		"request_id": ar.ID,
		"server_id":  serverID,
		"exit_code":  exitCode,
		"stdout":     outBuf.String(),
		"stderr":     errBuf.String(),
	}
	outJSON, _ := json.MarshalIndent(result, "", "  ")
	return string(outJSON), nil
}

func readEnvKey(path, key string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	prefix := key + "="
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, prefix) {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
		return strings.Trim(val, `"'`), nil
	}
	return "", fmt.Errorf("key %s not found in %s", key, path)
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
