package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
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

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "request":
		if err := runRequest(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "setup-target":
		if err := runSetupTarget(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  sshgate-client request --server <id> --reason <text> [--ttl 300] [--exec <cmd>]")
	fmt.Fprintln(os.Stderr, "  sshgate-client setup-target --server <id> --host <ip> --ssh-user <user> --target-user <user> [--port 22] [--auth password|private_key] [--tofu]")
}

func runRequest(args []string) error {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	brokerURL := fs.String("broker", getEnv("SSHGATE_BROKER_URL", "http://127.0.0.1:8080"), "Broker base URL")
	token := fs.String("token", os.Getenv("SSHGATE_LLM_TOKEN"), "LLM Bearer token")
	serverID := fs.String("server", "", "Target server_id")
	reason := fs.String("reason", "", "Reason for SSH access")
	ttl := fs.Int("ttl", 300, "Requested TTL in seconds")
	privileged := fs.Bool("privileged", false, "Request privileged root/sudo access (llm-root@server)")
	execCmd := fs.String("exec", "", "Optional command to execute over SSH")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" || *serverID == "" || *reason == "" {
		return fmt.Errorf("--token (or SSHGATE_LLM_TOKEN), --server, and --reason are required")
	}

	// Generate ephemeral Ed25519 keypair in a temporary 0700 directory.
	tmpDir, err := os.MkdirTemp("", "sshgate-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return err
	}
	pubAuthorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	privPEMBlock, err := ssh.MarshalPrivateKey(priv, "sshgate-ephemeral")
	if err != nil {
		return err
	}
	keyPath := filepath.Join(tmpDir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(privPEMBlock), 0o600); err != nil {
		return err
	}

	client := &http.Client{Timeout: 70 * time.Second}
	base := strings.TrimRight(*brokerURL, "/")

	reqPayload, _ := json.Marshal(map[string]any{
		"server_id":   *serverID,
		"public_key":  pubAuthorized,
		"reason":      *reason,
		"ttl_seconds": *ttl,
		"privileged":  *privileged,
	})
	httpReq, err := http.NewRequest(http.MethodPost, base+"/api/v1/requests", bytes.NewReader(reqPayload))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Authorization", "Bearer "+*token)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("create request failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}

	var created struct {
		ID              string `json:"id"`
		Host            string `json:"host"`
		Port            int    `json:"port"`
		TargetLinuxUser string `json:"target_linux_user"`
		Status          string `json:"status"`
		Certificate     string `json:"certificate"`
	}
	if err := json.Unmarshal(bodyBytes, &created); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Request %s submitted for %s@%s:%d. Waiting for approval...\n",
		created.ID, created.TargetLinuxUser, created.Host, created.Port)

	for created.Status == "pending" {
		pollReq, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/v1/requests/%s?wait=30", base, created.ID), nil)
		if err != nil {
			return err
		}
		pollReq.Header.Set("Authorization", "Bearer "+*token)
		pollResp, err := client.Do(pollReq)
		if err != nil {
			return err
		}
		pollBytes, _ := io.ReadAll(pollResp.Body)
		pollResp.Body.Close()
		if pollResp.StatusCode != http.StatusOK {
			return fmt.Errorf("poll failed (%d): %s", pollResp.StatusCode, strings.TrimSpace(string(pollBytes)))
		}
		if err := json.Unmarshal(pollBytes, &created); err != nil {
			return err
		}
	}

	if created.Status != "approved" || created.Certificate == "" {
		return fmt.Errorf("request ended with status %q", created.Status)
	}

	certPath := keyPath + "-cert.pub"
	if err := os.WriteFile(certPath, []byte(created.Certificate+"\n"), 0o600); err != nil {
		return err
	}

	sshArgs := []string{
		"-i", keyPath,
		"-o", "CertificateFile=" + certPath,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-p", fmt.Sprintf("%d", created.Port),
		fmt.Sprintf("%s@%s", created.TargetLinuxUser, created.Host),
	}
	if *execCmd != "" {
		sshArgs = append(sshArgs, *execCmd)
	}

	sshCmd := exec.Command("ssh", sshArgs...)
	sshCmd.Stdin = os.Stdin
	sshCmd.Stdout = os.Stdout
	sshCmd.Stderr = os.Stderr
	return sshCmd.Run()
}

func runSetupTarget(args []string) error {
	fs := flag.NewFlagSet("setup-target", flag.ContinueOnError)
	brokerURL := fs.String("broker", getEnv("SSHGATE_BROKER_URL", "http://127.0.0.1:8080"), "Broker base URL")
	token := fs.String("token", os.Getenv("SSHGATE_ADMIN_TOKEN"), "Admin Bearer token")
	serverID := fs.String("server", "", "Unique server_id")
	host := fs.String("host", "", "Target server IP or hostname")
	port := fs.Int("port", 22, "Target SSH port")
	sshUser := fs.String("ssh-user", "root", "One-time SSH login user")
	targetUser := fs.String("target-user", "ubuntu", "Target Linux user for LLM login")
	authType := fs.String("auth", "password", "One-time auth type: password or private_key")
	keyFile := fs.String("key-file", "", "Path to one-time private key (when auth=private_key)")
	hostFP := fs.String("host-fp", "", "Expected SSH host key SHA256 fingerprint")
	tofu := fs.Bool("tofu", false, "Trust host key on first use")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" || *serverID == "" || *host == "" {
		return fmt.Errorf("--token (or SSHGATE_ADMIN_TOKEN), --server, and --host are required")
	}

	payload := map[string]any{
		"server_id":            *serverID,
		"host":                 *host,
		"port":                 *port,
		"ssh_user":             *sshUser,
		"target_linux_user":    *targetUser,
		"auth_type":            *authType,
		"host_key_fingerprint": *hostFP,
		"trust_on_first_use":   *tofu,
	}

	if *authType == "password" {
		pw := os.Getenv("SSHGATE_SETUP_PASSWORD")
		if pw == "" {
			fmt.Fprint(os.Stderr, "Enter one-time SSH password (read from env SSHGATE_SETUP_PASSWORD or stdin): ")
			var line string
			fmt.Scanln(&line)
			pw = line
		}
		payload["password"] = pw
	} else if *authType == "private_key" {
		if *keyFile == "" {
			return fmt.Errorf("--key-file is required when --auth=private_key")
		}
		raw, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		payload["private_key"] = string(raw)
		if sudoPw := os.Getenv("SSHGATE_SUDO_PASSWORD"); sudoPw != "" {
			payload["sudo_password"] = sudoPw
		}
	}

	data, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(*brokerURL, "/")+"/api/v1/targets/setup", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+*token)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("setup failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(out)))
	}
	fmt.Println(string(out))
	return nil
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
