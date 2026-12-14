package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"ssh-gate/broker/internal/config"
	"ssh-gate/broker/internal/crypto"
	"ssh-gate/broker/internal/notify"
	"ssh-gate/broker/internal/setup"
	"ssh-gate/broker/internal/store"
)

//go:embed admin_ui.html
var adminUIHTML []byte

type Server struct {
	cfg      *config.Config
	store    *store.Store
	notifier notify.Notifier
	upgrader websocket.Upgrader

	wsMu      sync.RWMutex
	wsClients map[*wsClient]struct{}
}

type wsClient struct {
	conn *websocket.Conn
	send chan []byte
}

type wsEnvelope struct {
	Type        string               `json:"type"`
	Request     *store.AccessRequest `json:"request,omitempty"`
	Requests    []store.AccessRequest `json:"requests,omitempty"`
	RequestID   string               `json:"request_id,omitempty"`
	Certificate string               `json:"certificate,omitempty"`
	Message     string               `json:"message,omitempty"`
}

func NewServer(cfg *config.Config, st *store.Store, n notify.Notifier) *Server {
	return &Server{
		cfg:       cfg,
		store:     st,
		notifier:  n,
		wsClients: make(map[*wsClient]struct{}),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			CheckOrigin:     func(r *http.Request) bool { return true },
		},
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.requireAnyToken([]string{s.cfg.LLMToken, s.cfg.ApproverToken, s.cfg.AdminToken}, s.handleHealthz))

	// LLM routes
	mux.HandleFunc("POST /api/v1/requests", s.requireToken(s.cfg.LLMToken, s.handleCreateRequest))
	mux.HandleFunc("GET /api/v1/requests/{id}", s.requireToken(s.cfg.LLMToken, s.handleGetRequest))
	mux.HandleFunc("GET /api/v1/targets", s.requireToken(s.cfg.LLMToken, s.handleListTargets))
	mux.HandleFunc("GET /api/v1/downloads/{name}", s.requireToken(s.cfg.LLMToken, s.handleDownloadBinary))

	// Approver routes (Android / Mac App)
	mux.HandleFunc("GET /api/v1/ws", s.requireToken(s.cfg.ApproverToken, s.handleWebSocket))
	mux.HandleFunc("GET /api/v1/requests/pending", s.requireToken(s.cfg.ApproverToken, s.handleListPending))
	mux.HandleFunc("POST /api/v1/requests/{id}/approve", s.requireToken(s.cfg.ApproverToken, s.handleApproveRequest))
	mux.HandleFunc("POST /api/v1/requests/{id}/reject", s.requireToken(s.cfg.ApproverToken, s.handleRejectRequest))
	mux.HandleFunc("POST /api/v1/cas", s.requireToken(s.cfg.ApproverToken, s.handleRegisterCA))
	mux.HandleFunc("GET /api/v1/cas", s.requireToken(s.cfg.ApproverToken, s.handleListCAs))
	mux.HandleFunc("POST /api/v1/devices/fcm", s.requireToken(s.cfg.ApproverToken, s.handleRegisterFCMToken))

	// Admin routes
	mux.HandleFunc("POST /api/v1/targets/setup", s.requireToken(s.cfg.AdminToken, s.handleSetupTarget))
	mux.HandleFunc("GET /api/v1/targets/{server_id}/bootstrap.sh", s.requireToken(s.cfg.AdminToken, s.handleBootstrapScript))
	mux.HandleFunc("DELETE /api/v1/targets/{server_id}", s.requireToken(s.cfg.AdminToken, s.handleDeleteTarget))
	mux.HandleFunc("DELETE /api/v1/cas/{id}", s.requireToken(s.cfg.AdminToken, s.handleDeleteCA))

	// Public/Tunnel listener (:8080) serves LLM & Approver APIs only.
	return mux
}

// AdminHandler returns an HTTP handler intended strictly for internal LAN/Tailscale access.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleAdminUI)
	mux.HandleFunc("GET /api/v1/admin/overview", s.requireToken(s.cfg.AdminToken, s.handleAdminOverview))
	mux.HandleFunc("POST /api/v1/targets/setup", s.requireToken(s.cfg.AdminToken, s.handleSetupTarget))
	mux.HandleFunc("POST /api/v1/targets/sync-cas", s.requireToken(s.cfg.AdminToken, s.handleSyncCAs))
	mux.HandleFunc("GET /api/v1/targets/{server_id}/bootstrap.sh", s.requireToken(s.cfg.AdminToken, s.handleBootstrapScript))
	mux.HandleFunc("DELETE /api/v1/targets/{server_id}", s.requireToken(s.cfg.AdminToken, s.handleDeleteTarget))
	mux.HandleFunc("DELETE /api/v1/cas/{id}", s.requireToken(s.cfg.AdminToken, s.handleDeleteCA))
	return mux
}

func (s *Server) handleAdminUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(adminUIHTML)
}

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"cas":       s.store.ListCAs(),
		"targets":   s.store.ListTargets(),
		"llm_token": s.cfg.LLMToken,
	})
}

var allowedDownloads = map[string]bool{
	"sshgate-mcp-linux-amd64":  true,
	"sshgate-mcp-linux-arm64":  true,
	"sshgate-mcp-darwin-amd64": true,
	"sshgate-mcp-darwin-arm64": true,
}

func (s *Server) handleDownloadBinary(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !allowedDownloads[name] {
		writeError(w, http.StatusNotFound, "binary not found")
		return
	}
	fullPath := filepath.Join("/downloads", name)
	if _, err := os.Stat(fullPath); err != nil {
		writeError(w, http.StatusNotFound, "binary not available")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\"sshgate-mcp\"")
	http.ServeFile(w, r, fullPath)
}

func (s *Server) handleSyncCAs(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ServerIDs     []string `json:"server_ids"`
		SudoPassword  string   `json:"sudo_password"`
		UsePrivileged bool     `json:"use_privileged"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	cas := s.store.ListCAs()
	if len(cas) == 0 {
		writeError(w, http.StatusPreconditionFailed, "no CA public keys registered")
		return
	}
	caPubs := make([]string, 0, len(cas))
	for _, ca := range cas {
		caPubs = append(caPubs, ca.PublicKey)
	}

	var targets []store.TargetEntry
	if len(body.ServerIDs) == 0 {
		targets = s.store.ListTargets()
	} else {
		for _, id := range body.ServerIDs {
			t, ok := s.store.GetTarget(strings.TrimSpace(id))
			if !ok {
				writeError(w, http.StatusNotFound, "unknown server_id: "+id)
				return
			}
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		writeError(w, http.StatusPreconditionFailed, "no target servers registered")
		return
	}

	type syncResult struct {
		ServerID  string `json:"server_id"`
		RequestID string `json:"request_id,omitempty"`
		Status    string `json:"status"`
		Output    string `json:"output,omitempty"`
		Error     string `json:"error,omitempty"`
	}

	results := make([]syncResult, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, t store.TargetEntry) {
			defer wg.Done()
			res := syncResult{ServerID: t.ServerID}

			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				res.Status = "error"
				res.Error = err.Error()
				results[idx] = res
				return
			}
			sshPub, err := ssh.NewPublicKey(pub)
			if err != nil {
				res.Status = "error"
				res.Error = err.Error()
				results[idx] = res
				return
			}
			pubAuthorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
			_, fp, err := crypto.ValidatePublicKey(pubAuthorized)
			if err != nil {
				res.Status = "error"
				res.Error = err.Error()
				results[idx] = res
				return
			}

			usePriv := body.UsePrivileged || (body.SudoPassword == "" && t.TargetLinuxUser != "root")
			accessReq, err := s.store.CreateRequest(
				t,
				pubAuthorized,
				fp,
				"Sync registered CA keys to /etc/ssh/sshgate_user_ca.pub",
				180,
				usePriv,
				s.cfg.RequestTimeout,
			)
			if err != nil {
				res.Status = "error"
				res.Error = err.Error()
				results[idx] = res
				return
			}
			res.RequestID = accessReq.ID

			s.broadcastWS(wsEnvelope{Type: "new_request", Request: &accessReq})
			go func(ar store.AccessRequest) {
				nCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				if err := s.notifier.NotifyRequest(nCtx, ar); err != nil {
					log.Printf("notify error for %s: %v", ar.ID, err)
				}
			}(accessReq)

			ch, cancelWait := s.store.SubscribeRequest(accessReq.ID)
			defer cancelWait()

			waitTimer := time.NewTimer(s.cfg.RequestTimeout + 5*time.Second)
			defer waitTimer.Stop()

			var finalReq store.AccessRequest
			select {
			case finalReq = <-ch:
			case <-waitTimer.C:
				res.Status = "expired"
				res.Error = "approval timed out"
				results[idx] = res
				return
			case <-r.Context().Done():
				res.Status = "error"
				res.Error = "request cancelled"
				results[idx] = res
				return
			}

			if finalReq.Status != store.StatusApproved || finalReq.Certificate == "" {
				res.Status = string(finalReq.Status)
				res.Error = "request was " + string(finalReq.Status)
				results[idx] = res
				return
			}

			execCtx, execCancel := context.WithTimeout(r.Context(), 30*time.Second)
			defer execCancel()
			out, err := setup.ExecuteCertCASync(
				execCtx,
				t.Host,
				t.Port,
				finalReq.TargetLinuxUser,
				t.TargetLinuxUser,
				t.Principal,
				priv,
				finalReq.Certificate,
				body.SudoPassword,
				caPubs,
			)
			if err != nil {
				res.Status = "error"
				res.Error = err.Error()
				results[idx] = res
				return
			}
			res.Status = "ok"
			res.Output = out
			results[idx] = res
		}(i, target)
	}
	wg.Wait()

	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

// BroadcastExpired notifies connected approver WebSockets when a request expires.
func (s *Server) BroadcastExpired(req store.AccessRequest) {
	s.broadcastWS(wsEnvelope{
		Type:    "request_updated",
		Request: &req,
	})
}

func (s *Server) requireToken(expected string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAnyToken([]string{expected}, next)
}

func (s *Server) requireAnyToken(expected []string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		token := ""
		if strings.HasPrefix(auth, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		} else if q := r.URL.Query().Get("token"); q != "" {
			token = q
		}
		if len(token) == 0 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		authorized := false
		for _, exp := range expected {
			if exp != "" && subtle.ConstantTimeCompare([]byte(token), []byte(exp)) == 1 {
				authorized = true
			}
		}
		if !authorized {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleCreateRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ServerID   string `json:"server_id"`
		PublicKey  string `json:"public_key"`
		Reason     string `json:"reason"`
		TTLSeconds int    `json:"ttl_seconds"`
		Privileged bool   `json:"privileged"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	target, ok := s.store.GetTarget(strings.TrimSpace(body.ServerID))
	if !ok {
		writeError(w, http.StatusNotFound, "unknown target server_id")
		return
	}
	_, fp, err := crypto.ValidatePublicKey(body.PublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		writeError(w, http.StatusBadRequest, "reason is required")
		return
	}
	if len(reason) > 256 {
		reason = reason[:256]
	}

	ttl := body.TTLSeconds
	if body.Privileged {
		if ttl <= 0 {
			ttl = 120
		}
		privMax := 300
		if cfgMax := int(s.cfg.MaxTTL.Seconds()); cfgMax < privMax {
			privMax = cfgMax
		}
		if ttl > privMax {
			ttl = privMax
		}
	} else {
		if ttl <= 0 {
			ttl = int(s.cfg.DefaultTTL.Seconds())
		}
		if maxTTL := int(s.cfg.MaxTTL.Seconds()); ttl > maxTTL {
			ttl = maxTTL
		}
	}

	req, err := s.store.CreateRequest(target, strings.TrimSpace(body.PublicKey), fp, reason, ttl, body.Privileged, s.cfg.RequestTimeout)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create request")
		return
	}

	s.broadcastWS(wsEnvelope{
		Type:    "new_request",
		Request: &req,
	})

	go func(ar store.AccessRequest) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := s.notifier.NotifyRequest(ctx, ar); err != nil {
			log.Printf("notify error for %s: %v", ar.ID, err)
		}
	}(req)

	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleGetRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	req, ok := s.store.GetRequest(id)
	if !ok {
		writeError(w, http.StatusNotFound, "request not found")
		return
	}
	if req.Status != store.StatusPending {
		writeJSON(w, http.StatusOK, req)
		return
	}

	waitSec := 0
	if wStr := r.URL.Query().Get("wait"); wStr != "" {
		if parsed, err := strconv.Atoi(wStr); err == nil && parsed > 0 {
			if parsed > 60 {
				parsed = 60
			}
			waitSec = parsed
		}
	}
	if waitSec == 0 {
		writeJSON(w, http.StatusOK, req)
		return
	}

	ch, cancel := s.store.SubscribeRequest(id)
	defer cancel()

	timer := time.NewTimer(time.Duration(waitSec) * time.Second)
	defer timer.Stop()

	select {
	case updated := <-ch:
		writeJSON(w, http.StatusOK, updated)
	case <-timer.C:
		latest, exists := s.store.GetRequest(id)
		if !exists {
			writeError(w, http.StatusNotFound, "request not found")
			return
		}
		writeJSON(w, http.StatusOK, latest)
	case <-r.Context().Done():
		return
	}
}

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"targets": s.store.ListTargets()})
}

func (s *Server) handleListPending(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"requests": s.store.ListPendingRequests()})
}

func (s *Server) handleApproveRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Certificate string `json:"certificate"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	updated, statusCode, err := s.verifyAndApprove(id, body.Certificate)
	if err != nil {
		writeError(w, statusCode, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) verifyAndApprove(id, certStr string) (store.AccessRequest, int, error) {
	req, ok := s.store.GetRequest(id)
	if !ok {
		return store.AccessRequest{}, http.StatusNotFound, errors.New("request not found")
	}
	if req.Status != store.StatusPending {
		return store.AccessRequest{}, http.StatusConflict, errors.New("request is no longer pending")
	}

	cas := s.store.ListCAs()
	caPubs := make([]string, 0, len(cas))
	for _, ca := range cas {
		caPubs = append(caPubs, ca.PublicKey)
	}

	verified, err := crypto.ParseAndVerifyCert(certStr, req.PublicKey, req.Principal, caPubs, s.cfg.MaxTTL)
	if err != nil {
		return store.AccessRequest{}, http.StatusForbidden, err
	}

	updated, err := s.store.ApproveRequest(id, strings.TrimSpace(certStr), verified.CAFingerprint)
	if err != nil {
		return store.AccessRequest{}, http.StatusConflict, err
	}

	s.broadcastWS(wsEnvelope{
		Type:    "request_updated",
		Request: &updated,
	})
	return updated, http.StatusOK, nil
}

func (s *Server) handleRejectRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	updated, statusCode, err := s.reject(id)
	if err != nil {
		writeError(w, statusCode, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) reject(id string) (store.AccessRequest, int, error) {
	updated, err := s.store.RejectRequest(id)
	if err != nil {
		return store.AccessRequest{}, http.StatusConflict, err
	}
	s.broadcastWS(wsEnvelope{
		Type:    "request_updated",
		Request: &updated,
	})
	return updated, http.StatusOK, nil
}

func (s *Server) handleRegisterCA(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Label     string `json:"label"`
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	label := strings.TrimSpace(body.Label)
	if label == "" {
		label = "android-ca"
	}
	_, fp, err := crypto.ValidatePublicKey(body.PublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	entry, err := s.store.RegisterCA(label, strings.TrimSpace(body.PublicKey), fp)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to register CA")
		return
	}
	writeJSON(w, http.StatusCreated, entry)
}

func (s *Server) handleListCAs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"cas": s.store.ListCAs()})
}

func (s *Server) handleRegisterFCMToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
		Label string `json:"label"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	tok := strings.TrimSpace(body.Token)
	if tok == "" {
		writeError(w, http.StatusBadRequest, "token is required")
		return
	}
	label := strings.TrimSpace(body.Label)
	if label == "" {
		label = "android"
	}
	if err := s.store.UpsertDeviceToken(tok, label); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store device token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "registered"})
}

func (s *Server) handleDeleteCA(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteCA(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

func (s *Server) handleSetupTarget(w http.ResponseWriter, r *http.Request) {
	var body setup.SetupRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if body.Port == 0 {
		body.Port = 22
	}
	cas := s.store.ListCAs()
	if len(cas) == 0 {
		writeError(w, http.StatusPreconditionFailed, "no CA public keys registered yet; register Android/Mac CA first")
		return
	}
	caPubs := make([]string, 0, len(cas))
	caFPs := make([]string, 0, len(cas))
	for _, ca := range cas {
		caPubs = append(caPubs, ca.PublicKey)
		caFPs = append(caFPs, ca.Fingerprint)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	res, err := setup.ExecutePushSetup(ctx, body, caPubs, caFPs)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	target := store.TargetEntry{
		ServerID:        body.ServerID,
		Host:            body.Host,
		Port:            body.Port,
		TargetLinuxUser: body.TargetLinuxUser,
		Principal:       res.Principal,
		SetupAt:         time.Now().UTC(),
	}
	if err := s.store.UpsertTarget(target); err != nil {
		writeError(w, http.StatusInternalServerError, "target configured over SSH but failed to save registry")
		return
	}

	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBootstrapScript(w http.ResponseWriter, r *http.Request) {
	serverID := r.PathValue("server_id")
	linuxUser := r.URL.Query().Get("user")
	if linuxUser == "" {
		if t, ok := s.store.GetTarget(serverID); ok {
			linuxUser = t.TargetLinuxUser
		} else {
			linuxUser = "ubuntu"
		}
	}
	cas := s.store.ListCAs()
	if len(cas) == 0 {
		writeError(w, http.StatusPreconditionFailed, "no CA public keys registered")
		return
	}
	caPubs := make([]string, 0, len(cas))
	for _, ca := range cas {
		caPubs = append(caPubs, ca.PublicKey)
	}
	script, err := setup.BuildSetupScript(caPubs, linuxUser, setup.PrincipalForServer(serverID))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(script))
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	serverID := r.PathValue("server_id")
	if err := s.store.DeleteTarget(serverID); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": serverID})
}

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	client := &wsClient{
		conn: conn,
		send: make(chan []byte, 32),
	}
	s.wsMu.Lock()
	s.wsClients[client] = struct{}{}
	s.wsMu.Unlock()

	defer func() {
		s.wsMu.Lock()
		delete(s.wsClients, client)
		s.wsMu.Unlock()
		close(client.send)
		_ = conn.Close()
	}()

	// Send initial snapshot of all pending requests.
	snapshot, _ := json.Marshal(wsEnvelope{
		Type:     "snapshot",
		Requests: s.store.ListPendingRequests(),
	})
	client.send <- snapshot

	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case msg, ok := <-client.send:
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if !ok {
					_ = conn.WriteMessage(websocket.CloseMessage, []byte{})
					return
				}
				if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
					return
				}
			case <-ticker.C:
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
					return
				}
			}
		}
	}()

	conn.SetReadLimit(64 * 1024)
	_ = conn.SetReadDeadline(time.Now().Add(65 * time.Second))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(65 * time.Second))
	})

	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			break
		}
		var msg wsEnvelope
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		switch msg.Type {
		case "approve":
			updated, _, err := s.verifyAndApprove(msg.RequestID, msg.Certificate)
			if err != nil {
				errPayload, _ := json.Marshal(wsEnvelope{Type: "error", RequestID: msg.RequestID, Message: err.Error()})
				select {
				case client.send <- errPayload:
				default:
				}
			} else {
				ackPayload, _ := json.Marshal(wsEnvelope{Type: "ack", RequestID: updated.ID, Request: &updated})
				select {
				case client.send <- ackPayload:
				default:
				}
			}
		case "reject":
			updated, _, err := s.reject(msg.RequestID)
			if err != nil {
				errPayload, _ := json.Marshal(wsEnvelope{Type: "error", RequestID: msg.RequestID, Message: err.Error()})
				select {
				case client.send <- errPayload:
				default:
				}
			} else {
				ackPayload, _ := json.Marshal(wsEnvelope{Type: "ack", RequestID: updated.ID, Request: &updated})
				select {
				case client.send <- ackPayload:
				default:
				}
			}
		}
	}
}

func (s *Server) broadcastWS(env wsEnvelope) {
	payload, err := json.Marshal(env)
	if err != nil {
		return
	}
	s.wsMu.RLock()
	defer s.wsMu.RUnlock()
	for c := range s.wsClients {
		select {
		case c.send <- payload:
		default:
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
