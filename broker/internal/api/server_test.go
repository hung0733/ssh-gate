package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"ssh-gate/broker/internal/config"
	"ssh-gate/broker/internal/notify"
	"ssh-gate/broker/internal/store"
)

func TestHealthzRequiresToken(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	cfg := &config.Config{
		ListenAddr:     ":0",
		LLMToken:       "llm-secret",
		ApproverToken:  "approver-secret",
		AdminToken:     "admin-secret",
		DefaultTTL:     5 * time.Minute,
		MaxTTL:         15 * time.Minute,
		RequestTimeout: 2 * time.Minute,
		NotifyType:     "none",
	}
	srv := NewServer(cfg, st, notify.NoopNotifier{})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("unauth get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/healthz", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.ApproverToken)
	authResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("auth get: %v", err)
	}
	authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid token, got %d", authResp.StatusCode)
	}
}

func TestAdminHandlerIsolation(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	cfg := &config.Config{
		ListenAddr:     ":0",
		LLMToken:       "llm-secret",
		ApproverToken:  "approver-secret",
		AdminToken:     "admin-secret",
		DefaultTTL:     5 * time.Minute,
		MaxTTL:         15 * time.Minute,
		RequestTimeout: 2 * time.Minute,
		NotifyType:     "none",
	}
	srv := NewServer(cfg, st, notify.NoopNotifier{})

	pubTS := httptest.NewServer(srv.Handler())
	defer pubTS.Close()
	adminTS := httptest.NewServer(srv.AdminHandler())
	defer adminTS.Close()

	// Public handler must NOT serve Admin UI at "/".
	pubResp, err := http.Get(pubTS.URL + "/")
	if err != nil {
		t.Fatalf("pub get /: %v", err)
	}
	pubResp.Body.Close()
	if pubResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on public /, got %d", pubResp.StatusCode)
	}

	// Admin handler serves HTML at "/".
	admResp, err := http.Get(adminTS.URL + "/")
	if err != nil {
		t.Fatalf("admin get /: %v", err)
	}
	admResp.Body.Close()
	if admResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on admin /, got %d", admResp.StatusCode)
	}

	// Admin overview requires ADMIN_TOKEN.
	unauth, err := http.Get(adminTS.URL + "/api/v1/admin/overview")
	if err != nil {
		t.Fatalf("admin overview unauth: %v", err)
	}
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", unauth.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, adminTS.URL+"/api/v1/admin/overview", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.AdminToken)
	authResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("admin overview auth: %v", err)
	}
	authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with ADMIN_TOKEN, got %d", authResp.StatusCode)
	}

	// Sync CAs requires ADMIN_TOKEN and returns 412 when no CAs are registered.
	unauthSync, err := http.Post(adminTS.URL+"/api/v1/targets/sync-cas", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("sync-cas unauth: %v", err)
	}
	unauthSync.Body.Close()
	if unauthSync.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token on sync-cas, got %d", unauthSync.StatusCode)
	}

	syncReq, _ := http.NewRequest(http.MethodPost, adminTS.URL+"/api/v1/targets/sync-cas", strings.NewReader(`{}`))
	syncReq.Header.Set("Authorization", "Bearer "+cfg.AdminToken)
	syncReq.Header.Set("Content-Type", "application/json")
	syncResp, err := http.DefaultClient.Do(syncReq)
	if err != nil {
		t.Fatalf("sync-cas auth: %v", err)
	}
	syncResp.Body.Close()
	if syncResp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 when no CAs registered, got %d", syncResp.StatusCode)
	}
}

func TestEndToEndWebSocketApprovalAndForgeryRejection(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	cfg := &config.Config{
		ListenAddr:     ":0",
		LLMToken:       "llm-secret",
		ApproverToken:  "approver-secret",
		AdminToken:     "admin-secret",
		DefaultTTL:     5 * time.Minute,
		MaxTTL:         15 * time.Minute,
		RequestTimeout: 2 * time.Minute,
		NotifyType:     "none",
	}

	srv := NewServer(cfg, st, notify.NoopNotifier{})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Register Android CA public key.
	caPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caSSH, _ := ssh.NewPublicKey(&caPriv.PublicKey)
	caLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caSSH)))

	regBody, _ := json.Marshal(map[string]string{
		"label":      "pixel-ca",
		"public_key": caLine,
	})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/cas", bytes.NewReader(regBody))
	req.Header.Set("Authorization", "Bearer "+cfg.ApproverToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("register CA failed: %v, status=%v", err, resp.StatusCode)
	}
	resp.Body.Close()

	// 2. Pre-populate a target server in the store.
	if err := st.UpsertTarget(store.TargetEntry{
		ServerID:        "prod-1",
		Host:            "10.0.0.5",
		Port:            22,
		TargetLinuxUser: "ubuntu",
		Principal:       "llm@prod-1",
		SetupAt:         time.Now().UTC(),
	}); err != nil {
		t.Fatalf("upsert target: %v", err)
	}

	// 3. Connect Approver WebSocket.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/ws"
	wsHeader := http.Header{"Authorization": []string{"Bearer " + cfg.ApproverToken}}
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, wsHeader)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer wsConn.Close()

	// Read initial snapshot.
	var snap wsEnvelope
	if err := wsConn.ReadJSON(&snap); err != nil || snap.Type != "snapshot" {
		t.Fatalf("expected snapshot, got %+v, err=%v", snap, err)
	}

	// 4. LLM submits access request.
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edSSH, _ := ssh.NewPublicKey(edPub)
	edLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edSSH)))

	llmBody, _ := json.Marshal(map[string]any{
		"server_id":   "prod-1",
		"public_key":  edLine,
		"reason":      "Inspect nginx error logs",
		"ttl_seconds": 300,
	})
	llmReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/requests", bytes.NewReader(llmBody))
	llmReq.Header.Set("Authorization", "Bearer "+cfg.LLMToken)
	llmResp, err := http.DefaultClient.Do(llmReq)
	if err != nil || llmResp.StatusCode != http.StatusCreated {
		t.Fatalf("create request failed: %v", err)
	}
	var created store.AccessRequest
	_ = json.NewDecoder(llmResp.Body).Decode(&created)
	llmResp.Body.Close()

	// 5. WebSocket receives new_request.
	var push wsEnvelope
	if err := wsConn.ReadJSON(&push); err != nil || push.Type != "new_request" || push.Request.ID != created.ID {
		t.Fatalf("expected new_request for %s, got %+v, err=%v", created.ID, push, err)
	}

	// 6. Attempt forged cert from unregistered CA via REST -> must be rejected (403).
	rogueCA, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forgedCert := buildTestCert(t, rogueCA, edLine, "llm@prod-1")
	forgedBody, _ := json.Marshal(map[string]string{"certificate": forgedCert})
	forgedReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/requests/"+created.ID+"/approve", bytes.NewReader(forgedBody))
	forgedReq.Header.Set("Authorization", "Bearer "+cfg.ApproverToken)
	forgedResp, err := http.DefaultClient.Do(forgedReq)
	if err != nil || forgedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for forged cert, got %d (err=%v)", forgedResp.StatusCode, err)
	}
	forgedResp.Body.Close()

	// 7. Sign valid cert with registered Android CA and approve via WebSocket.
	validCert := buildTestCert(t, caPriv, edLine, push.Request.Principal)
	if err := wsConn.WriteJSON(wsEnvelope{
		Type:        "approve",
		RequestID:   created.ID,
		Certificate: validCert,
	}); err != nil {
		t.Fatalf("ws write approve: %v", err)
	}

	// Expect ack / request_updated.
	var ack wsEnvelope
	if err := wsConn.ReadJSON(&ack); err != nil {
		t.Fatalf("ws read ack: %v", err)
	}

	// 8. LLM polls and receives approved certificate.
	pollReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/requests/"+created.ID, nil)
	pollReq.Header.Set("Authorization", "Bearer "+cfg.LLMToken)
	pollResp, err := http.DefaultClient.Do(pollReq)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	var finalReq store.AccessRequest
	_ = json.NewDecoder(pollResp.Body).Decode(&finalReq)
	pollResp.Body.Close()

	if finalReq.Status != store.StatusApproved || finalReq.Certificate != validCert {
		t.Fatalf("expected approved cert, got status=%s", finalReq.Status)
	}

	// 9. Privileged request sets target_linux_user=root, principal=llm-root@prod-1, clamps TTL<=300,
	//    and rejects a normal llm@prod-1 certificate (403).
	privBody, _ := json.Marshal(map[string]any{
		"server_id":   "prod-1",
		"public_key":  edLine,
		"reason":      "Install nginx security update",
		"ttl_seconds": 900,
		"privileged":  true,
	})
	privReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/requests", bytes.NewReader(privBody))
	privReq.Header.Set("Authorization", "Bearer "+cfg.LLMToken)
	privResp, err := http.DefaultClient.Do(privReq)
	if err != nil || privResp.StatusCode != http.StatusCreated {
		t.Fatalf("create privileged request failed: %v", err)
	}
	var privCreated store.AccessRequest
	_ = json.NewDecoder(privResp.Body).Decode(&privCreated)
	privResp.Body.Close()
	if !privCreated.Privileged || privCreated.TargetLinuxUser != "root" || privCreated.Principal != "llm-root@prod-1" || privCreated.TTLSeconds != 300 {
		t.Fatalf("unexpected privileged request fields: %+v", privCreated)
	}

	wrongPrincipalCert := buildTestCert(t, caPriv, edLine, "llm@prod-1")
	wrongBody, _ := json.Marshal(map[string]string{"certificate": wrongPrincipalCert})
	wrongApprove, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/requests/"+privCreated.ID+"/approve", bytes.NewReader(wrongBody))
	wrongApprove.Header.Set("Authorization", "Bearer "+cfg.ApproverToken)
	wrongApproveResp, err := http.DefaultClient.Do(wrongApprove)
	if err != nil || wrongApproveResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when approving privileged request with normal principal, got %d", wrongApproveResp.StatusCode)
	}
	wrongApproveResp.Body.Close()
}

func buildTestCert(t *testing.T, caPriv *ecdsa.PrivateKey, subjAuthKey, principal string) string {
	t.Helper()
	subjPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(subjAuthKey))
	if err != nil {
		t.Fatalf("parse subj: %v", err)
	}
	wire := subjPub.Marshal()
	typeLen := binary.BigEndian.Uint32(wire[:4])
	subjFields := wire[4+typeLen:]
	certType := subjPub.Type() + "-cert-v01@openssh.com"

	q := make([]byte, 65)
	q[0] = 0x04
	caPriv.PublicKey.X.FillBytes(q[1:33])
	caPriv.PublicKey.Y.FillBytes(q[33:65])
	var caWire bytes.Buffer
	wStr(&caWire, []byte("ecdsa-sha2-nistp256"))
	wStr(&caWire, []byte("nistp256"))
	wStr(&caWire, q)

	var pBuf bytes.Buffer
	wStr(&pBuf, []byte(principal))

	var extBuf bytes.Buffer
	wStr(&extBuf, []byte("permit-pty"))
	wStr(&extBuf, nil)

	now := uint64(time.Now().Unix())
	var buf bytes.Buffer
	wStr(&buf, []byte(certType))
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	wStr(&buf, nonce)
	buf.Write(subjFields)
	wU64(&buf, 1)
	wU32(&buf, 1)
	wStr(&buf, []byte("id-1"))
	wStr(&buf, pBuf.Bytes())
	wU64(&buf, now-30)
	wU64(&buf, now+300)
	wStr(&buf, nil)
	wStr(&buf, extBuf.Bytes())
	wStr(&buf, nil)
	wStr(&buf, caWire.Bytes())

	digest := sha256.Sum256(buf.Bytes())
	der, _ := ecdsa.SignASN1(rand.Reader, caPriv, digest[:])
	var rs struct{ R, S *big.Int }
	_, _ = asn1.Unmarshal(der, &rs)
	var inner bytes.Buffer
	wMpint(&inner, rs.R)
	wMpint(&inner, rs.S)
	var sig bytes.Buffer
	wStr(&sig, []byte("ecdsa-sha2-nistp256"))
	wStr(&sig, inner.Bytes())
	wStr(&buf, sig.Bytes())

	return certType + " " + base64.StdEncoding.EncodeToString(buf.Bytes()) + " id-1"
}

func wU32(b *bytes.Buffer, v uint32) {
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], v)
	b.Write(tmp[:])
}

func wU64(b *bytes.Buffer, v uint64) {
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], v)
	b.Write(tmp[:])
}

func wStr(b *bytes.Buffer, d []byte) {
	wU32(b, uint32(len(d)))
	b.Write(d)
}

func wMpint(b *bytes.Buffer, n *big.Int) {
	if n.Sign() == 0 {
		wU32(b, 0)
		return
	}
	raw := n.Bytes()
	if raw[0]&0x80 != 0 {
		raw = append([]byte{0x00}, raw...)
	}
	wStr(b, raw)
}
