package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type RequestStatus string

const (
	StatusPending  RequestStatus = "pending"
	StatusApproved RequestStatus = "approved"
	StatusRejected RequestStatus = "rejected"
	StatusExpired  RequestStatus = "expired"
)

// CAEntry represents a registered hardware-backed CA public key (no private key ever stored).
type CAEntry struct {
	ID          string    `json:"id"`
	Label       string    `json:"label"`
	PublicKey   string    `json:"public_key"`
	Fingerprint string    `json:"fingerprint"`
	CreatedAt   time.Time `json:"created_at"`
}

// TargetEntry represents a configured target SSH server (no credentials stored).
type TargetEntry struct {
	ServerID        string    `json:"server_id"`
	Host            string    `json:"host"`
	Port            int       `json:"port"`
	TargetLinuxUser string    `json:"target_linux_user"`
	Principal       string    `json:"principal"`
	SetupAt         time.Time `json:"setup_at"`
}

// DeviceTokenEntry represents a registered mobile FCM registration token.
type DeviceTokenEntry struct {
	Token     string    `json:"token"`
	Label     string    `json:"label"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AccessRequest represents an ephemeral LLM request for a temporary SSH certificate.
type AccessRequest struct {
	ID              string        `json:"id"`
	ServerID        string        `json:"server_id"`
	Host            string        `json:"host"`
	Port            int           `json:"port"`
	TargetLinuxUser string        `json:"target_linux_user"`
	Principal       string        `json:"principal"`
	Privileged      bool          `json:"privileged"`
	PublicKey       string        `json:"public_key"`
	KeyFingerprint  string        `json:"key_fingerprint"`
	Reason          string        `json:"reason"`
	TTLSeconds      int           `json:"ttl_seconds"`
	Status          RequestStatus `json:"status"`
	Certificate     string        `json:"certificate,omitempty"`
	ApprovedByCA    string        `json:"approved_by_ca,omitempty"`
	CreatedAt       time.Time     `json:"created_at"`
	ExpiresAt       time.Time     `json:"expires_at"`
}

type persistedState struct {
	CAs          []CAEntry          `json:"cas"`
	Targets      []TargetEntry      `json:"targets"`
	DeviceTokens []DeviceTokenEntry `json:"device_tokens,omitempty"`
}

// Store manages persisted non-secret registry state and ephemeral in-memory access requests.
type Store struct {
	mu           sync.RWMutex
	dataPath     string
	cas          map[string]CAEntry
	targets      map[string]TargetEntry
	deviceTokens map[string]DeviceTokenEntry
	requests     map[string]AccessRequest
	waiters      map[string][]chan AccessRequest
}

// New creates a Store backed by DATA_DIR/state.json for CAs and targets.
func New(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	s := &Store{
		dataPath:     filepath.Join(dataDir, "state.json"),
		cas:          make(map[string]CAEntry),
		targets:      make(map[string]TargetEntry),
		deviceTokens: make(map[string]DeviceTokenEntry),
		requests:     make(map[string]AccessRequest),
		waiters:      make(map[string][]chan AccessRequest),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	raw, err := os.ReadFile(s.dataPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read state file: %w", err)
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("parse state file: %w", err)
	}
	for _, ca := range st.CAs {
		s.cas[ca.ID] = ca
	}
	for _, t := range st.Targets {
		s.targets[t.ServerID] = t
	}
	for _, dt := range st.DeviceTokens {
		s.deviceTokens[dt.Token] = dt
	}
	return nil
}

func (s *Store) saveLocked() error {
	st := persistedState{
		CAs:          make([]CAEntry, 0, len(s.cas)),
		Targets:      make([]TargetEntry, 0, len(s.targets)),
		DeviceTokens: make([]DeviceTokenEntry, 0, len(s.deviceTokens)),
	}
	for _, ca := range s.cas {
		st.CAs = append(st.CAs, ca)
	}
	for _, t := range s.targets {
		st.Targets = append(st.Targets, t)
	}
	for _, dt := range s.deviceTokens {
		st.DeviceTokens = append(st.DeviceTokens, dt)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := s.dataPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, s.dataPath)
}

// StartJanitor expires stale pending requests and prunes old completed requests.
func (s *Store) StartJanitor(stop <-chan struct{}, onExpire func(AccessRequest)) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			var expired []AccessRequest
			s.mu.Lock()
			for id, req := range s.requests {
				if req.Status == StatusPending && !now.Before(req.ExpiresAt) {
					req.Status = StatusExpired
					s.requests[id] = req
					expired = append(expired, req)
					s.notifyWaitersLocked(id, req)
				} else if req.Status != StatusPending && now.Sub(req.ExpiresAt) > 10*time.Minute {
					delete(s.requests, id)
				}
			}
			s.mu.Unlock()
			if onExpire != nil {
				for _, req := range expired {
					onExpire(req)
				}
			}
		}
	}
}

func (s *Store) RegisterCA(label, publicKey, fingerprint string) (CAEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existing := range s.cas {
		if existing.Fingerprint == fingerprint {
			return existing, nil
		}
	}
	id, err := randomHex(8)
	if err != nil {
		return CAEntry{}, err
	}
	entry := CAEntry{
		ID:          "ca_" + id,
		Label:       label,
		PublicKey:   publicKey,
		Fingerprint: fingerprint,
		CreatedAt:   time.Now().UTC(),
	}
	s.cas[entry.ID] = entry
	if err := s.saveLocked(); err != nil {
		delete(s.cas, entry.ID)
		return CAEntry{}, err
	}
	return entry, nil
}

func (s *Store) ListCAs() []CAEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]CAEntry, 0, len(s.cas))
	for _, ca := range s.cas {
		out = append(out, ca)
	}
	return out
}

func (s *Store) DeleteCA(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.cas[id]; !ok {
		return errors.New("CA not found")
	}
	delete(s.cas, id)
	return s.saveLocked()
}

func (s *Store) UpsertTarget(t TargetEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.targets[t.ServerID] = t
	return s.saveLocked()
}

func (s *Store) GetTarget(serverID string) (TargetEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.targets[serverID]
	return t, ok
}

func (s *Store) ListTargets() []TargetEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]TargetEntry, 0, len(s.targets))
	for _, t := range s.targets {
		out = append(out, t)
	}
	return out
}

func (s *Store) DeleteTarget(serverID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.targets[serverID]; !ok {
		return errors.New("target not found")
	}
	delete(s.targets, serverID)
	return s.saveLocked()
}

func (s *Store) UpsertDeviceToken(token, label string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceTokens[token] = DeviceTokenEntry{
		Token:     token,
		Label:     label,
		UpdatedAt: time.Now().UTC(),
	}
	return s.saveLocked()
}

func (s *Store) ListDeviceTokens() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.deviceTokens))
	for tok := range s.deviceTokens {
		out = append(out, tok)
	}
	return out
}

func (s *Store) DeleteDeviceToken(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.deviceTokens[token]; !ok {
		return nil
	}
	delete(s.deviceTokens, token)
	return s.saveLocked()
}

func (s *Store) CreateRequest(
	target TargetEntry,
	publicKey string,
	fingerprint string,
	reason string,
	ttlSeconds int,
	privileged bool,
	requestTimeout time.Duration,
) (AccessRequest, error) {
	id, err := randomHex(12)
	if err != nil {
		return AccessRequest{}, err
	}
	linuxUser := target.TargetLinuxUser
	principal := target.Principal
	if privileged {
		linuxUser = "root"
		principal = "llm-root@" + target.ServerID
	}
	now := time.Now().UTC()
	req := AccessRequest{
		ID:              "req_" + id,
		ServerID:        target.ServerID,
		Host:            target.Host,
		Port:            target.Port,
		TargetLinuxUser: linuxUser,
		Principal:       principal,
		Privileged:      privileged,
		PublicKey:       publicKey,
		KeyFingerprint:  fingerprint,
		Reason:          reason,
		TTLSeconds:      ttlSeconds,
		Status:          StatusPending,
		CreatedAt:       now,
		ExpiresAt:       now.Add(requestTimeout),
	}
	s.mu.Lock()
	s.requests[req.ID] = req
	s.mu.Unlock()
	return req, nil
}

func (s *Store) GetRequest(id string) (AccessRequest, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	req, ok := s.requests[id]
	return req, ok
}

func (s *Store) ListPendingRequests() []AccessRequest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	out := make([]AccessRequest, 0)
	for _, req := range s.requests {
		if req.Status == StatusPending && now.Before(req.ExpiresAt) {
			out = append(out, req)
		}
	}
	return out
}

func (s *Store) ApproveRequest(id, certificate, caFingerprint string) (AccessRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	req, ok := s.requests[id]
	if !ok {
		return AccessRequest{}, errors.New("request not found")
	}
	if req.Status != StatusPending {
		return AccessRequest{}, fmt.Errorf("request is already %s", req.Status)
	}
	if !time.Now().UTC().Before(req.ExpiresAt) {
		req.Status = StatusExpired
		s.requests[id] = req
		s.notifyWaitersLocked(id, req)
		return AccessRequest{}, errors.New("request has expired")
	}
	req.Status = StatusApproved
	req.Certificate = certificate
	req.ApprovedByCA = caFingerprint
	s.requests[id] = req
	s.notifyWaitersLocked(id, req)
	return req, nil
}

func (s *Store) RejectRequest(id string) (AccessRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	req, ok := s.requests[id]
	if !ok {
		return AccessRequest{}, errors.New("request not found")
	}
	if req.Status != StatusPending {
		return AccessRequest{}, fmt.Errorf("request is already %s", req.Status)
	}
	req.Status = StatusRejected
	s.requests[id] = req
	s.notifyWaitersLocked(id, req)
	return req, nil
}

// SubscribeRequest returns a channel that receives the AccessRequest as soon as its status changes.
func (s *Store) SubscribeRequest(id string) (<-chan AccessRequest, func()) {
	ch := make(chan AccessRequest, 1)
	s.mu.Lock()
	if req, ok := s.requests[id]; ok && req.Status != StatusPending {
		ch <- req
		s.mu.Unlock()
		return ch, func() {}
	}
	s.waiters[id] = append(s.waiters[id], ch)
	s.mu.Unlock()

	cancel := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		list := s.waiters[id]
		for i, w := range list {
			if w == ch {
				s.waiters[id] = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(s.waiters[id]) == 0 {
			delete(s.waiters, id)
		}
	}
	return ch, cancel
}

func (s *Store) notifyWaitersLocked(id string, req AccessRequest) {
	for _, ch := range s.waiters[id] {
		select {
		case ch <- req:
		default:
		}
	}
	delete(s.waiters, id)
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
