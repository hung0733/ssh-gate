package notify

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"ssh-gate/broker/internal/store"
)

const fcmScope = "https://www.googleapis.com/auth/firebase.messaging"

// DeviceTokenSource provides registered FCM device tokens and supports pruning invalid ones.
type DeviceTokenSource interface {
	ListDeviceTokens() []string
	DeleteDeviceToken(token string) error
}

type serviceAccount struct {
	ProjectID   string `json:"project_id"`
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	TokenURI    string `json:"token_uri"`
}

// FCMNotifier dispatches high-priority data messages via Firebase Cloud Messaging HTTP v1 API.
type FCMNotifier struct {
	client      *http.Client
	projectID   string
	clientEmail string
	privateKey  *rsa.PrivateKey
	tokenURI    string
	sendBaseURL string
	tokens      DeviceTokenSource

	mu          sync.Mutex
	accessToken string
	expiresAt   time.Time
}

// NewFCMNotifier loads a Firebase service account JSON file and initializes an FCM HTTP v1 notifier.
func NewFCMNotifier(serviceAccountPath string, tokens DeviceTokenSource) (*FCMNotifier, error) {
	raw, err := os.ReadFile(serviceAccountPath)
	if err != nil {
		return nil, fmt.Errorf("read service account file: %w", err)
	}
	var sa serviceAccount
	if err := json.Unmarshal(raw, &sa); err != nil {
		return nil, fmt.Errorf("parse service account json: %w", err)
	}
	if sa.ProjectID == "" || sa.ClientEmail == "" || sa.PrivateKey == "" {
		return nil, errors.New("service account json missing required fields")
	}
	if sa.TokenURI == "" {
		sa.TokenURI = "https://oauth2.googleapis.com/token"
	}

	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil {
		return nil, errors.New("invalid PEM private_key in service account")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse service account private key: %w", err)
	}
	rsaKey, ok := parsedKey.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("service account private key is not RSA")
	}

	return &FCMNotifier{
		client:      &http.Client{Timeout: 8 * time.Second},
		projectID:   sa.ProjectID,
		clientEmail: sa.ClientEmail,
		privateKey:  rsaKey,
		tokenURI:    sa.TokenURI,
		sendBaseURL: "https://fcm.googleapis.com",
		tokens:      tokens,
	}, nil
}

func (f *FCMNotifier) NotifyRequest(ctx context.Context, req store.AccessRequest) error {
	if f.tokens == nil {
		return nil
	}
	deviceTokens := f.tokens.ListDeviceTokens()
	if len(deviceTokens) == 0 {
		return nil
	}

	bearer, err := f.getAccessToken(ctx)
	if err != nil {
		return fmt.Errorf("fcm oauth token: %w", err)
	}

	endpoint := fmt.Sprintf("%s/v1/projects/%s/messages:send", strings.TrimRight(f.sendBaseURL, "/"), f.projectID)
	var firstErr error
	for _, devTok := range deviceTokens {
		if err := f.sendToDevice(ctx, endpoint, bearer, devTok, req); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (f *FCMNotifier) sendToDevice(
	ctx context.Context,
	endpoint string,
	bearer string,
	deviceToken string,
	req store.AccessRequest,
) error {
	payload := map[string]any{
		"message": map[string]any{
			"token": deviceToken,
			"android": map[string]any{
				"priority": "HIGH",
				"ttl":      "120s",
			},
			"data": map[string]string{
				"request_id":  req.ID,
				"server_id":   req.ServerID,
				"principal":   req.Principal,
				"privileged":  strconv.FormatBool(req.Privileged),
				"ttl_seconds": strconv.Itoa(req.TTLSeconds),
				"reason":      req.Reason,
			},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Authorization", "Bearer "+bearer)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := f.client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	respStr := string(respBytes)
	if resp.StatusCode == http.StatusNotFound || strings.Contains(respStr, "UNREGISTERED") {
		if delErr := f.tokens.DeleteDeviceToken(deviceToken); delErr != nil {
			log.Printf("failed to prune unregistered fcm token: %v", delErr)
		}
		return nil
	}
	return fmt.Errorf("fcm returned status %d: %s", resp.StatusCode, strings.TrimSpace(respStr))
}

func (f *FCMNotifier) getAccessToken(ctx context.Context) (string, error) {
	f.mu.Lock()
	if f.accessToken != "" && time.Now().Add(5*time.Minute).Before(f.expiresAt) {
		tok := f.accessToken
		f.mu.Unlock()
		return tok, nil
	}
	f.mu.Unlock()

	assertion, err := f.buildJWTAssertion(time.Now().UTC())
	if err != nil {
		return "", err
	}

	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", assertion)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, f.tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := f.client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("oauth token endpoint returned %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var tokResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(respBytes, &tokResp); err != nil {
		return "", err
	}
	if tokResp.AccessToken == "" {
		return "", errors.New("empty access_token in oauth response")
	}
	exp := time.Duration(tokResp.ExpiresIn) * time.Second
	if exp <= 0 {
		exp = time.Hour
	}

	f.mu.Lock()
	f.accessToken = tokResp.AccessToken
	f.expiresAt = time.Now().Add(exp)
	f.mu.Unlock()

	return tokResp.AccessToken, nil
}

func (f *FCMNotifier) buildJWTAssertion(now time.Time) (string, error) {
	headerJSON := `{"alg":"RS256","typ":"JWT"}`
	claimsJSON, err := json.Marshal(map[string]any{
		"iss":   f.clientEmail,
		"scope": fcmScope,
		"aud":   f.tokenURI,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	})
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString([]byte(headerJSON)) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.privateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
