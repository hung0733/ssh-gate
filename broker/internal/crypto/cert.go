package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// VerifiedCertInfo summarizes a cryptographically verified OpenSSH user certificate.
type VerifiedCertInfo struct {
	Serial         uint64
	KeyID          string
	CAFingerprint  string
	ValidAfter     time.Time
	ValidBefore    time.Time
	Principals     []string
}

// ValidatePublicKey parses an OpenSSH authorized_keys line and restricts allowed algorithms.
func ValidatePublicKey(authorizedKey string) (string, string, error) {
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(authorizedKey)))
	if err != nil {
		return "", "", fmt.Errorf("invalid public key: %w", err)
	}
	switch pubKey.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256:
	default:
		return "", "", fmt.Errorf("unsupported public key type %q (allowed: ssh-ed25519, ecdsa-sha2-nistp256)", pubKey.Type())
	}
	return pubKey.Type(), ssh.FingerprintSHA256(pubKey), nil
}

// FingerprintSHA256 returns the SHA256 fingerprint of an OpenSSH public key.
func FingerprintSHA256(authorizedKey string) (string, error) {
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(authorizedKey)))
	if err != nil {
		return "", fmt.Errorf("invalid public key: %w", err)
	}
	return ssh.FingerprintSHA256(pubKey), nil
}

// ParseAndVerifyCert verifies an OpenSSH user certificate against the expected subject key,
// expected principal, registered CA public keys, and maximum allowed TTL.
func ParseAndVerifyCert(
	certAuthorized string,
	expectedPubKeyAuthorized string,
	expectedPrincipal string,
	trustedCAPubKeys []string,
	maxTTL time.Duration,
) (*VerifiedCertInfo, error) {
	if len(trustedCAPubKeys) == 0 {
		return nil, errors.New("no trusted CA public keys registered")
	}

	parsedKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(certAuthorized)))
	if err != nil {
		return nil, fmt.Errorf("invalid certificate format: %w", err)
	}
	cert, ok := parsedKey.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("provided key is not an OpenSSH certificate")
	}
	if cert.CertType != ssh.UserCert {
		return nil, fmt.Errorf("unexpected certificate type %d (expected user cert)", cert.CertType)
	}

	expectedPubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(expectedPubKeyAuthorized)))
	if err != nil {
		return nil, fmt.Errorf("invalid expected public key: %w", err)
	}
	if !bytes.Equal(cert.Key.Marshal(), expectedPubKey.Marshal()) {
		return nil, errors.New("certificate subject key does not match requested public key")
	}

	caMap := make(map[string]ssh.PublicKey, len(trustedCAPubKeys))
	for _, caLine := range trustedCAPubKeys {
		caPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(caLine)))
		if err != nil {
			continue
		}
		caMap[string(caPub.Marshal())] = caPub
	}
	if len(caMap) == 0 {
		return nil, errors.New("no valid trusted CA public keys available")
	}

	if cert.SignatureKey == nil {
		return nil, errors.New("certificate missing signature key")
	}
	if _, trusted := caMap[string(cert.SignatureKey.Marshal())]; !trusted {
		return nil, errors.New("certificate signed by untrusted CA")
	}

	checker := ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			_, ok := caMap[string(auth.Marshal())]
			return ok
		},
	}
	if err := checker.CheckCert(expectedPrincipal, cert); err != nil {
		return nil, fmt.Errorf("certificate verification failed: %w", err)
	}

	if cert.ValidBefore == ssh.CertTimeInfinity {
		return nil, errors.New("infinite certificate validity is forbidden")
	}
	validAfter := time.Unix(int64(cert.ValidAfter), 0)
	validBefore := time.Unix(int64(cert.ValidBefore), 0)
	if !validBefore.After(time.Now()) {
		return nil, errors.New("certificate is already expired")
	}
	// Allow up to 60 seconds buffer for 30s clock-skew backdating.
	if validBefore.Sub(validAfter) > maxTTL+60*time.Second {
		return nil, fmt.Errorf("certificate validity duration %s exceeds maximum %s", validBefore.Sub(validAfter), maxTTL)
	}

	return &VerifiedCertInfo{
		Serial:        cert.Serial,
		KeyID:         cert.KeyId,
		CAFingerprint: ssh.FingerprintSHA256(cert.SignatureKey),
		ValidAfter:    validAfter,
		ValidBefore:   validBefore,
		Principals:    cert.ValidPrincipals,
	}, nil
}
