package setup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	serverIDRe  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	linuxUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// SetupRequest describes a one-shot push SSH target server configuration request.
// Credentials are never persisted and are zeroed immediately after execution.
type SetupRequest struct {
	ServerID           string `json:"server_id"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	SSHUser            string `json:"ssh_user"`
	TargetLinuxUser    string `json:"target_linux_user"`
	AuthType           string `json:"auth_type"` // "password" or "private_key"
	Password           string `json:"password"`
	PrivateKey         string `json:"private_key"`
	Passphrase         string `json:"passphrase"`
	SudoPassword       string `json:"sudo_password"`
	HostKeyFingerprint string `json:"host_key_fingerprint"`
	TrustOnFirstUse    bool   `json:"trust_on_first_use"`
}

// SetupResult returns the outcome of configuring a target server.
type SetupResult struct {
	ServerID           string   `json:"server_id"`
	Principal          string   `json:"principal"`
	HostKeyFingerprint string   `json:"host_key_fingerprint"`
	CAFingerprints     []string `json:"ca_fingerprints"`
	Output             string   `json:"output"`
}

// Validate checks non-secret fields and prevents shell injection.
func ValidateTargetFields(serverID, host string, port int, targetLinuxUser string) error {
	if !serverIDRe.MatchString(serverID) {
		return errors.New("invalid server_id: must match ^[a-zA-Z0-9._-]{1,64}$")
	}
	if strings.TrimSpace(host) == "" || strings.ContainsAny(host, " \t\r\n'\"\\;") {
		return errors.New("invalid host")
	}
	if port <= 0 || port > 65535 {
		return errors.New("invalid port")
	}
	if !linuxUserRe.MatchString(targetLinuxUser) {
		return errors.New("invalid target_linux_user: must match ^[a-z_][a-z0-9_-]{0,31}$")
	}
	return nil
}

// PrincipalForServer returns the isolated principal name bound to a specific server ID.
func PrincipalForServer(serverID string) string {
	return "llm@" + serverID
}

// RootPrincipalForServer returns the privileged root/sudo principal bound to a specific server ID.
func RootPrincipalForServer(serverID string) string {
	return "llm-root@" + serverID
}

// BuildSetupScript generates an idempotent bash script that configures OpenSSH CA trust
// and per-server principal isolation with automatic backup and sshd -t rollback.
func BuildSetupScript(caPubKeys []string, targetLinuxUser, principal string) (string, error) {
	if len(caPubKeys) == 0 {
		return "", errors.New("at least one CA public key is required")
	}
	if !linuxUserRe.MatchString(targetLinuxUser) {
		return "", errors.New("invalid target_linux_user")
	}
	if strings.ContainsAny(principal, " \t\r\n'\"\\;") {
		return "", errors.New("invalid principal")
	}

	var sanitizedCAs []string
	for _, k := range caPubKeys {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
			continue
		}
		sanitizedCAs = append(sanitizedCAs, trimmed)
	}
	if len(sanitizedCAs) == 0 {
		return "", errors.New("no valid CA public keys provided")
	}

	rootPrincipal := "llm-root@" + strings.TrimPrefix(principal, "llm@")
	caBlock := strings.Join(sanitizedCAs, "\n")

	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

TARGET_USER=%q
PRINCIPAL=%q
ROOT_PRINCIPAL=%q
SSHD_CONFIG="/etc/ssh/sshd_config"
SSHD_DROPIN_DIR="/etc/ssh/sshd_config.d"
SSHD_DROPIN_FILE="${SSHD_DROPIN_DIR}/90-sshgate.conf"
CA_FILE="/etc/ssh/sshgate_user_ca.pub"
PRINCIPALS_DIR="/etc/ssh/auth_principals"
PRINCIPALS_FILE="${PRINCIPALS_DIR}/${TARGET_USER}"
ROOT_PRINCIPALS_FILE="${PRINCIPALS_DIR}/root"
BACKUP_FILE="/etc/ssh/sshd_config.sshgate.bak.$(date +%%Y%%m%%d%%H%%M%%S)"
USED_DROPIN=0

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: script must run as root" >&2
  exit 1
fi

if ! id "${TARGET_USER}" >/dev/null 2>&1; then
  echo "ERROR: target linux user '${TARGET_USER}' does not exist" >&2
  exit 1
fi

cp "${SSHD_CONFIG}" "${BACKUP_FILE}"
chmod 600 "${BACKUP_FILE}"

rollback() {
  echo "Rolling back sshd configuration from ${BACKUP_FILE}..." >&2
  cp "${BACKUP_FILE}" "${SSHD_CONFIG}"
  if [ "${USED_DROPIN}" -eq 1 ]; then
    rm -f "${SSHD_DROPIN_FILE}"
  fi
}

cat <<'EOF_SSHGATE_CA' > "${CA_FILE}"
%s
EOF_SSHGATE_CA
chown root:root "${CA_FILE}"
chmod 644 "${CA_FILE}"

mkdir -p "${PRINCIPALS_DIR}"
chown root:root "${PRINCIPALS_DIR}"
chmod 755 "${PRINCIPALS_DIR}"

cat <<EOF_SSHGATE_PRINCIPAL > "${PRINCIPALS_FILE}"
${PRINCIPAL}
EOF_SSHGATE_PRINCIPAL
chown root:root "${PRINCIPALS_FILE}"
chmod 644 "${PRINCIPALS_FILE}"

cat <<EOF_SSHGATE_ROOT_PRINCIPAL > "${ROOT_PRINCIPALS_FILE}"
${ROOT_PRINCIPAL}
EOF_SSHGATE_ROOT_PRINCIPAL
chown root:root "${ROOT_PRINCIPALS_FILE}"
chmod 644 "${ROOT_PRINCIPALS_FILE}"

DIRECTIVES=$(cat <<'EOF_SSHGATE_CONF'
TrustedUserCAKeys /etc/ssh/sshgate_user_ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%%u
PermitRootLogin prohibit-password
EOF_SSHGATE_CONF
)

if [ -d "${SSHD_DROPIN_DIR}" ] && grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "${SSHD_CONFIG}"; then
  USED_DROPIN=1
  printf '%%s\n' "${DIRECTIVES}" > "${SSHD_DROPIN_FILE}"
  chown root:root "${SSHD_DROPIN_FILE}"
  chmod 644 "${SSHD_DROPIN_FILE}"
else
  # Remove existing SSHGATE block idempotently, then prepend at the top (before any Match block).
  CLEANED_TMP=$(mktemp)
  sed '/^# BEGIN SSHGATE$/,/^# END SSHGATE$/d' "${SSHD_CONFIG}" > "${CLEANED_TMP}"
  {
    echo "# BEGIN SSHGATE"
    printf '%%s\n' "${DIRECTIVES}"
    echo "# END SSHGATE"
    echo ""
    cat "${CLEANED_TMP}"
  } > "${SSHD_CONFIG}"
  rm -f "${CLEANED_TMP}"
fi

if ! sshd -t; then
  rollback
  echo "ERROR: sshd -t validation failed; changes reverted" >&2
  exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || true
elif command -v synosystemctl >/dev/null 2>&1; then
  synosystemctl reload sshd 2>/dev/null || synosystemctl restart sshd 2>/dev/null || true
else
  service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || true
fi

if [ -f /var/run/sshd.pid ]; then
  kill -HUP "$(cat /var/run/sshd.pid)" 2>/dev/null || true
fi

echo "SSHGATE_SETUP_OK principal=${PRINCIPAL} root_principal=${ROOT_PRINCIPAL} user=${TARGET_USER}"
`, targetLinuxUser, principal, rootPrincipal, caBlock)

	return script, nil
}

// ExecutePushSetup connects once over SSH, applies the CA + principal configuration,
// verifies with `sshd -t`, reloads sshd, and zeroes all in-memory secrets.
func ExecutePushSetup(ctx context.Context, req SetupRequest, caPubKeys []string, caFingerprints []string) (*SetupResult, error) {
	if err := ValidateTargetFields(req.ServerID, req.Host, req.Port, req.TargetLinuxUser); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.SSHUser) == "" {
		return nil, errors.New("ssh_user is required")
	}

	// Copy secret strings into mutable byte slices and zero them when done.
	pwBytes := []byte(req.Password)
	pkBytes := []byte(req.PrivateKey)
	passphraseBytes := []byte(req.Passphrase)
	sudoBytes := []byte(req.SudoPassword)
	defer func() {
		zeroBytes(pwBytes)
		zeroBytes(pkBytes)
		zeroBytes(passphraseBytes)
		zeroBytes(sudoBytes)
	}()

	var authMethod ssh.AuthMethod
	switch strings.ToLower(strings.TrimSpace(req.AuthType)) {
	case "password":
		if len(pwBytes) == 0 {
			return nil, errors.New("password is required for auth_type=password")
		}
		pwCopy := string(pwBytes)
		authMethod = ssh.Password(pwCopy)
	case "private_key":
		if len(pkBytes) == 0 {
			return nil, errors.New("private_key is required for auth_type=private_key")
		}
		var signer ssh.Signer
		var err error
		if len(passphraseBytes) > 0 {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(pkBytes, passphraseBytes)
		} else {
			signer, err = ssh.ParsePrivateKey(pkBytes)
		}
		if err != nil {
			return nil, fmt.Errorf("parse private_key: %w", err)
		}
		authMethod = ssh.PublicKeys(signer)
	default:
		return nil, errors.New("auth_type must be 'password' or 'private_key'")
	}

	var observedFingerprint string
	hostKeyCallback := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		observedFingerprint = ssh.FingerprintSHA256(key)
		if req.HostKeyFingerprint != "" {
			if observedFingerprint != strings.TrimSpace(req.HostKeyFingerprint) {
				return fmt.Errorf("host key mismatch: expected %s, got %s", req.HostKeyFingerprint, observedFingerprint)
			}
			return nil
		}
		if req.TrustOnFirstUse {
			return nil
		}
		return fmt.Errorf("host_key_fingerprint required unless trust_on_first_use=true (observed: %s)", observedFingerprint)
	}

	principal := PrincipalForServer(req.ServerID)
	script, err := BuildSetupScript(caPubKeys, req.TargetLinuxUser, principal)
	if err != nil {
		return nil, err
	}

	sshCfg := &ssh.ClientConfig{
		User:            req.SSHUser,
		Auth:            []ssh.AuthMethod{authMethod},
		HostKeyCallback: hostKeyCallback,
		Timeout:         15 * time.Second,
	}

	addr := net.JoinHostPort(req.Host, fmt.Sprintf("%d", req.Port))
	dialer := net.Dialer{Timeout: 15 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh tcp dial failed: %w", err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, sshCfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ssh handshake failed: %w", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("create ssh session: %w", err)
	}
	defer session.Close()

	var stdinBuf bytes.Buffer
	var cmd string
	if req.SSHUser == "root" {
		cmd = "bash -s"
		stdinBuf.WriteString(script)
	} else {
		// Feed sudo password (if provided) on first line, then the script.
		sudoPass := sudoBytes
		if len(sudoPass) == 0 && len(pwBytes) > 0 {
			sudoPass = pwBytes
		}
		if len(sudoPass) > 0 {
			stdinBuf.Write(sudoPass)
			stdinBuf.WriteByte('\n')
			cmd = "sudo -S -p '' bash -s"
		} else {
			cmd = "sudo -n bash -s"
		}
		stdinBuf.WriteString(script)
	}
	defer zeroBytes(stdinBuf.Bytes())

	session.Stdin = &stdinBuf
	var outBuf, errBuf bytes.Buffer
	session.Stdout = &outBuf
	session.Stderr = &errBuf

	if err := session.Run(cmd); err != nil {
		return nil, fmt.Errorf("remote setup failed: %w (stderr: %s)", err, strings.TrimSpace(errBuf.String()))
	}

	return &SetupResult{
		ServerID:           req.ServerID,
		Principal:          principal,
		HostKeyFingerprint: observedFingerprint,
		CAFingerprints:     caFingerprints,
		Output:             strings.TrimSpace(outBuf.String()),
	}, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// BuildSyncCAsScript generates an idempotent bash script that updates /etc/ssh/sshgate_user_ca.pub
// with all registered CA public keys, validates with sshd -t (reverting on failure), and reloads sshd.
func BuildSyncCAsScript(caPubKeys []string) (string, error) {
	var sanitized []string
	for _, k := range caPubKeys {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
			continue
		}
		sanitized = append(sanitized, trimmed)
	}
	if len(sanitized) == 0 {
		return "", errors.New("at least one valid CA public key is required")
	}

	caBlock := strings.Join(sanitized, "\n")
	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

CA_FILE="/etc/ssh/sshgate_user_ca.pub"
BACKUP_FILE="/etc/ssh/sshgate_user_ca.pub.bak.$(date +%%Y%%m%%d%%H%%M%%S)"

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: script must run as root" >&2
  exit 1
fi

if [ -f "${CA_FILE}" ]; then
  cp -p "${CA_FILE}" "${BACKUP_FILE}"
fi

rollback() {
  if [ -f "${BACKUP_FILE}" ]; then
    cp -p "${BACKUP_FILE}" "${CA_FILE}"
  fi
}

cat <<'EOF_SSHGATE_CA' > "${CA_FILE}"
%s
EOF_SSHGATE_CA
chown root:root "${CA_FILE}"
chmod 644 "${CA_FILE}"

if ! sshd -t; then
  rollback
  echo "ERROR: sshd -t validation failed; CA file reverted" >&2
  exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || true
elif command -v synosystemctl >/dev/null 2>&1; then
  synosystemctl reload sshd 2>/dev/null || synosystemctl restart sshd 2>/dev/null || true
else
  service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || true
fi

if [ -f /var/run/sshd.pid ]; then
  kill -HUP "$(cat /var/run/sshd.pid)" 2>/dev/null || true
fi

echo "SSHGATE_CA_SYNC_OK count=%d"
`, caBlock, len(sanitized))

	return script, nil
}

// ExecuteCertCASync connects to a target server using a human-approved ephemeral SSH certificate
// and applies the full idempotent SSHGate configuration (CAs, normal + root principals, sshd_config).
func ExecuteCertCASync(
	ctx context.Context,
	host string,
	port int,
	sshLoginUser string,
	targetLinuxUser string,
	principal string,
	ephemeralPriv ed25519.PrivateKey,
	certAuthorized string,
	sudoPassword string,
	caPubKeys []string,
) (string, error) {
	sudoBytes := []byte(sudoPassword)
	defer zeroBytes(sudoBytes)

	script, err := BuildSetupScript(caPubKeys, targetLinuxUser, principal)
	if err != nil {
		return "", err
	}

	parsedKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(certAuthorized)))
	if err != nil {
		return "", fmt.Errorf("parse certificate: %w", err)
	}
	cert, ok := parsedKey.(*ssh.Certificate)
	if !ok {
		return "", errors.New("provided key is not an OpenSSH certificate")
	}

	baseSigner, err := ssh.NewSignerFromKey(ephemeralPriv)
	if err != nil {
		return "", fmt.Errorf("create signer: %w", err)
	}
	certSigner, err := ssh.NewCertSigner(cert, baseSigner)
	if err != nil {
		return "", fmt.Errorf("create cert signer: %w", err)
	}

	sshCfg := &ssh.ClientConfig{
		User:            sshLoginUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := net.Dialer{Timeout: 15 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("ssh tcp dial failed: %w", err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, sshCfg)
	if err != nil {
		_ = conn.Close()
		return "", fmt.Errorf("ssh cert auth failed: %w", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("create ssh session: %w", err)
	}
	defer session.Close()

	var stdinBuf bytes.Buffer
	var cmd string
	if sshLoginUser == "root" {
		cmd = "bash -s"
		stdinBuf.WriteString(script)
	} else if len(sudoBytes) > 0 {
		stdinBuf.Write(sudoBytes)
		stdinBuf.WriteByte('\n')
		stdinBuf.WriteString(script)
		cmd = "sudo -S -p '' bash -s"
	} else {
		stdinBuf.WriteString(script)
		cmd = "sudo -n bash -s"
	}
	defer zeroBytes(stdinBuf.Bytes())

	session.Stdin = &stdinBuf
	var outBuf, errBuf bytes.Buffer
	session.Stdout = &outBuf
	session.Stderr = &errBuf

	if err := session.Run(cmd); err != nil {
		return "", fmt.Errorf("remote CA sync failed: %w (stderr: %s)", err, strings.TrimSpace(errBuf.String()))
	}
	return strings.TrimSpace(outBuf.String()), nil
}
