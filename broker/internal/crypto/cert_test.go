package crypto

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
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// signOpenSSHCertWithECDSA mimics the exact Android Keystore SHA256withECDSA + RFC 4251 wire serializer.
func signOpenSSHCertWithECDSA(t *testing.T, caPriv *ecdsa.PrivateKey, subjectAuthKey string, principal string, validAfter, validBefore uint64) string {
	t.Helper()

	subjectPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(subjectAuthKey))
	if err != nil {
		t.Fatalf("parse subject key: %v", err)
	}
	subjectWire := subjectPub.Marshal()
	// Strip the leading key-type string to get the raw subject key fields.
	if len(subjectWire) < 4 {
		t.Fatalf("invalid subject wire")
	}
	typeLen := binary.BigEndian.Uint32(subjectWire[:4])
	subjectFields := subjectWire[4+typeLen:]

	certType := subjectPub.Type() + "-cert-v01@openssh.com"

	// Build CA public key wire blob: string "ecdsa-sha2-nistp256" + string "nistp256" + string Q(0x04 || X32 || Y32).
	caWire := encodeECDSAP256PublicKeyWire(&caPriv.PublicKey)

	var buf bytes.Buffer
	writeSSHString(&buf, []byte(certType))

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	writeSSHString(&buf, nonce)
	buf.Write(subjectFields)
	writeUint64(&buf, 42)               // serial
	writeUint32(&buf, 1)                // SSH_CERT_TYPE_USER
	writeSSHString(&buf, []byte("sshgate-test"))
	writeSSHString(&buf, encodePrincipals(principal))
	writeUint64(&buf, validAfter)
	writeUint64(&buf, validBefore)
	writeSSHString(&buf, nil) // critical_options
	writeSSHString(&buf, encodePermitPtyExtension())
	writeSSHString(&buf, nil) // reserved
	writeSSHString(&buf, caWire)

	// Sign with SHA256withECDSA (ASN.1 DER output, matching Android Keystore Signature).
	digest := sha256.Sum256(buf.Bytes())
	derSig, err := ecdsa.SignASN1(rand.Reader, caPriv, digest[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}

	var parsed struct {
		R, S *big.Int
	}
	if _, err := asn1.Unmarshal(derSig, &parsed); err != nil {
		t.Fatalf("unmarshal DER sig: %v", err)
	}

	var innerSig bytes.Buffer
	writeSSHMpint(&innerSig, parsed.R)
	writeSSHMpint(&innerSig, parsed.S)

	var sshSig bytes.Buffer
	writeSSHString(&sshSig, []byte("ecdsa-sha2-nistp256"))
	writeSSHString(&sshSig, innerSig.Bytes())

	writeSSHString(&buf, sshSig.Bytes())

	return certType + " " + base64.StdEncoding.EncodeToString(buf.Bytes()) + " sshgate-test"
}

func encodeECDSAP256PublicKeyWire(pub *ecdsa.PublicKey) []byte {
	q := make([]byte, 65)
	q[0] = 0x04
	pub.X.FillBytes(q[1:33])
	pub.Y.FillBytes(q[33:65])

	var b bytes.Buffer
	writeSSHString(&b, []byte("ecdsa-sha2-nistp256"))
	writeSSHString(&b, []byte("nistp256"))
	writeSSHString(&b, q)
	return b.Bytes()
}

func encodePrincipals(principal string) []byte {
	var b bytes.Buffer
	writeSSHString(&b, []byte(principal))
	return b.Bytes()
}

func encodePermitPtyExtension() []byte {
	var b bytes.Buffer
	writeSSHString(&b, []byte("permit-pty"))
	writeSSHString(&b, nil)
	return b.Bytes()
}

func writeUint32(b *bytes.Buffer, v uint32) {
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], v)
	b.Write(tmp[:])
}

func writeUint64(b *bytes.Buffer, v uint64) {
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], v)
	b.Write(tmp[:])
}

func writeSSHString(b *bytes.Buffer, data []byte) {
	writeUint32(b, uint32(len(data)))
	b.Write(data)
}

func writeSSHMpint(b *bytes.Buffer, n *big.Int) {
	if n.Sign() == 0 {
		writeUint32(b, 0)
		return
	}
	raw := n.Bytes()
	if raw[0]&0x80 != 0 {
		raw = append([]byte{0x00}, raw...)
	}
	writeSSHString(b, raw)
}

func TestParseAndVerifyCert_WireFormatAndNegativeCases(t *testing.T) {
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen CA: %v", err)
	}
	caSSHPub, err := ssh.NewPublicKey(&caPriv.PublicKey)
	if err != nil {
		t.Fatalf("ssh CA pub: %v", err)
	}
	caLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caSSHPub)))

	// Test both Ed25519 and ECDSA P-256 subject keys.
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519: %v", err)
	}
	edSSH, _ := ssh.NewPublicKey(edPub)
	edLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edSSH)))

	ecSubjPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ecdsa subj: %v", err)
	}
	ecSSH, _ := ssh.NewPublicKey(&ecSubjPriv.PublicKey)
	ecLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ecSSH)))

	now := uint64(time.Now().Unix())
	for _, subjLine := range []string{edLine, ecLine} {
		certStr := signOpenSSHCertWithECDSA(t, caPriv, subjLine, "llm@prod-1", now-30, now+300)
		info, err := ParseAndVerifyCert(certStr, subjLine, "llm@prod-1", []string{caLine}, 15*time.Minute)
		if err != nil {
			t.Fatalf("expected valid cert for %s, got: %v", subjLine[:15], err)
		}
		if info.Serial != 42 || info.KeyID != "sshgate-test" {
			t.Fatalf("unexpected cert info: %+v", info)
		}

		// Wrong principal must fail.
		if _, err := ParseAndVerifyCert(certStr, subjLine, "llm@prod-2", []string{caLine}, 15*time.Minute); err == nil {
			t.Fatalf("expected failure for wrong principal")
		}
	}

	// Untrusted CA must fail.
	otherCA, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forgedCert := signOpenSSHCertWithECDSA(t, otherCA, edLine, "llm@prod-1", now-30, now+300)
	if _, err := ParseAndVerifyCert(forgedCert, edLine, "llm@prod-1", []string{caLine}, 15*time.Minute); err == nil {
		t.Fatalf("expected failure for untrusted CA")
	}

	// Expired cert must fail.
	expiredCert := signOpenSSHCertWithECDSA(t, caPriv, edLine, "llm@prod-1", now-600, now-60)
	if _, err := ParseAndVerifyCert(expiredCert, edLine, "llm@prod-1", []string{caLine}, 15*time.Minute); err == nil {
		t.Fatalf("expected failure for expired cert")
	}

	// Excessive TTL must fail.
	longCert := signOpenSSHCertWithECDSA(t, caPriv, edLine, "llm@prod-1", now-30, now+3600)
	if _, err := ParseAndVerifyCert(longCert, edLine, "llm@prod-1", []string{caLine}, 15*time.Minute); err == nil {
		t.Fatalf("expected failure for excessive TTL")
	}
}
