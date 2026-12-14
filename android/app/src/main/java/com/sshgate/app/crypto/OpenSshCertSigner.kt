package com.sshgate.app.crypto

import android.util.Base64
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.security.Signature

/**
 * Builds and signs OpenSSH v01 User Certificates using a hardware-unlocked ECDSA P-256 Signature.
 */
object OpenSshCertSigner {

    private const val SSH_CERT_TYPE_USER = 1L
    private val rng = SecureRandom()

    fun signUserCertificate(
        requestId: String,
        subjectAuthorizedKey: String,
        principalFromUi: String,
        ttlSeconds: Int,
        unlockedSignature: Signature
    ): String {
        val parts = subjectAuthorizedKey.trim().split(Regex("\\s+"))
        require(parts.size >= 2) { "Invalid subject public key format" }
        val keyType = parts[0]
        val certType = when (keyType) {
            "ssh-ed25519" -> "ssh-ed25519-cert-v01@openssh.com"
            "ecdsa-sha2-nistp256" -> "ecdsa-sha2-nistp256-cert-v01@openssh.com"
            else -> throw IllegalArgumentException("Unsupported subject key type: $keyType")
        }

        val subjectWire = Base64.decode(parts[1], Base64.DEFAULT)
        require(subjectWire.size > 4) { "Invalid subject wire key" }
        val firstStringLen = ByteBuffer.wrap(subjectWire, 0, 4).int
        require(firstStringLen > 0 && 4 + firstStringLen < subjectWire.size) { "Corrupt subject wire key" }
        val subjectFields = subjectWire.copyOfRange(4 + firstStringLen, subjectWire.size)

        val nowSec = System.currentTimeMillis() / 1000L
        val validAfter = nowSec - 30L
        val validBefore = nowSec + ttlSeconds.toLong()
        val keyId = "sshgate-$requestId"

        val principalsBuf = ByteArrayOutputStream()
        SshWireWriter.writeString(principalsBuf, principalFromUi)

        val extensionsBuf = ByteArrayOutputStream()
        // Restrictive extension set: allow PTY only (no port/agent/X11 forwarding).
        SshWireWriter.writeString(extensionsBuf, "permit-pty")
        SshWireWriter.writeString(extensionsBuf, ByteArray(0))

        val caWire = HardwareCaManager.getCaPublicKeyWire()

        val certPayload = ByteArrayOutputStream()
        SshWireWriter.writeString(certPayload, certType)

        val nonce = ByteArray(32)
        rng.nextBytes(nonce)
        SshWireWriter.writeString(certPayload, nonce)
        certPayload.write(subjectFields)

        val serial = rng.nextLong() and Long.MAX_VALUE
        SshWireWriter.writeUint64(certPayload, serial)
        SshWireWriter.writeUint32(certPayload, SSH_CERT_TYPE_USER)
        SshWireWriter.writeString(certPayload, keyId)
        SshWireWriter.writeString(certPayload, principalsBuf.toByteArray())
        SshWireWriter.writeUint64(certPayload, validAfter)
        SshWireWriter.writeUint64(certPayload, validBefore)
        SshWireWriter.writeString(certPayload, ByteArray(0)) // critical_options
        SshWireWriter.writeString(certPayload, extensionsBuf.toByteArray())
        SshWireWriter.writeString(certPayload, ByteArray(0)) // reserved
        SshWireWriter.writeString(certPayload, caWire)

        val tbsBytes = certPayload.toByteArray()
        unlockedSignature.update(tbsBytes)
        val derSig = unlockedSignature.sign()
        val sshSig = SshWireWriter.encodeEcdsaP256SshSignature(derSig)

        val fullCert = ByteArrayOutputStream()
        fullCert.write(tbsBytes)
        SshWireWriter.writeString(fullCert, sshSig)

        val encodedCert = Base64.encodeToString(fullCert.toByteArray(), Base64.NO_WRAP)
        return "$certType $encodedCert $keyId"
    }
}
