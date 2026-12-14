import Foundation
import Security

/// Builds and signs OpenSSH v01 User Certificates using SecureEnclaveCaManager.
public enum OpenSshCertSigner {

    private static let sshCertTypeUser: UInt32 = 1

    public static func signUserCertificate(
        requestId: String,
        subjectAuthorizedKey: String,
        serverIdFromUi: String,
        privileged: Bool,
        ttlSeconds: Int,
        biometricReason: String
    ) throws -> String {
        let parts = subjectAuthorizedKey
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: { $0.isWhitespace })
        guard parts.count >= 2 else {
            throw SshWireError.invalidSubjectKey
        }

        let keyType = String(parts[0])
        let certType: String
        switch keyType {
        case "ssh-ed25519":
            certType = "ssh-ed25519-cert-v01@openssh.com"
        case "ecdsa-sha2-nistp256":
            certType = "ecdsa-sha2-nistp256-cert-v01@openssh.com"
        default:
            throw SshWireError.unsupportedKeyType(keyType)
        }

        guard let subjectWire = Data(base64Encoded: String(parts[1])), subjectWire.count > 4 else {
            throw SshWireError.invalidSubjectKey
        }
        let firstLen = subjectWire.prefix(4).withUnsafeBytes {
            UInt32(bigEndian: $0.load(as: UInt32.self))
        }
        let offset = 4 + Int(firstLen)
        guard firstLen > 0, offset < subjectWire.count else {
            throw SshWireError.invalidSubjectKey
        }
        let subjectFields = subjectWire.subdata(in: offset..<subjectWire.count)

        let nowSec = UInt64(Date().timeIntervalSince1970)
        let validAfter = nowSec >= 30 ? nowSec - 30 : 0
        let validBefore = nowSec + UInt64(max(ttlSeconds, 30))
        let keyId = "sshgate-\(requestId)"
        let principal = privileged ? "llm-root@\(serverIdFromUi)" : "llm@\(serverIdFromUi)"

        var principalsBuf = Data()
        SshWireWriter.writeString(&principalsBuf, principal)

        var extensionsBuf = Data()
        SshWireWriter.writeString(&extensionsBuf, "permit-pty")
        SshWireWriter.writeString(&extensionsBuf, Data())

        let caWire = try SecureEnclaveCaManager.shared.getCaPublicKeyWire()

        var payload = Data()
        SshWireWriter.writeString(&payload, certType)

        var nonceBytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, nonceBytes.count, &nonceBytes) == errSecSuccess else {
            throw CaManagerError.signingFailed("SecRandomCopyBytes failed")
        }
        SshWireWriter.writeString(&payload, Data(nonceBytes))
        payload.append(subjectFields)

        var serial: UInt64 = 0
        _ = withUnsafeMutableBytes(of: &serial) {
            SecRandomCopyBytes(kSecRandomDefault, 8, $0.baseAddress!)
        }
        serial &= 0x7FFF_FFFF_FFFF_FFFF

        SshWireWriter.writeUint64(&payload, serial)
        SshWireWriter.writeUint32(&payload, sshCertTypeUser)
        SshWireWriter.writeString(&payload, keyId)
        SshWireWriter.writeString(&payload, principalsBuf)
        SshWireWriter.writeUint64(&payload, validAfter)
        SshWireWriter.writeUint64(&payload, validBefore)
        SshWireWriter.writeString(&payload, Data()) // critical_options
        SshWireWriter.writeString(&payload, extensionsBuf)
        SshWireWriter.writeString(&payload, Data()) // reserved
        SshWireWriter.writeString(&payload, caWire)

        let derSig = try SecureEnclaveCaManager.shared.signMessage(payload, biometricReason: biometricReason)
        let sshSig = try SshWireWriter.encodeEcdsaP256SshSignature(derSignature: derSig)

        var fullCert = payload
        SshWireWriter.writeString(&fullCert, sshSig)

        return "\(certType) \(fullCert.base64EncodedString()) \(keyId)"
    }
}
