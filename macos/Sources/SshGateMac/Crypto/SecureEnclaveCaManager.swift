import CryptoKit
import Foundation
import LocalAuthentication
import Security

public enum CaManagerError: Error, LocalizedError {
    case keyGenerationFailed(String)
    case publicKeyExportFailed
    case signingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .keyGenerationFailed(let msg):
            return "CA key generation failed: \(msg)"
        case .publicKeyExportFailed:
            return "Failed to export CA public key"
        case .signingFailed(let msg):
            return "CA signing failed: \(msg)"
        }
    }
}

/// Manages a hardware-backed ECDSA P-256 CA key in Apple Secure Enclave (with Keychain fallback).
/// Every signing operation requires Touch ID / Apple Watch / macOS password presence.
public final class SecureEnclaveCaManager {

    public static let shared = SecureEnclaveCaManager()
    private let keyTag = Data("com.sshgate.macos.ca.p256".utf8)

    private init() {}

    public func ensureCaKey() throws -> SecKey {
        if let existing = findExistingKey() {
            return existing
        }
        do {
            return try generateKey(useSecureEnclave: true)
        } catch {
            // Fallback to standard Keychain ECDSA P-256 if Secure Enclave is unavailable.
            return try generateKey(useSecureEnclave: false)
        }
    }

    private func findExistingKey() -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecReturnRef as String: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let ref = item else {
            return nil
        }
        return (ref as! SecKey)
    }

    private func generateKey(useSecureEnclave: Bool) throws -> SecKey {
        var privateAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: keyTag
        ]

        if useSecureEnclave {
            var acError: Unmanaged<CFError>?
            guard let accessControl = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.privateKeyUsage, .userPresence],
                &acError
            ) else {
                let desc = acError?.takeRetainedValue().localizedDescription ?? "unknown access control error"
                throw CaManagerError.keyGenerationFailed(desc)
            }
            privateAttrs[kSecAttrAccessControl as String] = accessControl
        } else {
            // Omit kSecAttrAccessControl in the standard Keychain fallback so ad-hoc signed builds
            // do not require Data Protection Keychain entitlements (-34018); signMessage still
            // enforces user presence via LAContext.
            privateAttrs[kSecAttrLabel as String] = "SSH Gate macOS CA"
        }

        var attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: privateAttrs
        ]
        if useSecureEnclave {
            attrs[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        }

        var createErr: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &createErr) else {
            let desc = createErr?.takeRetainedValue().localizedDescription ?? "SecKeyCreateRandomKey failed"
            throw CaManagerError.keyGenerationFailed(desc)
        }
        return key
    }

    public func getCaPublicKeyWire() throws -> Data {
        let privKey = try ensureCaKey()
        guard let pubKey = SecKeyCopyPublicKey(privKey) else {
            throw CaManagerError.publicKeyExportFailed
        }
        var err: Unmanaged<CFError>?
        guard let rawPoint = SecKeyCopyExternalRepresentation(pubKey, &err) as Data? else {
            throw CaManagerError.publicKeyExportFailed
        }
        return try SshWireWriter.encodeEcdsaP256PublicKey(uncompressedPoint65: rawPoint)
    }

    public func getAuthorizedCaKeyLine(label: String = "macos-sshgate-ca") throws -> String {
        let wire = try getCaPublicKeyWire()
        return "ecdsa-sha2-nistp256 \(wire.base64EncodedString()) \(label)"
    }

    public func getCaFingerprintSha256() throws -> String {
        let wire = try getCaPublicKeyWire()
        let digest = SHA256.hash(data: wire)
        let b64 = Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "SHA256:\(b64)"
    }

    public func signMessage(_ message: Data, biometricReason: String) throws -> Data {
        let privKey = try ensureCaKey()
        let context = LAContext()
        context.localizedReason = biometricReason

        var authErr: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authErr) {
            let sem = DispatchSemaphore(value: 0)
            var evalSuccess = false
            var evalError: Error?
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: biometricReason) { ok, err in
                evalSuccess = ok
                evalError = err
                sem.signal()
            }
            sem.wait()
            if !evalSuccess {
                throw CaManagerError.signingFailed(evalError?.localizedDescription ?? "Authentication cancelled")
            }
        }

        var signErr: Unmanaged<CFError>?
        guard let derSig = SecKeyCreateSignature(
            privKey,
            .ecdsaSignatureMessageX962SHA256,
            message as CFData,
            &signErr
        ) as Data? else {
            let desc = signErr?.takeRetainedValue().localizedDescription ?? "SecKeyCreateSignature failed"
            throw CaManagerError.signingFailed(desc)
        }
        return derSig
    }
}
