import Foundation

public enum SshWireError: Error, LocalizedError {
    case invalidDerSignature
    case invalidPublicKeyPoint
    case unsupportedKeyType(String)
    case invalidSubjectKey

    public var errorDescription: String? {
        switch self {
        case .invalidDerSignature:
            return "Invalid ASN.1 DER ECDSA signature"
        case .invalidPublicKeyPoint:
            return "Invalid uncompressed ECDSA P-256 public key point"
        case .unsupportedKeyType(let t):
            return "Unsupported subject key type: \(t)"
        case .invalidSubjectKey:
            return "Invalid OpenSSH subject public key"
        }
    }
}

/// RFC 4251 / OpenSSH binary wire-format encoder and ASN.1 DER signature converter.
public enum SshWireWriter {

    public static func writeUint32(_ out: inout Data, _ value: UInt32) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
    }

    public static func writeUint64(_ out: inout Data, _ value: UInt64) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
    }

    public static func writeString(_ out: inout Data, _ bytes: Data) {
        writeUint32(&out, UInt32(bytes.count))
        out.append(bytes)
    }

    public static func writeString(_ out: inout Data, _ text: String) {
        writeString(&out, Data(text.utf8))
    }

    public static func writeMpint(_ out: inout Data, _ unsignedBigEndian: Data) {
        var trimmed = [UInt8](unsignedBigEndian)
        while let first = trimmed.first, first == 0 {
            trimmed.removeFirst()
        }
        if trimmed.isEmpty {
            writeUint32(&out, 0)
            return
        }
        if (trimmed[0] & 0x80) != 0 {
            trimmed.insert(0x00, at: 0)
        }
        writeString(&out, Data(trimmed))
    }

    public static func encodeEcdsaP256PublicKey(uncompressedPoint65: Data) throws -> Data {
        guard uncompressedPoint65.count == 65, uncompressedPoint65.first == 0x04 else {
            throw SshWireError.invalidPublicKeyPoint
        }
        var out = Data()
        writeString(&out, "ecdsa-sha2-nistp256")
        writeString(&out, "nistp256")
        writeString(&out, uncompressedPoint65)
        return out
    }

    public static func encodeEcdsaP256SshSignature(derSignature: Data) throws -> Data {
        let (r, s) = try parseDerEcdsaSignature(derSignature)
        var inner = Data()
        writeMpint(&inner, r)
        writeMpint(&inner, s)

        var out = Data()
        writeString(&out, "ecdsa-sha2-nistp256")
        writeString(&out, inner)
        return out
    }

    public static func parseDerEcdsaSignature(_ der: Data) throws -> (Data, Data) {
        let bytes = [UInt8](der)
        var idx = 0
        guard idx < bytes.count, bytes[idx] == 0x30 else {
            throw SshWireError.invalidDerSignature
        }
        idx += 1
        let (seqLen, afterSeqLen) = try readDerLength(bytes, offset: idx)
        idx = afterSeqLen
        guard idx + seqLen <= bytes.count else {
            throw SshWireError.invalidDerSignature
        }

        guard idx < bytes.count, bytes[idx] == 0x02 else {
            throw SshWireError.invalidDerSignature
        }
        idx += 1
        let (rLen, rStart) = try readDerLength(bytes, offset: idx)
        guard rStart + rLen <= bytes.count else {
            throw SshWireError.invalidDerSignature
        }
        let r = Data(bytes[rStart..<(rStart + rLen)])
        idx = rStart + rLen

        guard idx < bytes.count, bytes[idx] == 0x02 else {
            throw SshWireError.invalidDerSignature
        }
        idx += 1
        let (sLen, sStart) = try readDerLength(bytes, offset: idx)
        guard sStart + sLen <= bytes.count else {
            throw SshWireError.invalidDerSignature
        }
        let s = Data(bytes[sStart..<(sStart + sLen)])

        return (r, s)
    }

    private static func readDerLength(_ bytes: [UInt8], offset: Int) throws -> (Int, Int) {
        guard offset < bytes.count else { throw SshWireError.invalidDerSignature }
        var idx = offset
        let first = bytes[idx]
        idx += 1
        if (first & 0x80) == 0 {
            return (Int(first), idx)
        }
        let count = Int(first & 0x7F)
        guard count >= 1, count <= 4, idx + count <= bytes.count else {
            throw SshWireError.invalidDerSignature
        }
        var len = 0
        for _ in 0..<count {
            len = (len << 8) | Int(bytes[idx])
            idx += 1
        }
        return (len, idx)
    }
}
