import XCTest
@testable import SshGateMac

final class SshWireWriterTests: XCTestCase {

    func testWriteMpintHighBitPadding() {
        var buf = Data()
        // 0x80 requires a leading 0x00 byte in RFC 4251 mpint.
        SshWireWriter.writeMpint(&buf, Data([0x80, 0x01]))
        XCTAssertEqual(buf, Data([0x00, 0x00, 0x00, 0x03, 0x00, 0x80, 0x01]))

        var zeroBuf = Data()
        SshWireWriter.writeMpint(&zeroBuf, Data([0x00, 0x00]))
        XCTAssertEqual(zeroBuf, Data([0x00, 0x00, 0x00, 0x00]))
    }

    func testParseDerAndEncodeSshSignature() throws {
        // ASN.1 DER: SEQUENCE { INTEGER 0x00,0x81, INTEGER 0x02 }
        let der = Data([0x30, 0x07, 0x02, 0x02, 0x00, 0x81, 0x02, 0x01, 0x02])
        let (r, s) = try SshWireWriter.parseDerEcdsaSignature(der)
        XCTAssertEqual(r, Data([0x00, 0x81]))
        XCTAssertEqual(s, Data([0x02]))

        let sshSig = try SshWireWriter.encodeEcdsaP256SshSignature(derSignature: der)
        XCTAssertFalse(sshSig.isEmpty)
        XCTAssertTrue(sshSig.starts(with: Data([0x00, 0x00, 0x00, 0x13])))
    }

    func testEncodeEcdsaP256PublicKey() throws {
        var point = Data([0x04])
        point.append(Data(repeating: 0x11, count: 64))
        let wire = try SshWireWriter.encodeEcdsaP256PublicKey(uncompressedPoint65: point)
        XCTAssertTrue(wire.starts(with: Data([0x00, 0x00, 0x00, 0x13])))
    }
}
