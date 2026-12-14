package com.sshgate.app.crypto

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.interfaces.ECPublicKey

/**
 * RFC 4251 / OpenSSH binary wire-format encoder and ASN.1 DER signature converter.
 */
object SshWireWriter {

    fun writeUint32(out: ByteArrayOutputStream, value: Long) {
        out.write(((value ushr 24) and 0xFF).toInt())
        out.write(((value ushr 16) and 0xFF).toInt())
        out.write(((value ushr 8) and 0xFF).toInt())
        out.write((value and 0xFF).toInt())
    }

    fun writeUint64(out: ByteArrayOutputStream, value: Long) {
        for (shift in 56 downTo 0 step 8) {
            out.write(((value ushr shift) and 0xFF).toInt())
        }
    }

    fun writeString(out: ByteArrayOutputStream, bytes: ByteArray) {
        writeUint32(out, bytes.size.toLong())
        out.write(bytes)
    }

    fun writeString(out: ByteArrayOutputStream, text: String) {
        writeString(out, text.toByteArray(Charsets.UTF_8))
    }

    fun writeMpint(out: ByteArrayOutputStream, value: BigInteger) {
        if (value.signum() == 0) {
            writeUint32(out, 0)
            return
        }
        val raw = value.toByteArray()
        // BigInteger.toByteArray() already includes a leading 0x00 if MSB is set for positive numbers.
        writeString(out, raw)
    }

    fun encodeEcdsaP256PublicKey(pubKey: ECPublicKey): ByteArray {
        val x = toFixedUnsigned32(pubKey.w.affineX)
        val y = toFixedUnsigned32(pubKey.w.affineY)
        val q = ByteArray(65)
        q[0] = 0x04
        System.arraycopy(x, 0, q, 1, 32)
        System.arraycopy(y, 0, q, 33, 32)

        val out = ByteArrayOutputStream()
        writeString(out, "ecdsa-sha2-nistp256")
        writeString(out, "nistp256")
        writeString(out, q)
        return out.toByteArray()
    }

    fun encodeEcdsaP256SshSignature(derSignature: ByteArray): ByteArray {
        val (r, s) = parseDerEcdsaSignature(derSignature)
        val inner = ByteArrayOutputStream()
        writeMpint(inner, r)
        writeMpint(inner, s)

        val out = ByteArrayOutputStream()
        writeString(out, "ecdsa-sha2-nistp256")
        writeString(out, inner.toByteArray())
        return out.toByteArray()
    }

    fun parseDerEcdsaSignature(der: ByteArray): Pair<BigInteger, BigInteger> {
        var idx = 0
        require(der.isNotEmpty() && der[idx++].toInt() == 0x30) { "Invalid DER sequence tag" }
        val seqLen = readDerLength(der, idx)
        idx = seqLen.second
        require(idx + seqLen.first <= der.size) { "Truncated DER sequence" }

        require(der[idx++].toInt() == 0x02) { "Expected DER INTEGER for r" }
        val (rLen, rStart) = readDerLength(der, idx)
        val r = BigInteger(1, der.copyOfRange(rStart, rStart + rLen))
        idx = rStart + rLen

        require(der[idx++].toInt() == 0x02) { "Expected DER INTEGER for s" }
        val (sLen, sStart) = readDerLength(der, idx)
        val s = BigInteger(1, der.copyOfRange(sStart, sStart + sLen))

        return r to s
    }

    private fun readDerLength(data: ByteArray, offset: Int): Pair<Int, Int> {
        var idx = offset
        val first = data[idx++].toInt() and 0xFF
        if ((first and 0x80) == 0) {
            return first to idx
        }
        val numBytes = first and 0x7F
        require(numBytes in 1..4) { "Unsupported DER length octets: $numBytes" }
        var len = 0
        repeat(numBytes) {
            len = (len shl 8) or (data[idx++].toInt() and 0xFF)
        }
        return len to idx
    }

    private fun toFixedUnsigned32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
            else -> {
                val padded = ByteArray(32)
                System.arraycopy(raw, 0, padded, 32 - raw.size, raw.size)
                padded
            }
        }
    }
}
