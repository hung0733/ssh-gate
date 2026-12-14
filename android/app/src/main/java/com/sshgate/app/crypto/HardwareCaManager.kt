package com.sshgate.app.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import androidx.biometric.BiometricPrompt
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * Manages the hardware-backed ECDSA P-256 CA key inside AndroidKeyStore (StrongBox or TEE).
 * The private key never leaves secure hardware and requires BiometricPrompt for every signature.
 */
object HardwareCaManager {

    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "sshgate_ca_p256"

    fun ensureCaKeyExists() {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (ks.containsAlias(KEY_ALIAS)) {
            return
        }
        try {
            generateKey(useStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        } catch (e: Exception) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && e is StrongBoxUnavailableException) {
                generateKey(useStrongBox = false)
            } else {
                // Fallback to TEE if StrongBox throws a provider-specific exception.
                generateKey(useStrongBox = false)
            }
        }
    }

    private fun generateKey(useStrongBox: Boolean) {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE_PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        kpg.initialize(builder.build())
        kpg.generateKeyPair()
    }

    fun getCaPublicKeyWire(): ByteArray {
        ensureCaKeyExists()
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val cert = ks.getCertificate(KEY_ALIAS)
            ?: error("CA certificate missing from AndroidKeyStore")
        val ecPub = cert.publicKey as? ECPublicKey
            ?: error("CA key is not an ECPublicKey")
        return SshWireWriter.encodeEcdsaP256PublicKey(ecPub)
    }

    fun getAuthorizedCaKeyLine(label: String = "android-sshgate-ca"): String {
        val wire = getCaPublicKeyWire()
        val b64 = Base64.encodeToString(wire, Base64.NO_WRAP)
        return "ecdsa-sha2-nistp256 $b64 $label"
    }

    fun getCaFingerprintSha256(): String {
        val wire = getCaPublicKeyWire()
        val digest = MessageDigest.getInstance("SHA-256").digest(wire)
        val b64 = Base64.encodeToString(digest, Base64.NO_WRAP or Base64.NO_PADDING)
        return "SHA256:$b64"
    }

    fun createBiometricCryptoObject(): BiometricPrompt.CryptoObject {
        ensureCaKeyExists()
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val privateKey = ks.getKey(KEY_ALIAS, null) as? PrivateKey
            ?: error("CA private key missing from AndroidKeyStore")
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(privateKey)
        return BiometricPrompt.CryptoObject(signature)
    }
}
