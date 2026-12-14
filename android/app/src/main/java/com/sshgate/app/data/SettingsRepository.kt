package com.sshgate.app.data

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

data class AppSettings(
    val brokerUrl: String,
    val approverToken: String
)

class SettingsRepository(context: Context) {

    private val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val prefs = EncryptedSharedPreferences.create(
        context,
        "sshgate_secure_prefs",
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    fun load(): AppSettings {
        val url = prefs.getString(KEY_BROKER_URL, DEFAULT_URL) ?: DEFAULT_URL
        val token = prefs.getString(KEY_APPROVER_TOKEN, "") ?: ""
        return AppSettings(brokerUrl = url, approverToken = token)
    }

    fun save(brokerUrl: String, approverToken: String) {
        prefs.edit()
            .putString(KEY_BROKER_URL, brokerUrl.trim().trimEnd('/'))
            .putString(KEY_APPROVER_TOKEN, approverToken.trim())
            .apply()
    }

    companion object {
        private const val KEY_BROKER_URL = "broker_url"
        private const val KEY_APPROVER_TOKEN = "approver_token"
        private const val DEFAULT_URL = "http://100.64.0.1:8080"
    }
}
