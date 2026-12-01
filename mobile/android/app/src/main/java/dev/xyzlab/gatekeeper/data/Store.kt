package dev.xyzlab.gatekeeper.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.core.content.edit
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class PendingSignIn(val base: String, val verifier: String, val state: String, val at: Long)

class Store(context: Context) {
    private val prefs = context.getSharedPreferences("gatekeeper", Context.MODE_PRIVATE)

    val base: String? get() = prefs.getString("base", null)

    fun signIn(base: String, token: String) {
        val sealed = encrypt(token)
        prefs.edit(commit = true) { putString("base", base).putString("token", sealed).remove("pending") }
    }

    var token: String?
        get() = prefs.getString("token", null)?.let(::decrypt)
        set(value) = prefs.edit(commit = true) { putString("token", value?.let(::encrypt)) }

    var pending: PendingSignIn?
        get() = prefs.getString("pending", null)?.let(::decrypt)?.split('\n')?.takeIf { it.size == 4 }
            ?.let { PendingSignIn(it[0], it[1], it[2], it[3].toLongOrNull() ?: 0) }
        set(value) = prefs.edit(commit = true) {
            putString("pending", value?.let { encrypt("${it.base}\n${it.verifier}\n${it.state}\n${it.at}") })
        }

    var theme: String
        get() = prefs.getString("theme", null) ?: "auto"
        set(value) = prefs.edit { putString("theme", value) }

    var lock: Boolean
        get() = prefs.getBoolean("lock", false)
        set(value) = prefs.edit { putBoolean("lock", value) }

    var browser: Boolean
        get() = prefs.getBoolean("browser", false)
        set(value) = prefs.edit { putBoolean("browser", value) }

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build(),
            )
        }.generateKey()
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance(CIPHER).apply { init(Cipher.ENCRYPT_MODE, key()) }
        return Base64.encodeToString(cipher.iv + cipher.doFinal(plain.toByteArray()), Base64.NO_WRAP)
    }

    private fun decrypt(stored: String): String? = runCatching {
        val bytes = Base64.decode(stored, Base64.NO_WRAP)
        val cipher = Cipher.getInstance(CIPHER).apply { init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 0, 12)) }
        String(cipher.doFinal(bytes, 12, bytes.size - 12))
    }.getOrNull()

    private companion object {
        const val ALIAS = "gatekeeper"
        const val CIPHER = "AES/GCM/NoPadding"
    }
}
