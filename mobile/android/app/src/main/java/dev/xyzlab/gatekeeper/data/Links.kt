package dev.xyzlab.gatekeeper.data

import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

private fun origin(uri: URI): String? {
    val host = uri.host?.lowercase() ?: return null
    if (uri.scheme?.lowercase() != "https" || uri.userInfo != null) return null
    return "https://$host" + if (uri.port == -1 || uri.port == 443) "" else ":${uri.port}"
}

fun normaliseAddress(input: String): String? {
    val text = input.trim()
    if (text.isEmpty() || text.any { it.isWhitespace() }) return null
    val full = if ("://" in text) text else "https://$text"
    return runCatching { origin(URI(full)) }.getOrNull()
}

fun hostOf(base: String): String = base.removePrefix("https://")

sealed interface Scanned {
    data class Pair(val base: String, val token: String) : Scanned
    data class Approve(val base: String, val token: String) : Scanned
    data object Unknown : Scanned
}

fun readCode(text: String): Scanned = runCatching {
    val uri = URI(text.trim())
    val base = origin(uri) ?: return Scanned.Unknown
    when (uri.path) {
        "/app/pair" -> uri.fragment?.takeIf { it.isNotEmpty() }?.let { Scanned.Pair(base, it) }
        "/login/qr/approve" -> uri.rawQuery?.split('&')?.firstOrNull { it.startsWith("token=") }
            ?.removePrefix("token=")?.takeIf { it.isNotEmpty() }?.let { Scanned.Approve(base, it) }
        else -> null
    }
}.getOrNull() ?: Scanned.Unknown

private val random = SecureRandom()
private val base64 = Base64.getUrlEncoder().withoutPadding()

fun randomText(bytes: Int = 32): String = base64.encodeToString(ByteArray(bytes).also(random::nextBytes))

fun challengeOf(verifier: String): String =
    base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
