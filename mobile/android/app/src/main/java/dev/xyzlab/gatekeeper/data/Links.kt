package dev.xyzlab.gatekeeper.data

import java.net.InetAddress
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

private fun origin(uri: URI): String? {
    val host = uri.host?.lowercase() ?: return null
    if (uri.scheme?.lowercase() != "https" || uri.userInfo != null) return null
    if (uri.port == 0 || uri.port > 65535) return null
    return "https://$host" + if (uri.port == -1 || uri.port == 443) "" else ":${uri.port}"
}

fun normaliseAddress(input: String): String? {
    val text = input.trim()
    if (text.isEmpty() || text.any { it.isWhitespace() }) return null
    val full = if ("://" in text) text else "https://$text"
    return runCatching { origin(URI(full)) }.getOrNull()
}

fun isOtpLink(link: String): Boolean = link.startsWith("otpauth://totp/") && link.length <= 600

private val tokenShape = Regex("[A-Za-z0-9_-]{16,256}")

fun isToken(text: String): Boolean = tokenShape.matches(text)

fun isLocal(address: InetAddress): Boolean {
    val b = address.address.map { it.toInt() and 0xff }
    return address.isSiteLocalAddress || address.isLinkLocalAddress ||
        b.size == 4 && b[0] == 100 && b[1] in 64..127 || b.size == 16 && b[0] and 0xfe == 0xfc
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
