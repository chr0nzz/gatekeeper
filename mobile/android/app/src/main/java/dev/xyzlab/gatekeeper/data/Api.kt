package dev.xyzlab.gatekeeper.data

import android.os.Build
import dev.xyzlab.gatekeeper.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

sealed class ApiException(message: String) : Exception(message) {
    class SignedOut : ApiException("Signed out.")
    class NoAnswer : ApiException("No answer.")
    class NotGateKeeper : ApiException("No GateKeeper here.")
    class TooOld : ApiException("This GateKeeper is too old.")
    class Refused(message: String) : ApiException(message)
}

interface GateApi {
    suspend fun state(): PanelState
    suspend fun setName(name: String)
    suspend fun fetchAvatar()
    suspend fun ask(key: String)
    suspend fun openLink(kind: String, id: String = ""): String?
    suspend fun changePassword(current: String, new: String, code: String)
    suspend fun checkQr(token: String): QrAsker
    suspend fun approveQr(token: String)
    suspend fun beginTotp(): TotpSetup
    suspend fun confirmTotp(secret: String, code: String): List<String>
    suspend fun newCodes(code: String): List<String>
    suspend fun removeTotp(code: String)
    suspend fun removePasskey(id: String)
    suspend fun signOutDevice(id: String)
    suspend fun signOutOthers()
    suspend fun disconnect(id: String)
    suspend fun logout()
}

class HttpApi(private val base: String, private val token: String? = null) : GateApi {

    private fun execute(method: String, path: String, body: Map<String, String>?): Pair<Int, String> {
        val request = try { request(method, path, body) } catch (_: IllegalArgumentException) { throw ApiException.Refused(WRONG) }
        return try {
            client.newCall(request).execute().use { it.code to it.peekBody(MAX_BODY).string() }
        } catch (_: IOException) {
            throw ApiException.NoAnswer()
        }
    }

    private fun request(method: String, path: String, body: Map<String, String>?): Request =
        Request.Builder().url(base + path)
            .header("User-Agent", userAgent)
            .header("Accept", "application/json")
            .apply { token?.let { header("Authorization", "Bearer $it") } }
            .method(method, body?.let { JsonObject(it.mapValues { (_, v) -> JsonPrimitive(v) }).toString().toRequestBody(jsonType) })
            .build()

    private suspend fun call(method: String, path: String, body: Map<String, String>? = null): String = withContext(Dispatchers.IO) {
        val (status, text) = execute(method, path, body)
        when (status) {
            200 -> text
            401 -> throw ApiException.SignedOut()
            502, 503, 504 -> throw ApiException.NoAnswer()
            else -> throw ApiException.Refused(
                runCatching { json.decodeFromString<ApiProblem>(text).error }.getOrNull()?.ifEmpty { null } ?: WRONG,
            )
        }
    }

    private suspend inline fun <reified T> read(method: String, path: String, body: Map<String, String>? = null): T {
        val text = call(method, path, body)
        return runCatching { json.decodeFromString<T>(text) }.getOrElse { throw ApiException.Refused(WRONG) }
    }

    private suspend fun post(path: String, vararg fields: Pair<String, String>): String = call("POST", "/app/api/$path", mapOf(*fields))

    suspend fun info(): ServerInfo = withContext(Dispatchers.IO) {
        val (status, text) = execute("GET", "/app/info", null)
        val info = runCatching { json.decodeFromString<ServerInfo>(text) }.getOrNull()
        if (status == 200 && info?.app == "gatekeeper") return@withContext info
        if (status in 502..504) throw ApiException.NoAnswer()
        val (_, manifest) = execute("GET", "/manifest.json", null)
        throw if ("GateKeeper" in manifest) ApiException.TooOld() else ApiException.NotGateKeeper()
    }

    suspend fun redeem(code: String, verifier: String): String =
        read<SignInAnswer>("POST", "/app/api/token", mapOf("code" to code, "verifier" to verifier)).checked().token

    suspend fun claim(pairing: String): PairClaim = read("POST", "/app/api/pair", mapOf("token" to pairing))

    suspend fun pollPairing(secret: String): SignInAnswer = read<SignInAnswer>("POST", "/app/api/pair/poll", mapOf("secret" to secret))

    suspend fun confirmPairing(secret: String): String =
        read<SignInAnswer>("POST", "/app/api/pair/poll", mapOf("secret" to secret, "answer" to "yes")).checked().token

    suspend fun refusePairing(secret: String) { call("POST", "/app/api/pair/poll", mapOf("secret" to secret, "answer" to "no")) }

    private fun SignInAnswer.checked(): SignInAnswer =
        if (!isToken(token)) throw ApiException.Refused(WRONG) else this

    override suspend fun state(): PanelState = read("GET", "/app/api/state")
    override suspend fun setName(name: String) { post("name", "name" to name) }
    override suspend fun fetchAvatar() { post("avatar") }
    override suspend fun ask(key: String) { post("ask", "key" to key) }
    override suspend fun openLink(kind: String, id: String): String? =
        read<OpenLink>("POST", "/app/api/open", mapOf("kind" to kind, "id" to id)).url
    override suspend fun changePassword(current: String, new: String, code: String) {
        post("password", "current" to current, "new" to new, "code" to code)
    }
    override suspend fun checkQr(token: String): QrAsker = read("POST", "/app/api/qr", mapOf("token" to token))
    override suspend fun approveQr(token: String) { post("qr/approve", "token" to token) }
    override suspend fun beginTotp(): TotpSetup = read("POST", "/app/api/totp/begin", emptyMap())
    override suspend fun confirmTotp(secret: String, code: String): List<String> =
        read<Codes>("POST", "/app/api/totp/confirm", mapOf("secret" to secret, "code" to code)).codes
    override suspend fun newCodes(code: String): List<String> = read<Codes>("POST", "/app/api/totp/codes", mapOf("code" to code)).codes
    override suspend fun removeTotp(code: String) { post("totp/remove", "code" to code) }
    override suspend fun removePasskey(id: String) { call("DELETE", "/app/api/passkeys/$id") }
    override suspend fun signOutDevice(id: String) { call("DELETE", "/app/api/sessions/$id") }
    override suspend fun signOutOthers() { post("sessions/others") }
    override suspend fun disconnect(id: String) { call("DELETE", "/app/api/accounts/$id") }
    override suspend fun logout() { post("logout") }

    companion object {
        private const val WRONG = "Something went wrong. Try again."
        private const val MAX_BODY = 2_000_000L
        private val jsonType = "application/json".toMediaType()
        private val json = Json { ignoreUnknownKeys = true; coerceInputValues = true }
        private val userAgent = "GateKeeperApp/${BuildConfig.VERSION_NAME} (Android ${Build.VERSION.RELEASE}; ${Build.MODEL})"
            .filter { it in ' '..'~' }
        private val client = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .callTimeout(25, TimeUnit.SECONDS)
            .followRedirects(false)
            .build()
    }
}
