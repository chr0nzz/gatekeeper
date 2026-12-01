package dev.xyzlab.gatekeeper.data

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class ServerInfo(
    val app: String = "",
    val api: Int = 0,
    val url: String = "",
    val name: String = "",
)

@Serializable
data class User(
    val id: String = "",
    val name: String = "",
    @SerialName("first_name") val firstName: String = "",
    val email: String = "",
    @SerialName("has_avatar") val hasAvatar: Boolean = false,
)

@Serializable
data class AppItem(val key: String, val name: String, val icon: String = "", val requested: Boolean = false)

@Serializable
data class Device(
    val id: String,
    val name: String,
    val ip: String = "",
    @SerialName("last_seen") val lastSeen: Long = 0,
    val current: Boolean = false,
)

@Serializable
data class Passkey(
    val id: String,
    val name: String,
    val created: Long = 0,
    @SerialName("last_used") val lastUsed: Long = 0,
)

@Serializable
data class Account(
    val provider: String,
    val label: String,
    val id: String = "",
    val email: String = "",
    val last: Boolean = false,
)

@Serializable
data class Security(
    val passkeys: List<Passkey> = emptyList(),
    val totp: Boolean = false,
    val password: Boolean = false,
    val recovery: Int = 0,
    @SerialName("recovery_total") val recoveryTotal: Int = 8,
    val sides: List<Int> = listOf(0, 0, 0, 0),
    val headline: String = "",
    val open: String = "",
    val hint: String = "",
    @SerialName("next_label") val nextLabel: String = "",
    val next: String = "",
)

@Serializable
data class PanelState(
    val user: User = User(),
    @SerialName("must_change_password") val mustChangePassword: Boolean = false,
    @SerialName("password_min_length") val passwordMinLength: Int = 12,
    val totp: Boolean = false,
    val apps: List<AppItem> = emptyList(),
    val others: List<AppItem> = emptyList(),
    val devices: List<Device> = emptyList(),
    val accounts: List<Account> = emptyList(),
    val security: Security = Security(),
)

@Serializable
data class PairClaim(val secret: String, val number: String)

@Serializable
data class SignInAnswer(val status: String = "", val token: String = "", val email: String = "")

@Serializable
data class QrAsker(val device: String = "", val ip: String = "")

@Serializable
data class TotpSetup(val secret: String, val uri: String)

@Serializable
data class Codes(val codes: List<String>)

@Serializable
data class OpenLink(val url: String)

@Serializable
data class ApiProblem(val error: String = "")
