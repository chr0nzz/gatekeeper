package dev.xyzlab.gatekeeper.data

class DemoApi : GateApi {
    private val now = System.currentTimeMillis() / 1000
    private var name = "Sam Rivers"
    private var totp = true
    private var recovery = 5
    private var passkeys = listOf(Passkey("p1", "Phone", now - 4_000_000, now - 7_200))
    private var devices = listOf(
        Device("d1", "GateKeeper app · Android", "10.0.1.31", now, true),
        Device("d2", "Chrome · Windows", "10.0.1.20", now - 7_200),
        Device("d3", "Safari · macOS", "10.0.1.22", now - 90_000),
    )
    private var accounts = listOf(Account("github", "GitHub", "a1", "sam@example.com"), Account("google", "Google"))
    private val apps = listOf("Photos", "Files", "Recipes", "Movies", "Notes", "Music", "Budget").map { AppItem(it, it) }
    private var others = listOf(AppItem("Books", "Books"), AppItem("Garage", "Garage", requested = true), AppItem("Wiki", "Wiki"))

    private fun security(): Security {
        val codes = if (totp) minOf(6, (recovery * 6 + 7) / 8) else 0
        val sides = listOf(if (passkeys.isEmpty()) 0 else 6, if (totp) 6 else 0, 6, codes)
        val open = sides.count { it < 6 }
        val (hint, label, next) = when {
            passkeys.isEmpty() -> Triple("A passkey would close a side. It is the safest way to sign in.", "Add a passkey", "passkey")
            !totp -> Triple("An authenticator app would close two sides.", "Set up an authenticator", "totp")
            codes < 6 -> Triple("New recovery codes would close the ring.", "Get new recovery codes", "codes")
            else -> Triple("Nothing to do here.", "", "")
        }
        return Security(
            passkeys, totp, true, if (totp) recovery else 0, 8, sides,
            listOf("Locked tight.", "Nearly locked tight.", "Half locked.", "Barely locked.", "Not locked.")[open],
            listOf("Every side closed.", "One side open.", "Two sides open.", "Three sides open.", "Every side open.")[open],
            hint, label, next,
        )
    }

    private fun checkCode(code: String) {
        if (code.length != 6) throw ApiException.Refused("Enter 6 digits. In the demo any 6 digits work.")
    }

    private val codes = listOf("7KQ2M9XD", "P4VN8RTC", "H6WJ2LFA", "9ZBE5GYU", "C3SM7NKQ", "X8DR4TPV", "L2FH6WJA", "U5GY9ZBE")

    override suspend fun state() = PanelState(
        User("demo", name, name.substringBefore(' ').ifEmpty { "sam" }, "sam@example.com"),
        false, 12, totp, apps, others, devices, accounts, security(),
    )

    override suspend fun setName(name: String) { this.name = name.trim() }
    override suspend fun fetchAvatar() = throw ApiException.Refused("Gravatar has no picture for sam@example.com.")
    override suspend fun ask(key: String) { others = others.map { if (it.key == key) it.copy(requested = true) else it } }
    override suspend fun openLink(kind: String, id: String): String? = null
    override suspend fun changePassword(current: String, new: String, code: String) {
        if (new.length < 12) throw ApiException.Refused("password must be at least 12 characters")
        devices = devices.filter { it.current }
    }
    override suspend fun checkQr(token: String) = QrAsker("Firefox · Linux", "10.0.1.40")
    override suspend fun approveQr(token: String) {
        devices = devices + Device("d${devices.size + 9}", "Firefox · Linux", "10.0.1.40", System.currentTimeMillis() / 1000)
    }
    override suspend fun beginTotp() = TotpSetup("JBSWY3DPEHPK3PXP", "otpauth://totp/GateKeeper:sam@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GateKeeper")
    override suspend fun confirmTotp(secret: String, code: String): List<String> { checkCode(code); totp = true; recovery = 8; return codes }
    override suspend fun newCodes(code: String): List<String> { checkCode(code); recovery = 8; return codes }
    override suspend fun removeTotp(code: String) { checkCode(code); totp = false }
    override suspend fun removePasskey(id: String) { passkeys = passkeys.filter { it.id != id } }
    override suspend fun signOutDevice(id: String) { devices = devices.filter { it.id != id } }
    override suspend fun signOutOthers() { devices = devices.filter { it.current } }
    override suspend fun disconnect(id: String) { accounts = accounts.map { if (it.id == id) it.copy(id = "", email = "") else it } }
    override suspend fun logout() = Unit
}
