package dev.xyzlab.gatekeeper

import android.Manifest
import android.app.Application
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.net.toUri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.xyzlab.gatekeeper.data.ApiException
import dev.xyzlab.gatekeeper.data.DemoApi
import dev.xyzlab.gatekeeper.data.GateApi
import dev.xyzlab.gatekeeper.data.HttpApi
import dev.xyzlab.gatekeeper.data.PanelState
import dev.xyzlab.gatekeeper.data.PendingSignIn
import dev.xyzlab.gatekeeper.data.Scanned
import dev.xyzlab.gatekeeper.data.Store
import dev.xyzlab.gatekeeper.data.TotpSetup
import dev.xyzlab.gatekeeper.data.challengeOf
import dev.xyzlab.gatekeeper.data.hostOf
import dev.xyzlab.gatekeeper.data.isLocal
import dev.xyzlab.gatekeeper.data.isOtpLink
import dev.xyzlab.gatekeeper.data.normaliseAddress
import dev.xyzlab.gatekeeper.data.randomText
import dev.xyzlab.gatekeeper.data.readCode
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetAddress

sealed interface Gate {
    data object Welcome : Gate
    data class TooOld(val host: String) : Gate
    data class ConfirmServer(val host: String, val code: Scanned.Pair) : Gate
    data class ConfirmAccount(val host: String, val email: String, val base: String, val secret: String) : Gate
    data class Pairing(val host: String, val number: String, val base: String, val secret: String) : Gate
    data object Loading : Gate
    data class NoAnswer(val host: String) : Gate
    data class Ended(val host: String) : Gate
    data object Panel : Gate
}

sealed interface Page {
    data object Home : Page
    data object Security : Page
    data object Devices : Page
    data object Ask : Page
    data object Profile : Page
    data object Password : Page
    data object TotpSetUp : Page
    data object NewCodes : Page
    data object TotpRemove : Page
    data object About : Page
    data class ShowCodes(val codes: List<String>) : Page
    data class Approve(val token: String, val device: String, val ip: String) : Page
    data object Approved : Page
    data class WrongCode(val host: String) : Page
}

class Opening(val url: Uri, val browser: Boolean)

val tabs = listOf(Page.Home, Page.Security, Page.Devices)

class AppModel(application: Application) : AndroidViewModel(application) {
    private val store = Store(application)
    private var api: GateApi? = null
    private var pairing: Job? = null
    private var refreshing: Job? = null
    private var running: Job? = null
    private var turn = 0
    private var hiddenAt = 0L
    private val background = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    var gate by mutableStateOf<Gate>(Gate.Welcome)
        private set
    var panel by mutableStateOf(PanelState())
        private set
    val pages = mutableStateListOf<Page>(Page.Home)
    var address by mutableStateOf(store.base?.let(::hostOf) ?: "")
    var error by mutableStateOf("")
    var notice by mutableStateOf("")
    var busy by mutableStateOf(false)
        private set
    var scanning by mutableStateOf(false)
        private set
    var scanError by mutableStateOf("")
        private set
    var totpSetup by mutableStateOf<TotpSetup?>(null)
        private set
    var signInUrl by mutableStateOf<Uri?>(null)
        private set
    var openUrl by mutableStateOf<Opening?>(null)
        private set
    var browser by mutableStateOf(store.browser)
        private set
    var theme by mutableStateOf(store.theme)
        private set
    var lock by mutableStateOf(store.lock)
        private set
    var locked by mutableStateOf(store.lock && store.token != null)
        private set
    var localNetwork by mutableStateOf<CompletableDeferred<Unit>?>(null)
        private set
    var plain = false
    var avatarVersion by mutableStateOf(0)
        private set

    val demo get() = api is DemoApi
    val base get() = if (demo) "" else store.base.orEmpty()
    val signedIn get() = api != null
    private val host get() = if (demo) "auth.example.com" else hostOf(base)

    init {
        val token = store.token
        val base = store.base
        if (token != null && base != null) {
            api = HttpApi(base, token)
            gate = Gate.Loading
        }
    }

    fun chooseTheme(value: String) { theme = value; store.theme = value }
    fun chooseLock(value: Boolean) { lock = value; store.lock = value }
    fun chooseBrowser(value: Boolean) { browser = value; store.browser = value }
    fun unlock() { locked = false }

    fun shown() {
        if (lock && signedIn && !demo && hiddenAt != 0L && SystemClock.elapsedRealtime() - hiddenAt > 60_000) {
            locked = true
            openUrl = null
        }
        hiddenAt = 0L
        if (signedIn) refresh()
    }

    fun hidden() { hiddenAt = SystemClock.elapsedRealtime() }

    private fun run(after: () -> Unit = {}, work: suspend () -> Unit) {
        if (busy) return
        busy = true
        error = ""
        val from = api
        val mine = ++turn
        running = viewModelScope.launch {
            try {
                work()
                if (api === from) after()
            } catch (e: ApiException) {
                if (api === from) failed(e)
            } finally {
                if (turn == mine) busy = false
            }
        }
    }

    private fun failed(e: ApiException) {
        when (e) {
            is ApiException.SignedOut -> if (signedIn) ended()
            is ApiException.NoAnswer -> error = "No answer from ${host.ifEmpty { address }}. Check your connection or VPN."
            else -> error = e.message.orEmpty()
        }
    }

    private fun ended() {
        val host = host
        forget()
        gate = Gate.Ended(host)
    }

    private fun forget() {
        refreshing?.cancel()
        running?.cancel()
        turn++
        busy = false
        openUrl = null
        pairing?.cancel()
        store.pending = null
        store.token = null
        api = null
        panel = PanelState()
        locked = false
        scanning = false
        totpSetup = null
        error = ""
        notice = ""
        reset()
    }

    private fun reset() {
        pages.clear()
        pages.add(Page.Home)
    }

    fun useAnotherAddress() {
        pairing?.cancel()
        store.pending = null
        if (signedIn) return
        when (val g = gate) {
            is Gate.ConfirmAccount -> refuse(g.base, g.secret)
            is Gate.Pairing -> refuse(g.base, g.secret)
            else -> {}
        }
        running?.cancel()
        turn++
        busy = false
        error = ""
        gate = Gate.Welcome
    }

    private fun refuse(base: String, secret: String) {
        background.launch { runCatching { HttpApi(base).refusePairing(secret) } }
    }

    fun signIn(again: Boolean = false) {
        val base = normaliseAddress(if (again) store.base.orEmpty() else address)
        if (base == null) {
            error = "Enter an address like auth.example.com."
            return
        }
        run {
            val info = lookUp(base) ?: return@run
            val pending = PendingSignIn(info, randomText(), randomText(16), System.currentTimeMillis())
            store.pending = pending
            signInUrl = "$info/app/authorize".toUri().buildUpon()
                .appendQueryParameter("challenge", challengeOf(pending.verifier))
                .appendQueryParameter("state", pending.state).build()
        }
    }

    /** Android 17 hides devices on the local network until the person allows it. */
    private suspend fun askLocalNetwork(base: String) {
        if (Build.VERSION.SDK_INT < 37) return
        if (getApplication<Application>().checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED) return
        val local = withContext(Dispatchers.IO) {
            runCatching { InetAddress.getAllByName(base.toUri().host).any(::isLocal) }.getOrDefault(false)
        }
        if (local) CompletableDeferred<Unit>().let { localNetwork = it; it.await() }
    }

    private var localNetworkAsked: CompletableDeferred<Unit>? = null

    fun askLocalNetworkOnce(): Boolean {
        val now = localNetwork ?: return false
        return (localNetworkAsked !== now).also { localNetworkAsked = now }
    }

    fun localNetworkAnswered() {
        localNetwork?.complete(Unit)
        localNetwork = null
    }

    private suspend fun lookUp(base: String): String? {
        askLocalNetwork(base)
        try {
            val info = HttpApi(base).info()
            return normaliseAddress(info.url) ?: base
        } catch (_: ApiException.TooOld) {
            gate = Gate.TooOld(hostOf(base))
        } catch (_: ApiException.NotGateKeeper) {
            error = "No GateKeeper at ${hostOf(base)}. Check the address."
        } catch (_: ApiException.NoAnswer) {
            error = "No answer from ${hostOf(base)}. Check the address, your connection or VPN."
        }
        return null
    }

    fun signInShown() { signInUrl = null }
    fun openShown() { openUrl = null }

    fun returned(uri: Uri) {
        val pending = store.pending ?: return
        if (busy) return
        if (signedIn || System.currentTimeMillis() - pending.at !in 0..SIGN_IN_TIME) {
            store.pending = null
            return
        }
        if (uri.isOpaque || uri.scheme != SCHEME || uri.host != "signed-in" || uri.getQueryParameter("state") != pending.state) return
        store.pending = null
        val code = uri.getQueryParameter("code") ?: return
        run { start(pending.base, HttpApi(pending.base).redeem(code, pending.verifier)) }
    }

    private fun start(base: String, token: String) {
        pairing?.cancel()
        store.signIn(base, token)
        address = hostOf(base)
        api = HttpApi(base, token)
        reset()
        gate = Gate.Loading
        refresh()
    }

    fun tryDemo() {
        if (busy) return
        pairing?.cancel()
        store.pending = null
        error = ""
        api = DemoApi()
        reset()
        gate = Gate.Loading
        refresh()
    }

    fun signOut() {
        val old = api
        val wasDemo = demo
        forget()
        gate = Gate.Welcome
        if (old != null && !wasDemo) viewModelScope.launch {
            val told = withContext(NonCancellable + Dispatchers.IO) { runCatching { old.logout() } }
            if (told.exceptionOrNull() is ApiException.NoAnswer && gate == Gate.Welcome) error = "Signed out here, but your server did not answer. Sign this phone out under Devices on the web."
        }
    }

    fun refresh() {
        val api = api ?: return
        if (refreshing?.isActive == true) return
        refreshing = viewModelScope.launch {
            try {
                load(api)
            } catch (e: ApiException) {
                if (this@AppModel.api !== api) return@launch
                when {
                    e is ApiException.SignedOut -> ended()
                    gate != Gate.Panel -> gate = Gate.NoAnswer(host)
                }
            }
        }
    }

    private suspend fun load(from: GateApi) {
        val fresh = from.state()
        if (api !== from) return
        panel = fresh
        gate = Gate.Panel
        if (fresh.mustChangePassword && pages.last() != Page.Password) {
            pages.clear()
            pages.add(Page.Password)
        } else if (!fresh.mustChangePassword && pages.size == 1 && pages.first() !in tabs) reset()
    }

    fun retry() {
        gate = Gate.Loading
        viewModelScope.launch {
            askLocalNetwork(base)
            refresh()
        }
    }

    private fun change(after: () -> Unit = {}, work: suspend (GateApi) -> Unit) {
        val api = api ?: return
        run(after) {
            work(api)
            load(api)
        }
    }

    fun go(page: Page) {
        error = ""
        notice = ""
        if (page in tabs) {
            pages.clear()
            if (page != Page.Home) pages.add(Page.Home)
        }
        pages.add(page)
        if (page == Page.TotpSetUp) beginTotp()
        if (page in tabs) refresh()
    }

    fun back() {
        error = ""
        if (pages.size > 1) pages.removeAt(pages.lastIndex)
    }

    private fun done(text: String) {
        back()
        notice = text
    }

    private fun beginTotp() {
        totpSetup = null
        val api = api ?: return
        run {
            val setup = api.beginTotp()
            if (!isOtpLink(setup.uri)) throw ApiException.Refused("Something went wrong. Try again.")
            if (this.api === api) totpSetup = setup
        }
    }

    fun saveName(name: String) = change({ done("Name saved.") }) { it.setName(name) }
    fun fetchAvatar() = change({ avatarVersion++; notice = "Picture saved." }) { it.fetchAvatar() }
    fun ask(key: String) = change { it.ask(key) }
    fun removePasskey(id: String) = change { it.removePasskey(id) }
    fun signOutDevice(id: String) = change { it.signOutDevice(id) }
    fun signOutOthers() = change { it.signOutOthers() }
    fun disconnect(id: String) = change { it.disconnect(id) }
    fun removeTotp(code: String) = change({ done("Authenticator removed.") }) { it.removeTotp(code) }
    fun changePassword(current: String, new: String, code: String) =
        change({ if (pages.last() == Page.Password) done("Password changed. All other sessions have been signed out.") }) { it.changePassword(current, new, code) }

    private fun showCodes(work: suspend (GateApi) -> List<String>) {
        val api = api ?: return
        run {
            val codes = work(api)
            if (this.api !== api) return@run
            back()
            pages.add(Page.ShowCodes(codes))
            runCatching { load(api) }
        }
    }

    fun confirmTotp(code: String) {
        val secret = totpSetup?.secret ?: return
        showCodes { it.confirmTotp(secret, code) }
    }

    fun newCodes(code: String) = showCodes { it.newCodes(code) }

    fun open(kind: String, id: String = "") {
        val api = api ?: return
        notice = ""
        run {
            val url = api.openLink(kind, id)
            if (this.api !== api) return@run
            if (url == null) notice = "In the demo nothing opens outside the app."
            else if (normaliseAddress(url) != base) throw ApiException.Refused("Something went wrong. Try again.")
            else if (!locked) openUrl = Opening(url.toUri(), browser && kind == "app")
        }
    }

    fun scan() { scanError = ""; scanning = true }
    fun stopScan() { scanning = false }

    fun scanned(text: String) {
        if (!scanning || busy) return
        when (val code = readCode(text)) {
            is Scanned.Pair -> if (signedIn) scanError = "You are already signed in here." else {
                scanning = false
                error = ""
                store.pending = null
                gate = Gate.ConfirmServer(hostOf(code.base), code)
            }
            is Scanned.Approve -> when {
                !signedIn -> scanError = "Sign in to the app first, then scan this code."
                !demo && code.base != base -> {
                    scanning = false
                    pages.add(Page.WrongCode(hostOf(code.base)))
                }
                else -> approveSoon(code.token)
            }
            Scanned.Unknown -> scanError = "This is not a GateKeeper code."
        }
    }

    fun sampleCode() = approveSoon("demo")

    private fun approveSoon(token: String) {
        val api = api ?: return
        scanning = false
        run {
            val asker = api.checkQr(token)
            if (this.api === api) pages.add(Page.Approve(token, asker.device, asker.ip))
        }
    }

    fun scanAgain() {
        back()
        scan()
    }

    fun approve(token: String) {
        val api = api ?: return
        run {
            api.approveQr(token)
            if (this.api !== api) return@run
            back()
            pages.add(Page.Approved)
            runCatching { load(api) }
        }
    }

    fun pair(code: Scanned.Pair) {
        run {
            val base = lookUp(code.base) ?: return@run
            if (gate !is Gate.ConfirmServer) return@run
            val api = HttpApi(base)
            val claim = api.claim(code.token)
            if (gate !is Gate.ConfirmServer) return@run refuse(base, claim.secret)
            gate = Gate.Pairing(hostOf(base), claim.number, base, claim.secret)
            pairing = viewModelScope.launch { waitForAnswer(base, api, claim.secret) }
        }
    }

    fun confirmAccount(account: Gate.ConfirmAccount) = run { start(account.base, HttpApi(account.base).confirmPairing(account.secret)) }

    private suspend fun waitForAnswer(base: String, api: HttpApi, secret: String) {
        while (true) {
            delay(2000)
            try {
                val answer = api.pollPairing(secret)
                if (answer.status == "approved") {
                    gate = Gate.ConfirmAccount(hostOf(base), answer.email, base, secret)
                    return
                }
                if (answer.status == "refused") {
                    gate = Gate.Welcome
                    error = "The other screen said no, or it took too long."
                    return
                }
            } catch (_: ApiException.NoAnswer) {
                continue
            } catch (e: ApiException) {
                gate = Gate.Welcome
                error = e.message.orEmpty()
                return
            }
        }
    }

    companion object {
        const val SIGN_IN_TIME = 600_000L
        const val SCHEME = "dev.xyzlab.gatekeeper"
    }
}
