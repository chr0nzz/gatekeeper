package dev.xyzlab.gatekeeper

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.browser.auth.AuthTabIntent
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.lifecycle.compose.LifecycleStartEffect
import dev.xyzlab.gatekeeper.ui.GateButton
import dev.xyzlab.gatekeeper.ui.GateTheme
import dev.xyzlab.gatekeeper.ui.LoadingPage
import dev.xyzlab.gatekeeper.ui.LockedPage
import dev.xyzlab.gatekeeper.ui.Look
import dev.xyzlab.gatekeeper.ui.MessagePage
import dev.xyzlab.gatekeeper.ui.PairingPage
import dev.xyzlab.gatekeeper.ui.ScanPage
import dev.xyzlab.gatekeeper.ui.SignedInPages
import dev.xyzlab.gatekeeper.ui.WelcomePage
import dev.xyzlab.gatekeeper.ui.isDark

class MainActivity : ComponentActivity() {
    private val model: AppModel by viewModels()
    private val authTab = AuthTabIntent.registerActivityResultLauncher(this) { result ->
        if (result.resultCode == AuthTabIntent.RESULT_OK) result.resultUri?.let(model::returned)
    }

    private val localNetwork = registerForActivityResult(ActivityResultContracts.RequestPermission()) { model.localNetworkAnswered() }

    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) handle(intent)
        setContent {
            val dark = isDark(model.theme)
            LaunchedEffect(dark) {
                val clear = android.graphics.Color.TRANSPARENT
                val style = if (dark) SystemBarStyle.dark(clear) else SystemBarStyle.light(clear, clear)
                enableEdgeToEdge(style, style)
                window.isNavigationBarContrastEnforced = false
            }
            GateTheme(dark) { Screens() }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(intent: Intent) {
        if (intent.action == Intent.ACTION_VIEW) intent.data?.let(model::returned)
        if (BuildConfig.DEBUG && intent.getBooleanExtra("demo", false)) {
            intent.getStringExtra("theme")?.let(model::chooseTheme)
            model.plain = intent.getBooleanExtra("plain", false)
            model.tryDemo()
            when (intent.getStringExtra("page")) {
                "security" -> model.go(Page.Security)
                "devices" -> model.go(Page.Devices)
                "ask" -> model.go(Page.Ask)
                "about" -> model.go(Page.About)
                "profile" -> model.go(Page.Profile)
                "newcodes" -> model.go(Page.NewCodes)
                "approve" -> model.go(Page.Approve("demo", "Firefox · Linux", "10.0.1.40"))
                "scan" -> model.scan()
            }
        }
    }

    @Composable
    private fun Screens() {
        LifecycleStartEffect(Unit) {
            model.shown()
            onStopOrDispose { if (!isChangingConfigurations) model.hidden() }
        }
        LaunchedEffect(model.lock, model.locked) { setRecentsScreenshotEnabled(!model.lock) }
        LaunchedEffect(model.signInUrl) {
            model.signInUrl?.let { url ->
                model.signInShown()
                runCatching { AuthTabIntent.Builder().build().launch(authTab, url, AppModel.SCHEME) }
                    .onFailure { model.error = "No browser found on this device." }
            }
        }
        LaunchedEffect(model.localNetwork) {
            if (model.askLocalNetworkOnce()) localNetwork.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
        }
        LaunchedEffect(model.openUrl) {
            model.openUrl?.let { opening ->
                model.openShown()
                if (opening.browser) showInBrowser(opening.url) else show(opening.url)
            }
        }
        BackHandler(model.scanning) { model.stopScan() }
        BackHandler(!model.scanning && !model.locked && model.gate == Gate.Panel && model.pages.size > 1) { model.back() }
        BackHandler(!model.scanning && model.gate !in listOf(Gate.Welcome, Gate.Panel, Gate.Loading)) { if (!model.signedIn) model.useAnotherAddress() }
        val gate = model.gate
        when {
            model.locked -> LockedPage(model)
            model.scanning -> ScanPage(model)
            else -> when (gate) {
                Gate.Welcome -> WelcomePage(model)
                Gate.Loading -> LoadingPage()
                Gate.Panel -> SignedInPages(model)
                is Gate.ConfirmServer -> MessagePage("Sign in", "to ${gate.host}?", "Say yes only if this is your GateKeeper.", error = model.error) {
                    GateButton(if (model.busy) "One moment" else "Yes, go on", { model.pair(gate.code) }, Modifier.fillMaxWidth(), enabled = !model.busy)
                    GateButton("No", model::useAnotherAddress, Modifier.fillMaxWidth(), Look.Ghost)
                }
                is Gate.ConfirmAccount -> MessagePage("Is this", "you?", "You will be signed in to ${gate.host} as ${gate.email}.", gate.email, model.error) {
                    GateButton(if (model.busy) "One moment" else "Yes, that is me", { model.confirmAccount(gate) }, Modifier.fillMaxWidth(), enabled = !model.busy)
                    GateButton("No", model::useAnotherAddress, Modifier.fillMaxWidth(), Look.Ghost)
                }
                is Gate.Pairing -> PairingPage(model, gate.host, gate.number)
                is Gate.TooOld -> MessagePage("Update", "GateKeeper first", "${gate.host} runs a version that does not know the app yet. Ask your admin to update it.", gate.host, model.error) {
                    GateButton("Try again", { model.signIn() }, Modifier.fillMaxWidth(), enabled = !model.busy)
                    GateButton("Use another address", model::useAnotherAddress, Modifier.fillMaxWidth(), Look.Ghost)
                }
                is Gate.NoAnswer -> MessagePage("No answer", "from ${gate.host}", "Check your connection or VPN. You are still signed in.") {
                    GateButton("Try again", model::retry, Modifier.fillMaxWidth())
                    GateButton("Sign out", model::signOut, Modifier.fillMaxWidth(), Look.Ghost)
                }
                is Gate.Ended -> MessagePage("Signed out", "of ${gate.host}", "Your session ended or was signed out on another device.", error = model.error) {
                    GateButton("Sign in again", { model.signIn(true) }, Modifier.fillMaxWidth(), enabled = !model.busy)
                    GateButton("Use another address", model::useAnotherAddress, Modifier.fillMaxWidth(), Look.Ghost)
                }
            }
        }
    }

    /** Names the browser, so that an installed web app does not take the link. */
    private fun showInBrowser(url: Uri) {
        val view = Intent(Intent.ACTION_VIEW, url).addCategory(Intent.CATEGORY_BROWSABLE).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val any = Intent(Intent.ACTION_VIEW, Uri.fromParts("https", "", null)).addCategory(Intent.CATEGORY_BROWSABLE)
        val name = packageManager.resolveActivity(any, PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo?.packageName
        runCatching { startActivity(Intent(view).setPackage(name?.takeIf { it != "android" })) }
            .recoverCatching { startActivity(view) }
            .onFailure { model.error = "No browser found on this device." }
    }

    private fun show(url: Uri) {
        runCatching { CustomTabsIntent.Builder().setShowTitle(true).build().launchUrl(this, url) }
            .recoverCatching { startActivity(Intent(Intent.ACTION_VIEW, url)) }
            .onFailure { model.error = "No browser found on this device." }
    }
}
