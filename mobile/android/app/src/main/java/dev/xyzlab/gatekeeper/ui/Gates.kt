package dev.xyzlab.gatekeeper.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.os.PersistableBundle
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import androidx.core.net.toUri
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import dev.xyzlab.gatekeeper.AppModel
import dev.xyzlab.gatekeeper.Page

@Composable
private fun Rule() {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(14.dp), Alignment.CenterVertically) {
        Box(Modifier.weight(1f).dashedTop(p.line1).size(1.dp, 2.dp))
        Txt("or", size = 15.sp, color = p.muted)
        Box(Modifier.weight(1f).dashedTop(p.line1).size(1.dp, 2.dp))
    }
}

@Composable
fun WelcomePage(model: AppModel) = GatePage(
    {
        Logo(72.dp)
        GateTitle("Where is", "your GateKeeper?")
    },
    {
        Notice(model.error)
        Field(
            "Address", model.address, { model.address = it; model.error = "" }, hint = "auth.example.com",
            keyboard = KeyboardType.Uri, action = ImeAction.Go, onDone = { model.signIn() },
        )
        GateButton(if (model.busy) "One moment" else "Continue", { model.signIn() }, Modifier.fillMaxWidth(), enabled = !model.busy)
        Rule()
        val accent = LocalPalette.current.text
        Way("Scan QR", model::scan, Modifier.fillMaxWidth(), !model.busy) { ScanMark(accent, 18.dp) }
        Link("Try demo", model::tryDemo, enabled = !model.busy)
    },
)

@Composable
fun MessagePage(first: String, second: String, text: String, bold: String = "", error: String = "", alsoBold: String = "", body: @Composable () -> Unit) = GatePage(
    {
        Logo(72.dp)
        GateTitle(first, second)
    },
    {
        Para(text, bold, alsoBold)
        Notice(error)
        body()
    },
)

@Composable
fun LoadingPage() = Backdrop(true) { Box(Modifier.fillMaxSize(), Alignment.Center) { Logo(72.dp) } }

@Composable
fun PairingPage(model: AppModel, host: String, number: String) = GatePage(
    {
        Logo(72.dp)
        GateTitle("Now look at", "the other screen")
    },
    {
        val p = LocalPalette.current
        Para("Say yes there if it shows this number.")
        Txt(
            number, Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).dashed(p.slotLine, 24.dp).padding(12.dp),
            64.sp, FontWeight.ExtraBold, p.accent, TextAlign.Center, spacing = 0.06.em,
        )
        Para("Waiting for $host", host)
        GateButton("Cancel", model::useAnotherAddress, Modifier.fillMaxWidth(), Look.Ghost)
    },
)

@Composable
fun LockedPage(model: AppModel) {
    val lock = rememberLock()
    LaunchedEffect(Unit) { lock("Unlock GateKeeper", model::unlock) }
    GatePage(
        {
            Logo(72.dp)
            GateTitle("Locked.", "Is it you?")
        },
        {
            GateButton("Unlock", { lock("Unlock GateKeeper", model::unlock) }, Modifier.fillMaxWidth())
            Link("Sign out", model::signOut)
        },
    )
}

@Composable
fun ApprovePage(model: AppModel, page: Page.Approve) {
    val name = model.panel.user.name.ifEmpty { model.panel.user.email }
    MessagePage("Sign in", "on that screen?", "The screen with the QR code will be signed in as $name. It is ${page.device} at ${page.ip}. Say yes only if you are looking at it now.", name, model.error, page.device) {
        GateButton("Yes, sign in", { model.approve(page.token) }, Modifier.fillMaxWidth(), enabled = !model.busy)
        GateButton("No", model::back, Modifier.fillMaxWidth(), Look.Ghost)
    }
}

@Composable
fun PasswordPage(model: AppModel) {
    val panel = model.panel
    var current by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    fun send() {
        if (new != again) model.error = "Passwords do not match" else model.changePassword(current, new, code)
    }
    Secret()
    GatePage(
        {
            if (!panel.mustChangePassword) Back("Back", model::back)
            if (panel.mustChangePassword) GateTitle("Set a new", "password") else GateTitle("Change your", "password")
            Para(if (panel.mustChangePassword) "The admin of ${model.address} asks ${panel.user.email} for a new password before you go on." else "You are signed out on every other device.")
        },
        {
            Notice(model.error)
            Field("Password you have now", current, { current = it }, secret = true)
            Field("New password, at least ${panel.passwordMinLength} characters", new, { new = it }, secret = true)
            Field("New password again", again, { again = it }, secret = true, action = if (panel.totp) ImeAction.Next else ImeAction.Done, onDone = ::send)
            if (panel.totp) Field("Authenticator code", code, { code = it.filter(Char::isDigit).take(6) }, keyboard = KeyboardType.NumberPassword, action = ImeAction.Done, onDone = ::send)
            GateButton("Change password", ::send, Modifier.fillMaxWidth(), enabled = !model.busy && current.isNotEmpty() && new.isNotEmpty())
            if (panel.mustChangePassword) Link("Sign out", model::signOut)
        },
    )
}

@Composable
private fun CodePage(model: AppModel, first: String, second: String, text: String, button: String, look: Look, send: (String) -> Unit) {
    var code by remember { mutableStateOf("") }
    GatePage(
        {
            Back("Back", model::back)
            Logo(72.dp)
            GateTitle(first, second)
        },
        {
            Para(text)
            Notice(model.error)
            CodeField(code, { code = it }) { send(code) }
            GateButton(button, { send(code) }, Modifier.fillMaxWidth(), look, !model.busy && code.length == 6)
        },
    )
}

@Composable
fun NewCodesPage(model: AppModel) =
    CodePage(model, "New", "recovery codes", "Your old ones stop working. Enter the code your authenticator shows now.", "Make new codes", Look.Primary, model::newCodes)

@Composable
fun TotpRemovePage(model: AppModel) =
    CodePage(model, "Remove your", "authenticator?", "Enter the code it shows now. After this you get codes by email.", "Remove", Look.Danger, model::removeTotp)

@Composable
fun QrImage(text: String) {
    val p = LocalPalette.current
    val ink = if (p.dark) p.onAccent else p.text
    val image = remember(text, ink) {
        val bits = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, mapOf(EncodeHintType.MARGIN to 0))
        Bitmap.createBitmap(bits.width, bits.height, Bitmap.Config.ARGB_8888).apply {
            for (y in 0 until bits.height) for (x in 0 until bits.width) if (bits[x, y]) setPixel(x, y, ink.toArgb())
        }.asImageBitmap()
    }
    Box(Modifier.clip(RoundedCornerShape(22.dp)).background(p.qr).padding(20.dp)) {
        Image(image, "QR code", Modifier.size(180.dp), filterQuality = FilterQuality.None)
    }
}

fun copy(context: Context, text: String) {
    val clip = ClipData.newPlainText("GateKeeper", text).apply {
        description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
    }
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
}

@Composable
fun TotpSetUpPage(model: AppModel) {
    val context = LocalContext.current
    val setup = model.totpSetup
    var code by remember { mutableStateOf("") }
    Secret()
    GatePage(
        {
            Back("Back", model::back)
            GateTitle("Add this", "to your app")
            Para("Open your authenticator here, or scan the code from another phone. Then enter the 6 digits.")
        },
        {
            Notice(model.error)
            if (setup != null) {
                GateButton("Open authenticator app", {
                    runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, setup.uri.toUri())) }
                        .onFailure { model.error = "No authenticator app found on this phone." }
                }, Modifier.fillMaxWidth())
                QrImage(setup.uri)
                Copyable(setup.secret) { copy(context, setup.secret) }
                CodeField(code, { code = it }) { model.confirmTotp(code) }
                GateButton("Turn on", { model.confirmTotp(code) }, Modifier.fillMaxWidth(), Look.Ghost, !model.busy && code.length == 6)
            }
        },
    )
}

@Composable
fun CodesPage(model: AppModel, codes: List<String>) {
    val context = LocalContext.current
    val p = LocalPalette.current
    Secret()
    GatePage(
        {
            GateTitle("Save these", "now")
            Para("Each code works once. They are not shown again.")
        },
        {
            Grid(codes.size, 2, 10.dp) { i, m ->
                Txt(
                    codes[i], m.clip(RoundedCornerShape(14.dp)).background(p.slot).padding(6.dp, 13.dp),
                    15.sp, align = TextAlign.Center, family = FontFamily.Monospace,
                )
            }
            GateButton("I saved them", model::back, Modifier.fillMaxWidth())
            GateButton("Copy all", { copy(context, codes.joinToString("\n")) }, Modifier.fillMaxWidth(), Look.Ghost)
        },
    )
}

@Composable
fun SignedInPages(model: AppModel) {
    when (val page = model.pages.last()) {
        Page.Home -> HomePage(model)
        Page.Security -> SecurityPage(model)
        Page.Devices -> DevicesPage(model)
        Page.Ask -> AskPage(model)
        Page.Profile -> ProfilePage(model)
        Page.About -> AboutPage(model)
        Page.Password -> PasswordPage(model)
        Page.TotpSetUp -> TotpSetUpPage(model)
        Page.NewCodes -> NewCodesPage(model)
        Page.TotpRemove -> TotpRemovePage(model)
        is Page.ShowCodes -> CodesPage(model, page.codes)
        is Page.Approve -> ApprovePage(model, page)
        Page.Approved -> MessagePage("Done.", "It is signed in.", "The other screen goes on by itself.") {
            GateButton("Back to Home", { model.go(Page.Home) }, Modifier.fillMaxWidth())
        }
        is Page.WrongCode -> MessagePage("Not", "your GateKeeper", "This code is from ${page.host}. You are signed in to ${model.address}.", page.host) {
            GateButton("Scan again", model::scanAgain, Modifier.fillMaxWidth())
            GateButton("Back", model::back, Modifier.fillMaxWidth(), Look.Ghost)
        }
    }
}
