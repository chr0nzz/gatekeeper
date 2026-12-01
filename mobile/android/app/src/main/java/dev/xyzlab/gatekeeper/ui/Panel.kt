package dev.xyzlab.gatekeeper.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import coil3.compose.AsyncImage
import dev.xyzlab.gatekeeper.AppModel
import dev.xyzlab.gatekeeper.BuildConfig
import dev.xyzlab.gatekeeper.Page
import dev.xyzlab.gatekeeper.data.Security

private class Ask(val title: String, val yes: String, val run: () -> Unit)

@Composable
private fun Kicker(text: String) = Txt(text, size = 15.5.sp, weight = FontWeight.SemiBold, color = LocalPalette.current.accent)

@Composable
private fun HomeKicker(model: AppModel) = Back("Home", model::back, color = LocalPalette.current.accent)

@Composable
private fun Avatar(model: AppModel) {
    val user = model.panel.user
    if (user.hasAvatar) AsyncImage(
        "${model.base}/avatar/${user.id}?v=${model.avatarVersion}", null,
        Modifier.size(72.dp).clip(RoundedCornerShape(22.dp)), contentScale = ContentScale.Crop,
    )
}

@Composable
private fun Slots(s: Security, columns: Int, onClick: (() -> Unit)?) {
    val items = listOf(
        Triple("Passkeys", if (s.passkeys.isEmpty()) "None" else "${s.passkeys.size} added", s.passkeys.isNotEmpty()),
        Triple("Authenticator", if (s.totp) "On" else "Off", s.totp),
        Triple("Password", if (s.password) "Set" else "Not set", s.password),
        Triple("Recovery", if (s.totp) "${s.recovery} of ${s.recoveryTotal} left" else "None", s.totp && s.recovery >= s.recoveryTotal - 1),
    )
    Grid(4, columns, 11.dp) { i, m -> SlotBox(items[i].first, items[i].second, items[i].third, m, onClick) }
}

@Composable
fun HomePage(model: AppModel) {
    val p = LocalPalette.current
    val panel = model.panel
    val rows = panel.devices.sortedByDescending { it.current }.take(3).map<_, @Composable RowScope.() -> Unit> { d ->
        {
            if (d.current) {
                RowText("This device", d.name)
                Txt("Now", size = 15.sp, color = p.muted)
            } else {
                RowText(d.name, timeAgo(d.lastSeen))
                Link("Sign out", { model.signOutDevice(d.id) })
            }
        }
    } + if (panel.devices.size > 3) listOf<@Composable RowScope.() -> Unit>({
        RowText("", "${panel.devices.size} devices in all")
        Link("See them", { model.go(Page.Devices) })
    }) else emptyList()
    PanelPage(
        model, Page.Home, { Kicker(panel.user.email) }, "Hi ${panel.user.firstName}.", "Where to?",
        if (panel.apps.isEmpty()) "You have no apps yet." else "Tap an app to open it.",
        { Avatar(model) },
        {
            Rows(rows)
            GateButton("Edit profile", { model.go(Page.Profile) }, look = Look.Ghost, big = false)
        },
        long = panel.apps.size > 9,
    ) { columns ->
        val extra = if (panel.others.isEmpty()) 0 else 1
        if (panel.apps.size + extra == 0) Column(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(20.dp)).dashed(p.line1, 20.dp).heightIn(min = 160.dp).padding(18.dp),
            Arrangement.Center, Alignment.CenterHorizontally,
        ) {
            Txt("No apps yet", size = 17.sp, weight = FontWeight.Bold)
            Txt("An admin gives you keys to apps.", color = p.muted, size = 14.5.sp, align = TextAlign.Center)
        }
        BoxWithConstraints {
            val small = maxWidth / columns < 150.dp
            val shape = RoundedCornerShape(if (small) 22.dp else 30.dp)
            val height = if (small) 120.dp else 170.dp
            Grid(panel.apps.size + extra, columns, if (small) 11.dp else 14.dp) { i, m ->
                val app = panel.apps.getOrNull(i)
                if (app != null) Column(
                    m.clip(shape).background(p.slot).border(2.dp, p.slotLine, shape)
                        .clickable(!model.busy, role = Role.Button) { model.open("app", app.key) }.heightIn(min = height).padding(6.dp, 12.dp),
                    Arrangement.spacedBy(if (small) 9.dp else 13.dp, Alignment.CenterVertically), Alignment.CenterHorizontally,
                ) {
                    AppTile(app, model.base, if (small) 54.dp else 76.dp)
                    Txt(app.name, size = (if (small) 14 else 18).sp, weight = FontWeight.Bold, align = TextAlign.Center, maxLines = 2)
                } else Column(
                    m.clip(shape).dashed(p.line1, if (small) 22.dp else 30.dp).clickable(role = Role.Button) { model.go(Page.Ask) }
                        .heightIn(min = height).padding(6.dp, 12.dp),
                    Arrangement.spacedBy(9.dp, Alignment.CenterVertically), Alignment.CenterHorizontally,
                ) {
                    KeyHole(30.dp, p.line1)
                    Txt("Ask for\nanother app", size = (if (small) 14 else 16).sp, weight = FontWeight.SemiBold, color = p.muted, align = TextAlign.Center)
                }
            }
        }
        Slots(panel.security, if (columns >= 4) 4 else 2) { model.go(Page.Security) }
    }
}

@Composable
fun SecurityPage(model: AppModel) {
    val p = LocalPalette.current
    val s = model.panel.security
    var ask by remember { mutableStateOf<Ask?>(null) }
    fun next(action: String) = when (action) {
        "passkey" -> model.open("passkey")
        "totp" -> model.go(Page.TotpSetUp)
        else -> model.go(Page.NewCodes)
    }
    val rows = s.passkeys.map<_, @Composable RowScope.() -> Unit> { k ->
        {
            RowText(k.name, "passkey, " + if (k.lastUsed == 0L) "added ${timeAgo(k.created)}" else "used ${timeAgo(k.lastUsed)}")
            Link("Remove", { ask = Ask("Remove the passkey ${k.name}?", "Remove") { model.removePasskey(k.id) } }, bad = true)
        }
    } + listOf<@Composable RowScope.() -> Unit>(
        {
            RowText("Authenticator")
            if (s.totp) {
                Link("New codes", { model.go(Page.NewCodes) })
                Link("Remove", { model.go(Page.TotpRemove) }, bad = true)
            } else Link("Set up", { model.go(Page.TotpSetUp) })
        },
        {
            RowText("Password")
            if (s.password) Link("Change", { model.go(Page.Password) }) else Txt("Not set", size = 15.sp, color = p.muted)
        },
    )
    PanelPage(
        model, Page.Security, { Kicker("Security") }, s.headline, s.open, s.hint,
        details = {
            Rows(rows)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (s.next.isNotEmpty()) GateButton(s.nextLabel, { next(s.next) }, big = false, enabled = !model.busy)
                if (s.passkeys.isNotEmpty()) GateButton("Add a passkey", { model.open("passkey") }, look = Look.Ghost, big = false, enabled = !model.busy)
            }
        },
    ) { columns ->
        Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(16.dp), Alignment.CenterHorizontally) {
            LockRing(s.sides, "${s.headline} ${s.open}", Modifier.widthIn(max = 330.dp).fillMaxWidth(0.62f).aspectRatio(1f))
            Slots(s, if (columns >= 4) 4 else 2, null)
        }
    }
    ask?.let { a -> Dialog(a.title, a.yes, a.run) { ask = null } }
}

@Composable
fun DevicesPage(model: AppModel) {
    val p = LocalPalette.current
    val panel = model.panel
    var ask by remember { mutableStateOf<Ask?>(null) }
    val n = panel.devices.size
    PanelPage(
        model, Page.Devices, { Kicker("Devices and accounts") },
        if (n == 1) "1 device." else "$n devices.", if (n == 1) "Just this one." else "All yours?",
        "If you do not know one, sign it out and change your password.",
        long = n + panel.accounts.size > 6,
        details = {
            if (n > 1) GateButton("Sign out the others", { ask = Ask("Sign out on every other device?", "Sign out", model::signOutOthers) }, look = Look.Danger, big = false)
        },
    ) {
        Txt("Signed in on", size = 19.sp, weight = FontWeight.Bold)
        for (d in panel.devices.sortedByDescending { it.current }) {
            if (d.current) WideSlot("This device", listOf(d.name, d.ip).filter { it.isNotEmpty() }.joinToString(", "), SlotState.On) { Txt("You", size = 15.sp, color = p.onAccent) }
            else WideSlot(d.name, listOf(d.ip, timeAgo(d.lastSeen)).filter { it.isNotEmpty() }.joinToString(", "), SlotState.Soft) { Link("Sign out", { model.signOutDevice(d.id) }) }
        }
        if (panel.accounts.isNotEmpty()) {
            Txt("Connected accounts", Modifier.padding(top = 10.dp), 19.sp, FontWeight.Bold)
            for (a in panel.accounts) {
                if (a.id.isEmpty()) WideSlot(a.label, "Not connected", SlotState.Empty) { Link("Connect", { model.open("connect", a.provider) }) }
                else WideSlot(a.label, a.email, SlotState.Soft) {
                    if (a.last) Txt("Your only way in", size = 14.sp, color = p.muted) else Link("Disconnect", { ask = Ask("Disconnect ${a.label}?", "Disconnect") { model.disconnect(a.id) } })
                }
            }
        }
    }
    ask?.let { a -> Dialog(a.title, a.yes, a.run) { ask = null } }
}

@Composable
fun AskPage(model: AppModel) {
    val p = LocalPalette.current
    PanelPage(model, Page.Ask, { HomeKicker(model) }, "Ask for", "a key.", "An admin gets your request.", long = model.panel.others.size > 9) {
        Rows(model.panel.others.map { app ->
            {
                AppTile(app, model.base, 38.dp)
                RowText(app.name)
                if (app.requested) Txt("Asked", size = 15.sp, color = p.muted) else Link("Ask", { model.ask(app.key) }, enabled = !model.busy)
            }
        })
    }
}

@Composable
fun ProfilePage(model: AppModel) {
    val p = LocalPalette.current
    val user = model.panel.user
    var name by remember { mutableStateOf(user.name) }
    PanelPage(
        model, Page.Profile, { HomeKicker(model) }, "Your", "profile.",
        "Your name and picture are shown to admins and to apps that ask for them.", { Avatar(model) },
        {
            Rows(listOf({
                RowText("Picture", "from Gravatar")
                Link(if (user.hasAvatar) "Get it again" else "Use it", model::fetchAvatar, enabled = !model.busy)
            }))
        },
    ) {
        Column(Modifier.widthIn(max = 640.dp), Arrangement.spacedBy(16.dp)) {
            Field("Name", name, { name = it }, capitals = KeyboardCapitalization.Words, action = ImeAction.Done, onDone = { model.saveName(name) })
            Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
                Txt("Email", size = 14.5.sp, weight = FontWeight.Medium, color = p.muted)
                Txt(user.email, size = 14.sp, family = FontFamily.Monospace)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                GateButton("Save", { model.saveName(name) }, enabled = !model.busy, big = false)
                GateButton("Cancel", model::back, look = Look.Ghost, big = false)
            }
        }
    }
}

@Composable
fun AboutPage(model: AppModel) {
    val context = LocalContext.current
    val font = remember { context.assets.open("OFL.txt").bufferedReader().readText() }
    val notices = remember { context.assets.open("NOTICES.txt").bufferedReader().readText() }
    PanelPage(model, Page.About, { HomeKicker(model) }, "GateKeeper", BuildConfig.VERSION_NAME, "Free and open source. github.com/chr0nzz/gatekeeper", long = true) {
        Txt("Licences", size = 19.sp, weight = FontWeight.Bold)
        Txt(notices, size = 13.5.sp, color = LocalPalette.current.muted)
        Txt("Schibsted Grotesk", size = 17.sp, weight = FontWeight.Bold)
        Box { Txt(font, size = 12.5.sp, color = LocalPalette.current.muted) }
    }
}
