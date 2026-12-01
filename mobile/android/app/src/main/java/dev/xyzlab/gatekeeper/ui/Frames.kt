package dev.xyzlab.gatekeeper.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import dev.xyzlab.gatekeeper.AppModel
import dev.xyzlab.gatekeeper.Page

@Composable
fun Backdrop(centre: Boolean, content: @Composable BoxScope.() -> Unit) {
    val p = LocalPalette.current
    Box(
        Modifier.fillMaxSize().background(p.bg0).drawBehind {
            val at = if (centre) Offset(size.width / 2, size.height * 0.45f) else Offset(size.width * 0.7f, 380.dp.toPx())
            drawRect(Brush.radialGradient(listOf(p.glow, p.bg0), at, (if (centre) 760 else 620).dp.toPx()))
        },
        content = content,
    )
}

/** A page with one column in the middle, or two side by side on a short wide screen. */
@Composable
fun GatePage(head: @Composable ColumnScope.() -> Unit, body: @Composable ColumnScope.() -> Unit) = Backdrop(true) {
    BoxWithConstraints(Modifier.fillMaxSize().safeDrawingPadding()) {
        val short = maxHeight < 500.dp && maxWidth >= 640.dp
        val tight = maxWidth < 360.dp
        val full = maxHeight
        Box(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
            Box(Modifier.fillMaxWidth().heightIn(min = full).padding(if (tight) 18.dp else 22.dp, if (tight) 12.dp else 24.dp), Alignment.Center) {
                if (short) Row(Modifier.widthIn(max = 780.dp), Arrangement.spacedBy(40.dp), Alignment.CenterVertically) {
                    Column(Modifier.weight(1f), Arrangement.spacedBy(14.dp), content = head)
                    Column(Modifier.weight(1f), Arrangement.spacedBy(12.dp), content = body)
                } else Column(Modifier.widthIn(max = 410.dp).fillMaxWidth(), Arrangement.spacedBy(if (tight) 10.dp else 16.dp)) {
                    head()
                    body()
                }
            }
        }
    }
}

@Composable
fun GateTitle(first: String, second: String) = BoxWithConstraints {
    Title(first, second, (if (maxWidth < 340.dp) 32 else 40).sp)
}

/** A panel page: the heading and the stage side by side when wide, else heading, stage, details. */
@Composable
fun PanelPage(
    model: AppModel,
    page: Page,
    kicker: @Composable () -> Unit,
    first: String,
    second: String,
    lede: String,
    picture: @Composable () -> Unit = {},
    details: @Composable ColumnScope.() -> Unit = {},
    long: Boolean = false,
    stage: @Composable ColumnScope.(columns: Int) -> Unit,
) = Backdrop(false) {
    val bottom = WindowInsets.safeDrawing.asPaddingValues().calculateBottomPadding()
    BoxWithConstraints(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Top))) {
        val wide = maxWidth >= 980.dp
        val short = maxHeight < 500.dp && maxWidth >= 640.dp
        val side = if (maxWidth < 600.dp) 20.dp else 32.dp
        val columns = if (wide || short) 3 else (maxWidth / 170.dp).toInt().coerceIn(3, 5)
        val full = maxHeight
        val titleSize = (if (short) 32 else if (wide) 56 else if (maxWidth < 600.dp) 38 else 50).sp
        val head = @Composable {
            Box(Modifier.heightIn(min = 30.dp), Alignment.CenterStart) { kicker() }
            Row(Modifier, Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
                picture()
                Title(first, second, titleSize)
            }
            if (lede.isNotEmpty()) Para(lede)
            Notice(model.error, model.notice)
        }
        key(page) {
            Column(
                Modifier.fillMaxSize().verticalScroll(rememberScrollState())
                    .padding(side, if (short) 12.dp else 20.dp).padding(bottom = bottom + if (short) 64.dp else 100.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                if (model.demo && !model.plain) DemoBar(model)
                if (wide || short) Row(
                    Modifier.widthIn(max = 1216.dp).fillMaxWidth().heightIn(min = full - (if (short) 100.dp else 190.dp)),
                    Arrangement.spacedBy(if (short) 30.dp else 70.dp), if (short || long) Alignment.Top else Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(if (short) 0.42f else 0.45f), Arrangement.spacedBy(if (short) 11.dp else 18.dp)) {
                        head()
                        details()
                    }
                    Column(Modifier.weight(0.55f), Arrangement.spacedBy(14.dp)) { stage(columns) }
                } else Column(Modifier.widthIn(max = 900.dp).fillMaxWidth(), Arrangement.spacedBy(16.dp)) {
                    head()
                    stage(columns)
                    details()
                }
            }
        }
        if (!model.panel.mustChangePassword) Box(Modifier.fillMaxSize().padding(bottom = bottom)) { Dock(model, page, short, this@BoxWithConstraints.maxWidth < 560.dp, wide) }
    }
}

@Composable
private fun DemoBar(model: AppModel) {
    val p = LocalPalette.current
    Row(
        Modifier.widthIn(max = 1216.dp).fillMaxWidth().padding(bottom = 14.dp).clip(RoundedCornerShape(16.dp)).dashed(p.warn, 16.dp)
            .clickable(role = Role.Button, onClick = model::signOut).heightIn(min = 48.dp).padding(16.dp, 8.dp),
        Arrangement.SpaceBetween, Alignment.CenterVertically,
    ) {
        Txt("Demo, nothing is sent", size = 15.sp, weight = FontWeight.SemiBold, color = p.warn)
        Txt("Leave", size = 15.sp, weight = FontWeight.SemiBold, color = p.warn)
    }
}

@Composable
private fun BoxScope.Dock(model: AppModel, page: Page, short: Boolean, narrow: Boolean, logo: Boolean) {
    val p = LocalPalette.current
    var menu by remember { mutableStateOf(false) }
    if (menu) {
        Box(Modifier.fillMaxSize().clickable(remember { MutableInteractionSource() }, null) { menu = false })
        MoreMenu(model, { menu = false }, Modifier.align(if (narrow) Alignment.BottomEnd else Alignment.BottomCenter).padding(start = 12.dp, end = 12.dp, bottom = if (short) 64.dp else 88.dp))
    }
    val current = when {
        menu -> null
        page == Page.Security || page == Page.Devices -> page
        else -> Page.Home
    }
    val shape = RoundedCornerShape(22.dp)
    Row(
        Modifier.align(Alignment.BottomCenter).padding(12.dp, if (short) 4.dp else 12.dp)
            .then(if (narrow) Modifier.fillMaxWidth() else Modifier)
            .shadow(16.dp, shape).clip(shape).background(p.bg1).border(1.dp, p.line1, shape).padding(if (short) 4.dp else 7.dp),
        Arrangement.spacedBy(3.dp), Alignment.CenterVertically,
    ) {
        val height = if (short) 40.dp else 48.dp
        if (logo) Box(Modifier.padding(end = 8.dp)) { Logo(44.dp) }
        @Composable
        fun item(text: String, on: Boolean, click: () -> Unit) {
            Box(
                Modifier.then(if (narrow) Modifier.weight(1f) else Modifier).height(height).clip(RoundedCornerShape(15.dp))
                    .background(if (on) p.accent else p.bg1).clickable(role = Role.Tab, onClick = click).semantics { selected = on }
                    .padding(horizontal = if (narrow) 2.dp else 16.dp),
                Alignment.Center,
            ) { Txt(text, size = (if (narrow) 13.5f else 15.5f).sp, weight = if (on) FontWeight.Bold else FontWeight.Medium, color = if (on) p.onAccent else p.muted, maxLines = 1) }
        }
        item("Home", current == Page.Home) { menu = false; model.go(Page.Home) }
        item("Security", current == Page.Security) { menu = false; model.go(Page.Security) }
        Box(
            Modifier.size(48.dp, height).clip(RoundedCornerShape(15.dp)).dashed(p.slotLine, 15.dp)
                .clickable(role = Role.Button) { menu = false; model.scan() }.semantics { contentDescription = "Scan a QR code" },
            Alignment.Center,
        ) { ScanMark(p.accent) }
        item("Devices", current == Page.Devices) { menu = false; model.go(Page.Devices) }
        if (logo) Box(Modifier.padding(horizontal = 6.dp).size(1.dp, 26.dp).background(p.line1))
        item("More", menu) { menu = !menu }
    }
}

@Composable
private fun MoreMenu(model: AppModel, close: () -> Unit, modifier: Modifier) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(20.dp)
    Column(
        modifier.width(290.dp).shadow(20.dp, shape).clip(shape).background(p.elev).border(1.dp, p.line1, shape)
            .clickable(remember { MutableInteractionSource() }, null) {}.verticalScroll(rememberScrollState()).padding(10.dp),
    ) {
        Column(Modifier.padding(12.dp, 6.dp)) {
            Txt(model.panel.user.email, size = 13.5.sp, color = p.muted)
            Txt(if (model.demo) "Demo" else model.address, size = 13.5.sp, color = p.muted)
        }
        Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).padding(horizontal = 12.dp), Arrangement.SpaceBetween, Alignment.CenterVertically) {
            Txt("Theme", size = 15.sp)
            Row(Modifier.clip(RoundedCornerShape(12.dp)).background(p.bg1).border(1.dp, p.line, RoundedCornerShape(12.dp)).padding(3.dp)) {
                for ((value, label) in listOf("light" to "Light", "auto" to "System", "dark" to "Dark")) {
                    val on = model.theme == value
                    Box(
                        Modifier.clip(RoundedCornerShape(9.dp)).background(if (on) p.bg3 else p.bg1).clickable(role = Role.RadioButton) { model.chooseTheme(value) }
                            .semantics { selected = on }.heightIn(min = 42.dp).padding(horizontal = 9.dp),
                        Alignment.Center,
                    ) { Txt(label, size = 13.sp, weight = FontWeight.SemiBold, color = if (on) p.accent else p.muted, lineHeight = 1.em) }
                }
            }
        }
        Toggle("Open apps in the browser", model.browser) { model.chooseBrowser(!model.browser) }
        if (!model.demo) {
            val lock = rememberLock()
            Toggle("App lock", model.lock) {
                lock(if (model.lock) "Turn off app lock" else "Turn on app lock") { model.chooseLock(!model.lock) }
            }
        }
        for ((text, click) in listOf<Pair<String, () -> Unit>>(
            "Edit profile" to { model.go(Page.Profile) },
            "About and licences" to { model.go(Page.About) },
            (if (model.demo) "Leave the demo" else "Sign out") to model::signOut,
        )) Box(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable(role = Role.Button) { close(); click() }.heightIn(min = 48.dp).padding(horizontal = 12.dp),
            Alignment.CenterStart,
        ) { Txt(text, size = 15.sp) }
    }
}

@Composable
private fun Toggle(text: String, on: Boolean, click: () -> Unit) {
    val p = LocalPalette.current
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).toggleable(on, role = Role.Switch) { click() }.heightIn(min = 48.dp).padding(horizontal = 12.dp),
        Arrangement.SpaceBetween, Alignment.CenterVertically,
    ) {
        Txt(text, Modifier.weight(1f), 15.sp)
        Box(
            Modifier.size(46.dp, 27.dp).clip(RoundedCornerShape(99.dp)).background(if (on) p.accent else p.off).padding(3.dp),
            if (on) Alignment.CenterEnd else Alignment.CenterStart,
        ) { Box(Modifier.size(21.dp).clip(RoundedCornerShape(99.dp)).background(if (on) p.onAccent else p.bg1)) }
    }
}
