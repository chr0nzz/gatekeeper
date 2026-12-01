package dev.xyzlab.gatekeeper.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.PathMeasure
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import coil3.compose.SubcomposeAsyncImage
import dev.xyzlab.gatekeeper.R
import dev.xyzlab.gatekeeper.data.AppItem

@Composable
fun Txt(
    text: AnnotatedString,
    modifier: Modifier = Modifier,
    size: TextUnit = 16.sp,
    weight: FontWeight = FontWeight.Normal,
    color: Color = LocalPalette.current.text,
    align: TextAlign = TextAlign.Start,
    lineHeight: TextUnit = 1.35.em,
    spacing: TextUnit = (-0.005).em,
    family: FontFamily = grotesk,
    maxLines: Int = Int.MAX_VALUE,
) = BasicText(
    text, modifier,
    TextStyle(color = color, fontSize = size, fontWeight = weight, fontFamily = family, textAlign = align, lineHeight = lineHeight, letterSpacing = spacing),
    overflow = TextOverflow.Ellipsis, maxLines = maxLines,
)

@Composable
fun Txt(
    text: String,
    modifier: Modifier = Modifier,
    size: TextUnit = 16.sp,
    weight: FontWeight = FontWeight.Normal,
    color: Color = LocalPalette.current.text,
    align: TextAlign = TextAlign.Start,
    lineHeight: TextUnit = 1.35.em,
    spacing: TextUnit = (-0.005).em,
    family: FontFamily = grotesk,
    maxLines: Int = Int.MAX_VALUE,
) = Txt(AnnotatedString(text), modifier, size, weight, color, align, lineHeight, spacing, family, maxLines)

@Composable
fun Title(first: String, second: String, size: TextUnit, modifier: Modifier = Modifier) {
    val muted = LocalPalette.current.muted
    Txt(
        buildAnnotatedString {
            append(first)
            append("\n")
            withStyle(SpanStyle(color = muted)) { append(second) }
        },
        modifier, size, FontWeight.ExtraBold, lineHeight = 1.06.em, spacing = (-0.035).em,
    )
}

@Composable
fun Para(text: String, vararg bold: String) {
    val strong = LocalPalette.current.text
    Txt(
        buildAnnotatedString {
            var rest = text
            for (b in bold) {
                val at = rest.indexOf(b)
                if (at < 0) continue
                append(rest.substring(0, at))
                withStyle(SpanStyle(color = strong, fontWeight = FontWeight.Bold)) { append(b) }
                rest = rest.substring(at + b.length)
            }
            append(rest)
        },
        size = 17.sp, color = LocalPalette.current.muted, lineHeight = 1.45.em,
    )
}

fun Modifier.dashed(color: Color, radius: Dp, width: Dp = 2.dp, dotted: Boolean = false): Modifier = drawBehind {
    val w = width.toPx()
    val dash = if (dotted) w else 3 * w
    drawRoundRect(
        color, Offset(w / 2, w / 2), Size(size.width - w, size.height - w), CornerRadius(radius.toPx() - w / 2),
        Stroke(w, pathEffect = PathEffect.dashPathEffect(floatArrayOf(dash, 2 * w))),
    )
}

fun Modifier.dashedTop(color: Color): Modifier = drawBehind {
    drawLine(color, Offset.Zero, Offset(size.width, 0f), 1.5.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(4.5.dp.toPx(), 3.dp.toPx())))
}

enum class Look { Primary, Ghost, Danger }

@Composable
fun GateButton(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, look: Look = Look.Primary, enabled: Boolean = true, big: Boolean = true) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(if (big) 16.dp else 14.dp)
    val (fill, ink) = when (look) {
        Look.Primary -> p.accent to p.onAccent
        Look.Ghost -> p.bg1 to p.text
        Look.Danger -> p.danger to p.onDanger
    }
    Box(
        modifier.alpha(if (enabled) 1f else 0.55f).clip(shape).background(fill)
            .then(if (look == Look.Ghost) Modifier.border(1.dp, p.line1, shape) else Modifier)
            .clickable(enabled, role = Role.Button, onClick = onClick)
            .defaultMinSize(minHeight = if (big) 56.dp else 48.dp).padding(horizontal = 22.dp, vertical = 10.dp),
        Alignment.Center,
    ) { Txt(text, size = if (big) 16.5.sp else 16.sp, weight = FontWeight.Bold, color = ink, align = TextAlign.Center) }
}

@Composable
fun Way(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true, icon: @Composable RowScope.() -> Unit = {}) {
    val p = LocalPalette.current
    Row(
        modifier.alpha(if (enabled) 1f else 0.55f).clip(RoundedCornerShape(20.dp)).dashed(p.line1, 20.dp)
            .clickable(enabled, role = Role.Button, onClick = onClick).heightIn(min = 56.dp).padding(horizontal = 18.dp),
        Arrangement.spacedBy(10.dp, Alignment.CenterHorizontally), Alignment.CenterVertically,
    ) {
        icon()
        Txt(text, weight = FontWeight.SemiBold, size = 16.5.sp)
    }
}

@Composable
fun Link(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, bad: Boolean = false, enabled: Boolean = true) {
    val p = LocalPalette.current
    Box(
        modifier.clip(RoundedCornerShape(10.dp)).clickable(enabled, role = Role.Button, onClick = onClick)
            .defaultMinSize(minHeight = 48.dp).padding(horizontal = 2.dp),
        Alignment.Center,
    ) { Txt(text, size = 15.5.sp, weight = FontWeight.SemiBold, color = if (bad) p.danger else p.accent, maxLines = 1) }
}

@Composable
fun Notice(error: String, ok: String = "", modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    val text = error.ifEmpty { ok }
    if (text.isEmpty()) return
    val tint = if (error.isNotEmpty()) p.danger else p.accent
    Box(
        modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(if (error.isNotEmpty()) p.dangerBg else p.okBg)
            .border(1.dp, tint.copy(alpha = 0.3f), RoundedCornerShape(12.dp)).padding(14.dp, 12.dp),
    ) { Txt(text, size = 14.5.sp, weight = FontWeight.SemiBold, color = tint) }
}

@Composable
fun Field(
    label: String,
    value: String,
    onValue: (String) -> Unit,
    modifier: Modifier = Modifier,
    hint: String = "",
    secret: Boolean = false,
    keyboard: KeyboardType = KeyboardType.Text,
    capitals: KeyboardCapitalization = KeyboardCapitalization.None,
    action: ImeAction = ImeAction.Next,
    onDone: () -> Unit = {},
) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    Column(modifier, Arrangement.spacedBy(7.dp)) {
        Txt(label, size = 14.5.sp, weight = FontWeight.Medium, color = p.muted)
        BasicTextField(
            value, onValue,
            Modifier.fillMaxWidth().semantics { contentDescription = label },
            singleLine = true,
            textStyle = TextStyle(p.text, 16.sp, fontFamily = grotesk),
            cursorBrush = SolidColor(p.accent),
            visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None,
            keyboardOptions = KeyboardOptions(capitals, autoCorrectEnabled = false, keyboardType = if (secret) KeyboardType.Password else keyboard, imeAction = action),
            keyboardActions = KeyboardActions(onDone = { onDone() }, onGo = { onDone() }),
            decorationBox = { inner ->
                Box(
                    Modifier.clip(shape).background(p.bg1).border(1.5.dp, p.line1, shape).heightIn(min = 54.dp).padding(16.dp, 12.dp),
                    Alignment.CenterStart,
                ) {
                    if (value.isEmpty()) Txt(hint, color = p.muted.copy(alpha = 0.7f))
                    inner()
                }
            },
        )
    }
}

@Composable
fun CodeField(value: String, onValue: (String) -> Unit, onDone: () -> Unit) {
    val p = LocalPalette.current
    BasicTextField(
        value, { onValue(it.filter(Char::isDigit).take(6)) },
        Modifier.fillMaxWidth().semantics { contentDescription = "6-digit code" },
        singleLine = true,
        textStyle = TextStyle(Color.Transparent, 1.sp),
        cursorBrush = SolidColor(Color.Transparent),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword, imeAction = ImeAction.Done),
        keyboardActions = KeyboardActions(onDone = { onDone() }),
        decorationBox = { inner ->
            Box {
                Box(Modifier.size(1.dp)) { inner() }
                Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(7.dp)) {
                    repeat(6) { i ->
                        val filled = i < value.length
                        Box(
                            Modifier.weight(1f).heightIn(min = 62.dp).clip(RoundedCornerShape(16.dp))
                                .then(if (filled) Modifier.background(p.accent) else Modifier.dashed(if (i == value.length) p.accent else p.line1, 16.dp)),
                            Alignment.Center,
                        ) { if (filled) Txt(value[i].toString(), size = 26.sp, weight = FontWeight.ExtraBold, color = p.onAccent) }
                    }
                }
            }
        },
    )
}

@Composable
fun Logo(size: Dp) = Image(painterResource(R.drawable.logo), null, Modifier.size(size))

fun initialOf(name: String): String = if (name.isEmpty()) "?" else String(Character.toChars(name.codePointAt(0))).uppercase()

fun hueOf(name: String): Int {
    var hash = 0x811c9dc5.toInt()
    for (b in name.toByteArray()) hash = (hash xor (b.toInt() and 0xff)) * 16777619
    return ((hash.toLong() and 0xffffffffL) % 24).toInt() * 15
}

@Composable
fun AppTile(app: AppItem, base: String, size: Dp) {
    val shape = RoundedCornerShape(size * 0.27f)
    val letter = @Composable {
        Box(Modifier.size(size).clip(shape).background(Color.hsl(hueOf(app.name).toFloat(), 0.52f, 0.42f)), Alignment.Center) {
            Txt(initialOf(app.name), size = (size.value * 0.43f).sp, weight = FontWeight.ExtraBold, color = Color.White)
        }
    }
    if (app.icon.isEmpty()) return letter()
    SubcomposeAsyncImage(
        base + app.icon, null, Modifier.size(size).clip(shape), contentScale = ContentScale.Crop,
        loading = { Box(Modifier.size(size).background(LocalPalette.current.bg3)) }, error = { letter() },
    )
}

@Composable
fun KeyHole(size: Dp, color: Color) = Canvas(Modifier.size(size * 0.87f, size)) {
    withTransform({ translate(this@Canvas.size.width / 2, this@Canvas.size.height * 0.44f); scale(this@Canvas.size.height / 18f, this@Canvas.size.height / 18f, Offset.Zero) }) { hole(color) }
}

private fun DrawScope.hole(color: Color) {
    drawCircle(color, 4.2f, Offset(0f, -3.4f))
    drawPath(Path().apply { moveTo(-2f, -1f); lineTo(2f, -1f); lineTo(3.7f, 8.5f); lineTo(-3.7f, 8.5f); close() }, color)
}

fun roundedRing(half: Float, corner: Float): Path = Path().apply {
    val r = half - corner
    moveTo(0f, -half)
    lineTo(r, -half)
    cubicTo(r + corner * K, -half, half, -r - corner * K, half, -r)
    lineTo(half, r)
    cubicTo(half, r + corner * K, r + corner * K, half, r, half)
    lineTo(-r, half)
    cubicTo(-r - corner * K, half, -half, r + corner * K, -half, r)
    lineTo(-half, -r)
    cubicTo(-half, -r - corner * K, -r - corner * K, -half, -r, -half)
    close()
}

private const val K = 0.5523f

@Composable
fun LockRing(sides: List<Int>, description: String, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    Canvas(modifier.semantics { contentDescription = description }) {
        val s = minOf(size.width, size.height) / 500f
        withTransform({ translate(size.width / 2, size.height / 2); scale(s, s, Offset.Zero) }) {
            val measure = PathMeasure().apply { setPath(roundedRing(230f, 150f), true) }
            val unit = measure.length / 24f
            for (side in 0..3) for (i in 0..5) {
                val at = (side * 6 + i - 2.5f + 24f) % 24f
                val dash = Path()
                measure.getSegment((at - 0.35f) * unit, (at + 0.35f) * unit, dash)
                drawPath(dash, if (i < sides.getOrElse(side) { 0 }) p.accent else p.off, style = Stroke(30f, cap = StrokeCap.Butt))
            }
            drawPath(roundedRing(104f, 40f), p.accent)
            withTransform({ translate(0f, 2f); scale(8.4f, 8.4f, Offset.Zero) }) { hole(p.bg0) }
        }
    }
}

@Composable
fun ScanMark(color: Color, size: Dp = 22.dp) = Canvas(Modifier.size(size)) {
    val u = this.size.width / 24f
    val stroke = Stroke(2.2f * u, cap = StrokeCap.Round)
    fun corner(x: Float, y: Float, dx: Float, dy: Float) = drawPath(
        Path().apply {
            moveTo(x * u, (y + 4 * dy) * u)
            lineTo(x * u, (y + 2 * dy) * u)
            quadraticTo(x * u, y * u, (x + 2 * dx) * u, y * u)
            lineTo((x + 4 * dx) * u, y * u)
        },
        color, style = stroke,
    )
    corner(4f, 4f, 1f, 1f)
    corner(20f, 4f, -1f, 1f)
    corner(20f, 20f, -1f, -1f)
    corner(4f, 20f, 1f, -1f)
    drawLine(color, Offset(7 * u, 12 * u), Offset(17 * u, 12 * u), 2.2f * u, StrokeCap.Round)
}

@Composable
fun Back(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, color: Color = LocalPalette.current.muted) {
    Row(
        modifier.clip(RoundedCornerShape(10.dp)).clickable(role = Role.Button, onClick = onClick).heightIn(min = 48.dp).padding(end = 10.dp),
        Arrangement.spacedBy(6.dp), Alignment.CenterVertically,
    ) {
        Canvas(Modifier.size(16.dp)) {
            val u = size.width / 24f
            drawPath(Path().apply { moveTo(15 * u, 6 * u); lineTo(9 * u, 12 * u); lineTo(15 * u, 18 * u) }, color, style = Stroke(2.6f * u, cap = StrokeCap.Round))
        }
        Txt(text, weight = FontWeight.SemiBold, size = 15.5.sp, color = color)
    }
}

@Composable
fun SlotBox(title: String, text: String, on: Boolean, modifier: Modifier = Modifier, onClick: (() -> Unit)? = null) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(20.dp)
    Column(
        modifier.clip(shape).then(if (on) Modifier.background(p.accent) else Modifier.dashed(p.line1, 20.dp))
            .then(if (onClick != null) Modifier.clickable(role = Role.Button, onClick = onClick) else Modifier)
            .heightIn(min = 84.dp).padding(18.dp, 14.dp),
        Arrangement.spacedBy(3.dp, Alignment.CenterVertically),
    ) {
        Txt(title, size = 17.sp, weight = FontWeight.Bold, color = if (on) p.onAccent else p.text)
        Txt(text, size = 14.5.sp, color = if (on) p.onAccent else p.text)
    }
}

@Composable
fun WideSlot(title: String, text: String, state: SlotState, trailing: @Composable () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(24.dp)
    val look = when (state) {
        SlotState.On -> Modifier.background(p.accent)
        SlotState.Soft -> Modifier.background(p.slot).border(2.dp, p.slotLine, shape)
        SlotState.Empty -> Modifier.dashed(p.line1, 24.dp)
    }
    val ink = if (state == SlotState.On) p.onAccent else p.text
    Row(
        Modifier.fillMaxWidth().clip(shape).then(look).heightIn(min = 88.dp).padding(22.dp, 16.dp),
        Arrangement.spacedBy(14.dp), Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f), Arrangement.spacedBy(3.dp)) {
            Txt(title, size = 19.sp, weight = FontWeight.Bold, color = ink)
            if (text.isNotEmpty()) Txt(text, size = 14.5.sp, color = if (state == SlotState.On) ink.copy(alpha = 0.85f) else p.muted)
        }
        trailing()
    }
}

enum class SlotState { On, Soft, Empty }

@Composable
fun Rows(rows: List<@Composable RowScope.() -> Unit>) {
    val p = LocalPalette.current
    Column(Modifier.fillMaxWidth()) {
        for (row in rows) Row(
            Modifier.fillMaxWidth().dashedTop(p.line1).heightIn(min = 54.dp).padding(vertical = 3.dp),
            Arrangement.spacedBy(16.dp), Alignment.CenterVertically, row,
        )
        Box(Modifier.fillMaxWidth().dashedTop(p.line1).heightIn(min = 2.dp))
    }
}

@Composable
fun RowScope.RowText(main: String, dim: String = "") {
    val muted = LocalPalette.current.muted
    Txt(
        buildAnnotatedString {
            append(main)
            if (dim.isNotEmpty()) withStyle(SpanStyle(color = muted)) { append("  $dim") }
        },
        Modifier.weight(1f), size = 15.5.sp,
    )
}

@Composable
fun Grid(count: Int, columns: Int, gap: Dp, item: @Composable (Int, Modifier) -> Unit) {
    Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(gap)) {
        for (start in 0 until count step columns) Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(gap)) {
            for (i in start until start + columns) if (i < count) item(i, Modifier.weight(1f)) else Box(Modifier.weight(1f))
        }
    }
}

@Composable
fun Dialog(title: String, yes: String, onYes: () -> Unit, onNo: () -> Unit) {
    val p = LocalPalette.current
    androidx.compose.ui.window.Dialog(onNo) {
        Column(
            Modifier.widthIn(max = 420.dp).fillMaxWidth().clip(RoundedCornerShape(26.dp)).background(p.elev)
                .border(1.dp, p.line1, RoundedCornerShape(26.dp)).padding(24.dp),
            Arrangement.spacedBy(12.dp),
        ) {
            Txt(title, size = 22.sp, weight = FontWeight.ExtraBold, lineHeight = 1.15.em, spacing = (-0.02).em, modifier = Modifier.padding(bottom = 6.dp))
            GateButton(yes, { onNo(); onYes() }, Modifier.fillMaxWidth(), Look.Danger)
            GateButton("Cancel", onNo, Modifier.fillMaxWidth(), Look.Ghost)
        }
    }
}

@Composable
fun Copyable(text: String, onCopy: () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(13.dp)
    Row(
        Modifier.fillMaxWidth().clip(shape).background(p.bg0).border(1.5.dp, p.line1, shape).padding(start = 14.dp, end = 12.dp),
        Arrangement.spacedBy(12.dp), Alignment.CenterVertically,
    ) {
        Txt(text, Modifier.weight(1f), 13.sp, family = FontFamily.Monospace)
        Link("Copy", onCopy)
    }
}

fun timeAgo(unix: Long, now: Long = System.currentTimeMillis() / 1000): String {
    val s = now - unix
    return when {
        s < 120 -> "just now"
        s < 3600 -> "${s / 60}m ago"
        s < 86400 -> "${s / 3600}h ago"
        else -> "${(s + 43200) / 86400}d ago"
    }
}

@Composable
fun ColumnScope.Gap(height: Dp) = Box(Modifier.width(1.dp).heightIn(min = height))
