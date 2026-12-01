package dev.xyzlab.gatekeeper.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.PathMeasure
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.min
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import dev.xyzlab.gatekeeper.AppModel
import java.util.concurrent.Executors

private val hints = mapOf(DecodeHintType.TRY_HARDER to true, DecodeHintType.CHARACTER_SET to "UTF-8")

fun decode(source: LuminanceSource): String? = listOf(source, source.invert()).firstNotNullOfOrNull {
    runCatching { QRCodeReader().decode(BinaryBitmap(HybridBinarizer(it)), hints).text }.getOrNull()
}

private fun decode(image: ImageProxy): String? {
    val plane = image.planes[0]
    val data = ByteArray(plane.buffer.remaining()).also { plane.buffer.get(it) }
    return decode(PlanarYUVLuminanceSource(data, plane.rowStride, image.height, 0, 0, image.width, image.height, false))
}

@Composable
fun ScanPage(model: AppModel) {
    val context = LocalContext.current
    val activity = LocalActivity.current
    val camera = remember { context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY) }
    var granted by remember { mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) }
    var asked by remember { mutableStateOf(false) }
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted = it; asked = true }
    LaunchedEffect(Unit) { if (camera && !granted) request.launch(Manifest.permission.CAMERA) }
    fun allow() {
        if (asked && activity != null && !ActivityCompat.shouldShowRequestPermissionRationale(activity, Manifest.permission.CAMERA)) {
            context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null)))
        } else request.launch(Manifest.permission.CAMERA)
    }
    val title = if (model.signedIn) "Scan the code" else "Scan to sign in"
    val text = when {
        model.scanError.isNotEmpty() -> model.scanError
        !camera -> "This device has no camera."
        !granted -> "Allow the camera to scan a code."
        model.demo -> "In the demo you can use a sample code."
        model.signedIn -> "It is on the other screen, under Phone QR."
        else -> "On the web, open Devices and choose Add a phone."
    }
    Box(Modifier.fillMaxSize().background(Brush.radialGradient(listOf(Color(0xFF37474B), Color(0xFF11181A))))) {
        if (camera && granted) CameraView(model::scanned)
        BoxWithConstraints(Modifier.fillMaxSize().background(Color(0x66000000)).safeDrawingPadding().padding(24.dp)) {
            val short = maxHeight < 500.dp
            val frame = min(min(maxWidth * 0.66f, maxHeight * (if (short) 0.8f else 0.42f)), 320.dp)
            val words = @Composable {
                Txt(title, size = 32.sp, weight = FontWeight.ExtraBold, color = Color.White, align = TextAlign.Center, lineHeight = 1.05.em, spacing = (-0.035).em)
                Txt(text, size = 16.5.sp, color = if (model.scanError.isEmpty()) Color(0xFFC4DCD7) else darkPalette.warn, align = TextAlign.Center)
            }
            val buttons = @Composable {
                if (camera && !granted) GateButton("Allow the camera", ::allow, Modifier.fillMaxWidth())
                if (model.demo) GateButton("Use a sample code", model::sampleCode, Modifier.fillMaxWidth())
                GateButton("Cancel", model::stopScan, Modifier.fillMaxWidth(), Look.Ghost)
            }
            if (short) Row(Modifier.fillMaxSize(), Arrangement.spacedBy(40.dp, Alignment.CenterHorizontally), Alignment.CenterVertically) {
                Finder(Modifier.size(frame))
                Column(Modifier.widthIn(max = 360.dp).verticalScroll(rememberScrollState()), Arrangement.spacedBy(12.dp), Alignment.CenterHorizontally) {
                    words()
                    buttons()
                }
            } else Column(Modifier.fillMaxSize(), Arrangement.SpaceBetween, Alignment.CenterHorizontally) {
                Column(Modifier.padding(top = 16.dp), Arrangement.spacedBy(8.dp), Alignment.CenterHorizontally) { words() }
                Finder(Modifier.size(frame))
                Column(Modifier.widthIn(max = 410.dp).fillMaxWidth(), Arrangement.spacedBy(12.dp)) { buttons() }
            }
        }
    }
}

@Composable
private fun Finder(modifier: Modifier) = Canvas(modifier) {
    val s = size.width / 500f
    withTransform({ translate(size.width / 2, size.height / 2); scale(s, s, Offset.Zero) }) {
        val path = roundedRing(230f, 130f)
        val unit = PathMeasure().apply { setPath(path, true) }.length / 12f
        drawPath(path, darkPalette.accent, style = Stroke(20f, pathEffect = PathEffect.dashPathEffect(floatArrayOf(unit * 0.6f, unit * 0.4f), unit * 0.3f)))
    }
}

@Composable
private fun CameraView(onFound: (String) -> Unit) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val found by rememberUpdatedState(onFound)
    val executor = remember { Executors.newSingleThreadExecutor() }
    val view = remember { PreviewView(context).apply { scaleType = PreviewView.ScaleType.FILL_CENTER } }
    DisposableEffect(owner) {
        val future = ProcessCameraProvider.getInstance(context)
        val main = ContextCompat.getMainExecutor(context)
        future.addListener({
            val provider = runCatching { future.get() }.getOrNull() ?: return@addListener
            if (executor.isShutdown) return@addListener
            val preview = Preview.Builder().build().also { it.surfaceProvider = view.surfaceProvider }
            val analysis = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
            analysis.setAnalyzer(executor) { image ->
                val text = image.use { runCatching { decode(it) }.getOrNull() }
                if (text != null) view.post { found(text) }
            }
            val back = runCatching { provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA) }.getOrDefault(false)
            runCatching {
                provider.unbindAll()
                provider.bindToLifecycle(owner, if (back) CameraSelector.DEFAULT_BACK_CAMERA else CameraSelector.DEFAULT_FRONT_CAMERA, preview, analysis)
            }
        }, main)
        onDispose {
            future.addListener({ runCatching { future.get().unbindAll() } }, main)
            executor.shutdown()
        }
    }
    AndroidView({ view }, Modifier.fillMaxSize().clip(RoundedCornerShape(0.dp)))
}
