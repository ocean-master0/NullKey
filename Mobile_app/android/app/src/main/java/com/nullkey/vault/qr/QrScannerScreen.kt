package com.nullkey.vault.qr

import android.Manifest
import android.content.pm.PackageManager
import android.os.SystemClock
import android.util.Size
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.FocusMeteringAction
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.FlashOff
import androidx.compose.material.icons.rounded.FlashOn
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.nullkey.vault.AppContainer
import com.nullkey.vault.ui.components.bringIntoViewOnFocus
import com.nullkey.vault.ui.theme.EmeraldFilled
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * `SCR-08` Pro Offline QR Scanner (`#11`):
 * - Uses CameraX `ResolutionSelector` (`1920x1080` preferred, `1280x720` fallback).
 * - Safely handles `buf.rewind()`, arbitrary `pixelStride`, and crops center `75%` square ROI
 *   for dense `v10–v14` Desktop P2P LCD QR codes.
 * - Feeds luma straight into dual pure-Rust `rxing 0.9.4` + `rqrr 0.10.1` (`engine.decodeQrLuma`).
 * - Adds emerald viewfinder brackets, tap-to-focus, pinch-to-zoom (`1x / 2x`), and torch toggle.
 */
@Composable
fun QrScannerScreen(
    container: AppContainer,
    title: String,
    helperHint: String,
    onDecoded: (String) -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var manualPaste by remember { mutableStateOf("") }
    var statusText by remember { mutableStateOf(helperHint) }
    var framesChecked by remember { mutableIntStateOf(0) }
    var torchOn by remember { mutableStateOf(false) }
    var zoomRatio by remember { mutableFloatStateOf(1f) }
    var boundCamera by remember { mutableStateOf<Camera?>(null) }
    var previewRef by remember { mutableStateOf<PreviewView?>(null) }
    val delivered = remember { AtomicBoolean(false) }
    val lastFrameMs = remember { AtomicLong(0L) }

    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasCameraPermission = granted
    }

    DisposableEffect(container) {
        val guard = container.acquireSuppressAutoLock()
        onDispose { guard.close() }
    }

    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            permLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
                }
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f),
                )
                if (hasCameraPermission && boundCamera?.cameraInfo?.hasFlashUnit() == true) {
                    IconButton(
                        onClick = {
                            val next = !torchOn
                            torchOn = next
                            boundCamera?.cameraControl?.enableTorch(next)
                        },
                    ) {
                        Icon(
                            imageVector = if (torchOn) Icons.Rounded.FlashOn else Icons.Rounded.FlashOff,
                            contentDescription = if (torchOn) "Turn torch off" else "Turn torch on",
                        )
                    }
                }
            }
        }

        if (hasCameraPermission) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .pointerInput(boundCamera, previewRef) {
                        detectTapGestures { offset ->
                            val pv = previewRef ?: return@detectTapGestures
                            val cam = boundCamera ?: return@detectTapGestures
                            val point = pv.meteringPointFactory.createPoint(offset.x, offset.y)
                            val action = FocusMeteringAction.Builder(point).build()
                            runCatching { cam.cameraControl.startFocusAndMetering(action) }
                        }
                    }
                    .pointerInput(boundCamera) {
                        detectTransformGestures { _, _, zoom, _ ->
                            val cam = boundCamera ?: return@detectTransformGestures
                            val maxZoom = (cam.cameraInfo.zoomState.value?.maxZoomRatio ?: 4f).coerceAtMost(5f)
                            val next = (zoomRatio * zoom).coerceIn(1f, maxZoom)
                            zoomRatio = next
                            runCatching { cam.cameraControl.setZoomRatio(next) }
                        }
                    },
            ) {
                val analyzerExecutor = remember { Executors.newSingleThreadExecutor() }
                DisposableEffect(Unit) {
                    onDispose { analyzerExecutor.shutdown() }
                }

                AndroidView(
                    modifier = Modifier.fillMaxSize(),
                    factory = { ctx ->
                        val previewView = PreviewView(ctx).also { previewRef = it }
                        val providerFuture = ProcessCameraProvider.getInstance(ctx)
                        providerFuture.addListener(
                            {
                                val provider = providerFuture.get()
                                val preview = Preview.Builder().build().also {
                                    it.surfaceProvider = previewView.surfaceProvider
                                }
                                val resSelector = ResolutionSelector.Builder()
                                    .setResolutionStrategy(
                                        ResolutionStrategy(
                                            Size(1920, 1080),
                                            ResolutionStrategy.FALLBACK_RULE_CLOSEST_LOWER_THEN_HIGHER,
                                        ),
                                    )
                                    .build()
                                val analysis = ImageAnalysis.Builder()
                                    .setResolutionSelector(resSelector)
                                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                    .build()
                                analysis.setAnalyzer(analyzerExecutor) { image ->
                                    try {
                                        val now = SystemClock.elapsedRealtime()
                                        if (delivered.get() || now - lastFrameMs.get() < 120L) {
                                            return@setAnalyzer
                                        }
                                        lastFrameMs.set(now)
                                        val roi = extractCenterSquareLuma(image)
                                        val decoded = runCatching {
                                            container.engine.decodeQrLuma(
                                                roi.width.toUInt(),
                                                roi.height.toUInt(),
                                                roi.width.toUInt(),
                                                image.imageInfo.rotationDegrees.toUInt(),
                                                roi.bytes,
                                            )
                                        }.getOrNull()
                                        if (decoded != null && delivered.compareAndSet(false, true)) {
                                            ContextCompat.getMainExecutor(ctx).execute {
                                                onDecoded(decoded.payloadUtf8)
                                            }
                                        } else {
                                            ContextCompat.getMainExecutor(ctx).execute {
                                                framesChecked += 1
                                            }
                                        }
                                    } finally {
                                        image.close()
                                    }
                                }
                                runCatching {
                                    provider.unbindAll()
                                    val camera = provider.bindToLifecycle(
                                        lifecycleOwner,
                                        CameraSelector.DEFAULT_BACK_CAMERA,
                                        preview,
                                        analysis,
                                    )
                                    boundCamera = camera
                                }
                            },
                            ContextCompat.getMainExecutor(ctx),
                        )
                        previewView
                    },
                )

                // Darkened scrim with clear square cutout + emerald corner brackets
                Canvas(
                    modifier = Modifier
                        .fillMaxSize()
                        .graphicsLayer { compositingStrategy = CompositingStrategy.Offscreen },
                ) {
                    val side = (minOf(size.width, size.height) * 0.72f).coerceAtLeast(160f)
                    val left = (size.width - side) / 2f
                    val top = (size.height - side) / 2f
                    drawRect(color = Color.Black.copy(alpha = 0.45f))
                    drawRoundRect(
                        color = Color.Transparent,
                        topLeft = Offset(left, top),
                        size = androidx.compose.ui.geometry.Size(side, side),
                        cornerRadius = CornerRadius(28f, 28f),
                        blendMode = BlendMode.Clear,
                    )
                    val corner = side * 0.14f
                    val stroke = Stroke(width = 8f, cap = StrokeCap.Round)
                    val r = Rect(left, top, left + side, top + side)
                    drawLine(EmeraldFilled, Offset(r.left, r.top + corner), Offset(r.left, r.top), strokeWidth = stroke.width, cap = stroke.cap)
                    drawLine(EmeraldFilled, Offset(r.left, r.top), Offset(r.left + corner, r.top), strokeWidth = stroke.width, cap = stroke.cap)
                    drawLine(EmeraldFilled, Offset(r.right - corner, r.top), Offset(r.right, r.top), strokeWidth = stroke.width, cap = stroke.cap)
                    drawLine(EmeraldFilled, Offset(r.right, r.top), Offset(r.right, r.top + corner), strokeWidth = stroke.width, cap = stroke.cap)
                    drawLine(EmeraldFilled, Offset(r.left, r.bottom - corner), Offset(r.left, r.bottom), strokeWidth = stroke.width, cap = stroke.cap)
                    drawLine(EmeraldFilled, Offset(r.left, r.bottom), Offset(r.left + corner, r.bottom), strokeWidth = stroke.width, cap = stroke.cap)
                    drawLine(EmeraldFilled, Offset(r.right - corner, r.bottom), Offset(r.right, r.bottom), strokeWidth = stroke.width, cap = stroke.cap)
                    drawLine(EmeraldFilled, Offset(r.right, r.bottom - corner), Offset(r.right, r.bottom), strokeWidth = stroke.width, cap = stroke.cap)
                }

                // Zoom controls + live diagnostic pill
                Column(
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(bottom = 14.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(1f to "1x", 2f to "2x").forEach { (ratio, label) ->
                            FilterChip(
                                selected = zoomRatio in (ratio - 0.25f)..(ratio + 0.25f),
                                onClick = {
                                    zoomRatio = ratio
                                    runCatching { boundCamera?.cameraControl?.setZoomRatio(ratio) }
                                },
                                label = { Text(label) },
                            )
                        }
                    }
                    Surface(
                        shape = CircleShape,
                        color = Color.Black.copy(alpha = 0.65f),
                    ) {
                        Text(
                            text = "Tap QR to focus · Pinch to zoom (${framesChecked})",
                            style = MaterialTheme.typography.labelSmall,
                            color = Color.White,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        )
                    }
                }
            }
        } else {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    text = "Camera permission is required to scan QR codes offline.",
                    style = MaterialTheme.typography.bodyLarge,
                )
                Spacer(modifier = Modifier.height(12.dp))
                Button(onClick = { permLauncher.launch(Manifest.permission.CAMERA) }) {
                    Text("Grant Camera Permission")
                }
            }
        }

        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
        ) {
            Column(modifier = Modifier.padding(20.dp)) {
                Text(
                    text = statusText,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = manualPaste,
                    onValueChange = { manualPaste = it },
                    label = { Text("Or paste QR / otpauth URI manually") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus(),
                )
                Spacer(modifier = Modifier.height(10.dp))
                Button(
                    onClick = {
                        val trimmed = manualPaste.trim()
                        if (trimmed.isNotEmpty() && delivered.compareAndSet(false, true)) {
                            onDecoded(trimmed)
                        } else {
                            statusText = "Paste a valid QR payload or otpauth:// URI first."
                        }
                    },
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) {
                    Text("Use Pasted Payload")
                }
            }
        }
    }
}

private data class CroppedLuma(val width: Int, val height: Int, val bytes: ByteArray)

/**
 * Safely copies the Y plane respecting `rewind()`, `rowStride`, and `pixelStride`, and extracts
 * a centered square ROI (`<= 85%` of short edge) so dense Desktop LCD QRs scan sharply & fast.
 */
private fun extractCenterSquareLuma(image: ImageProxy): CroppedLuma {
    val plane = image.planes[0]
    val buf = plane.buffer
    buf.rewind()
    val rawLen = buf.remaining()
    val srcW = image.width
    val srcH = image.height
    val rowStride = plane.rowStride
    val pixelStride = plane.pixelStride

    val cropSide = ((minOf(srcW, srcH) * 0.85f).toInt()).coerceAtLeast(16)
    val startX = ((srcW - cropSide) / 2).coerceAtLeast(0)
    val startY = ((srcH - cropSide) / 2).coerceAtLeast(0)

    val out = ByteArray(cropSide * cropSide)
    if (pixelStride == 1) {
        val rowTemp = ByteArray(cropSide)
        for (y in 0 until cropSide) {
            val srcOffset = (startY + y) * rowStride + startX
            if (srcOffset + cropSide <= rawLen) {
                buf.position(srcOffset)
                buf.get(rowTemp, 0, cropSide)
                System.arraycopy(rowTemp, 0, out, y * cropSide, cropSide)
            }
        }
    } else {
        for (y in 0 until cropSide) {
            val rowBase = (startY + y) * rowStride
            val dstBase = y * cropSide
            for (x in 0 until cropSide) {
                val idx = rowBase + (startX + x) * pixelStride
                out[dstBase + x] = if (idx < rawLen) buf.get(idx) else 0
            }
        }
    }
    return CroppedLuma(cropSide, cropSide, out)
}
