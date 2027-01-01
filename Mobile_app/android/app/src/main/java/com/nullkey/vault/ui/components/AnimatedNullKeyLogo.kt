package com.nullkey.vault.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.ImageBitmapConfig
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathMeasure
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.CanvasDrawScope
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.nullkey.vault.R
import com.nullkey.vault.ui.theme.NullKeyTheme
import com.nullkey.vault.ui.theme.isReducedMotionEnabled
import kotlin.math.PI
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.pow
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlin.random.Random

/**
 * Visual state for [AnimatedNullKeyLogo] ("Lattice Assemble").
 *
 * Timeline constants (seconds, matched 1:1 with `lattice_reference.py`):
 * - **Intro** (`2.2s`, once on first [Idle]): glow fade-in `0.0-1.2`, 100 swirl particles
 *   `0.0-1.9`, outline draw-on `0.55-1.6` (fade `1.55-2.05`), center wipe `1.1-1.85`,
 *   tile fade-in `1.2-1.9`, keyhole `easeBack` scale `1.45-1.95`, expanding ring `1.85-2.2`.
 * - **Idle** (`3.0s` loop): outer-hex comet (`26` tail dots + white head), 6 pulsing vertices,
 *   16 orbiting dust dots, breathing emerald radial glow.
 * - **Unlocking** (`1.4s`, once): keyhole dark → emerald `0.0-0.3`, expanding ring `0.15-0.6`,
 *   bottom-up scan-line dissolve `0.3-1.05` + `170` outward burst particles, tile fade `0.75-1.35`.
 * - **Error** (`0.7s`, once then [onErrorAnimationEnd]): red hex outline + RGB-split chromatic
 *   offset + 7 displaced horizontal glitch bands via pre-rendered `ImageBitmap` slices.
 */
enum class LogoState { Idle, Unlocking, Error }

private const val LOGO_SIZE = 256f
private const val BMP_PADDING = 64f
private const val BMP_VIRTUAL = LOGO_SIZE + BMP_PADDING * 2f // 384f
private const val BMP_PX = 512
private const val BMP_SCALE = BMP_PX / BMP_VIRTUAL

private const val INTRO_DUR = 2.2f
private const val IDLE_PER = 3.0f
private const val UNLOCK_DUR = 1.4f
private const val ERROR_DUR = 0.7f

private const val INTRO_PARTICLE_COUNT = 100
private const val DUST_COUNT = 16
private const val BURST_COUNT = 170
private const val COMET_TAIL_DOTS = 26
private const val ERROR_BAND_COUNT = 7
private const val TWO_PI = (2.0 * PI).toFloat()

private val Emerald = Color(0xFF34D399)
private val EmeraldLight = Color(0xFF6EE7B7)
private val EmeraldDeep = Color(0xFF059669)
private val ErrorRed = Color(0xFFF87171)
private val KeyholeDark = Color(0xFF13161D)
private val TileStroke = Color(0xFF262B36)
private val GlitchRed = Color(0xFFFF3344)
private val GlitchCyan = Color(0xFF00E5FF)

private val OUTER_X = floatArrayOf(128f, 204.21f, 204.21f, 128f, 51.79f, 51.79f)
private val OUTER_Y = floatArrayOf(40.6f, 82f, 170f, 211.4f, 170f, 82f)
private val INNER_X = floatArrayOf(128f, 178.23f, 178.23f, 128f, 77.77f, 77.77f)
private val INNER_Y = floatArrayOf(70.6f, 97f, 155f, 181.4f, 155f, 97f)

private const val KEYHOLE_CX = 128f
private const val KEYHOLE_CY = 111f
private const val KEYHOLE_R = 15f
private const val KEYHOLE_SWEEP_DEG = 246.8f

private fun clamp01(x: Float): Float = if (x < 0f) 0f else if (x > 1f) 1f else x

private fun seg(t: Float, a: Float, b: Float): Float = clamp01((t - a) / (b - a))

private fun easeOut(x: Float): Float {
    val inv = 1f - clamp01(x)
    return 1f - inv * inv * inv
}

private fun easeInOut(x: Float): Float {
    val c = clamp01(x)
    return c * c * (3f - 2f * c)
}

private fun easeBack(x: Float): Float {
    val c = clamp01(x) - 1f
    return 1f + c * c * (2.7f * c + 1.7f)
}

private fun xorshift32(state: Int): Int {
    var x = if (state == 0) 0x6D2B79F5 else state
    x = x xor (x shl 13)
    x = x xor (x ushr 17)
    x = x xor (x shl 5)
    return x
}

private fun randUnit(state: Int): Float = (state ushr 8).toFloat() / 16777216f

private class LatticeAssets(density: Density) {
    val outerHexPath: Path
    val innerHexPath: Path
    val keyholeOpenPath: Path
    val keyholePath: Path
    val tilePath: Path
    val halfPaths: Array<Path>
    val halfBrushes: Array<Brush>
    val tileBrush: Brush
    val glowBrush: Brush
    val scanBandBrush: Brush
    val redTintFilter = ColorFilter.tint(GlitchRed, BlendMode.SrcIn)
    val cyanTintFilter = ColorFilter.tint(GlitchCyan, BlendMode.SrcIn)

    val outerMeasure = PathMeasure()
    val innerMeasure = PathMeasure()
    val keyholeMeasure = PathMeasure()
    val outerLength: Float
    val innerLength: Float
    val keyholeLength: Float

    val outerCumLen = FloatArray(7)
    val outerTotalLen: Float

    // Reusable scratch geometry (zero per-frame allocations)
    val tempPath = Path()
    val ringPath = Path()
    val tmpPt = FloatArray(2)
    val tmpPt0 = FloatArray(2)

    val outlineStroke = Stroke(width = 1.8f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    val outlineHaloStroke = Stroke(width = 5.2f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    val innerOutlineStroke = Stroke(width = 1.3f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    val innerHaloStroke = Stroke(width = 3.8f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    val keyholeOutlineStroke = Stroke(width = 1.1f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    val tileBorderStroke = Stroke(width = 1.5f)
    val introRingStroke = Stroke(width = 2.2f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    val introRingHaloStroke = Stroke(width = 6.5f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    val unlockRingStroke = Stroke(width = 3.0f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    val unlockRingHaloStroke = Stroke(width = 9.0f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    val errorRingStroke = Stroke(width = 2.6f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    val errorRingHaloStroke = Stroke(width = 7.0f, cap = StrokeCap.Round, join = StrokeJoin.Round)

    // Precomputed intro particles (100)
    val pSx = FloatArray(INTRO_PARTICLE_COUNT)
    val pSy = FloatArray(INTRO_PARTICLE_COUNT)
    val pTx = FloatArray(INTRO_PARTICLE_COUNT)
    val pTy = FloatArray(INTRO_PARTICLE_COUNT)
    val pDelay = FloatArray(INTRO_PARTICLE_COUNT)
    val pDur = FloatArray(INTRO_PARTICLE_COUNT)
    val pSwirl = FloatArray(INTRO_PARTICLE_COUNT)
    val pSize = FloatArray(INTRO_PARTICLE_COUNT)

    // Precomputed idle orbiting dust (16)
    val dustRadius = FloatArray(DUST_COUNT)
    val dustAngle = FloatArray(DUST_COUNT)
    val dustSize = FloatArray(DUST_COUNT)
    val dustPhase = FloatArray(DUST_COUNT)
    val dustDir = FloatArray(DUST_COUNT)

    // Precomputed unlock burst particles (170)
    val bX = FloatArray(BURST_COUNT)
    val bY = FloatArray(BURST_COUNT)
    val bVx = FloatArray(BURST_COUNT)
    val bVy = FloatArray(BURST_COUNT)
    val bSize = FloatArray(BURST_COUNT)
    val bLife = FloatArray(BURST_COUNT)
    val bColorIdx = IntArray(BURST_COUNT)
    val bStartTime = FloatArray(BURST_COUNT)

    // Pre-rendered padded tile + emblem + keyhole for zero-allocation RGB-split / sliced glitch
    val fullLogoBitmap: ImageBitmap

    init {
        outerHexPath = buildPolygonPath(OUTER_X, OUTER_Y)
        innerHexPath = buildPolygonPath(INNER_X, INNER_Y)

        val startRad = atan2(8.25, -12.53)
        val startDeg = Math.toDegrees(startRad).toFloat()
        val arcRect = Rect(
            KEYHOLE_CX - KEYHOLE_R,
            KEYHOLE_CY - KEYHOLE_R,
            KEYHOLE_CX + KEYHOLE_R,
            KEYHOLE_CY + KEYHOLE_R,
        )
        keyholeOpenPath = Path().apply {
            arcTo(arcRect, startDeg, KEYHOLE_SWEEP_DEG, forceMoveTo = true)
            lineTo(143f, 158f)
            lineTo(113f, 158f)
        }
        keyholePath = Path().apply {
            arcTo(arcRect, startDeg, KEYHOLE_SWEEP_DEG, forceMoveTo = true)
            lineTo(143f, 158f)
            lineTo(113f, 158f)
            close()
        }
        tilePath = Path().apply {
            addRoundRect(
                androidx.compose.ui.geometry.RoundRect(
                    left = 12.5f,
                    top = 12.5f,
                    right = 243.5f,
                    bottom = 243.5f,
                    cornerRadius = CornerRadius(56f, 56f),
                ),
            )
        }

        halfPaths = arrayOf(
            buildPolygonPath(
                floatArrayOf(123.5f, 51.79f, 51.79f, 123.5f),
                floatArrayOf(211.4f, 170f, 82f, 40.6f),
            ),
            buildPolygonPath(
                floatArrayOf(132.5f, 204.21f, 204.21f, 132.5f),
                floatArrayOf(40.6f, 82f, 170f, 211.4f),
            ),
            buildPolygonPath(
                floatArrayOf(123.5f, 77.77f, 77.77f, 123.5f),
                floatArrayOf(181.4f, 155f, 97f, 70.6f),
            ),
            buildPolygonPath(
                floatArrayOf(132.5f, 178.23f, 178.23f, 132.5f),
                floatArrayOf(70.6f, 97f, 155f, 181.4f),
            ),
        )

        halfBrushes = arrayOf(
            Brush.verticalGradient(
                0f to Color(0xFF34D399),
                0.5f to Color(0xFF10B981),
                1f to Color(0xFF0B9468),
                startY = 40.6f,
                endY = 211.4f,
            ),
            Brush.verticalGradient(
                0f to Color(0xFF14B882),
                0.5f to Color(0xFF0C9F70),
                1f to Color(0xFF087552),
                startY = 40.6f,
                endY = 211.4f,
            ),
            Brush.verticalGradient(
                0f to Color(0xFFFFFFFF),
                1f to Color(0xFFECEEF2),
                startY = 70.6f,
                endY = 181.4f,
            ),
            Brush.verticalGradient(
                0f to Color(0xFFD9DDE5),
                1f to Color(0xFFBFC5D0),
                startY = 70.6f,
                endY = 181.4f,
            ),
        )

        tileBrush = Brush.verticalGradient(
            0f to Color(0xFF1B1F29),
            0.55f to Color(0xFF13161D),
            1f to Color(0xFF101319),
            startY = 12.5f,
            endY = 243.5f,
        )

        // Matches (1 - d / 175)^2.2 radial emerald glow falloff from lattice_reference.py
        glowBrush = Brush.radialGradient(
            0.00f to Emerald.copy(alpha = 1.00f),
            0.20f to Emerald.copy(alpha = 0.61f),
            0.40f to Emerald.copy(alpha = 0.32f),
            0.60f to Emerald.copy(alpha = 0.13f),
            0.80f to Emerald.copy(alpha = 0.03f),
            1.00f to Color.Transparent,
            center = Offset(128f, 128f),
            radius = 175f,
        )

        // Translated vertically to scanY inside drawUnlock (zero allocations per frame)
        scanBandBrush = Brush.verticalGradient(
            0.00f to Color.Transparent,
            0.62f to Emerald.copy(alpha = 0.24f),
            0.88f to EmeraldLight.copy(alpha = 0.58f),
            1.00f to Color.Transparent,
            startY = -14f,
            endY = 6f,
        )

        outerMeasure.setPath(outerHexPath, true)
        innerMeasure.setPath(innerHexPath, true)
        keyholeMeasure.setPath(keyholeOpenPath, false)
        outerLength = outerMeasure.length
        innerLength = innerMeasure.length
        keyholeLength = keyholeMeasure.length

        outerCumLen[0] = 0f
        for (i in 0 until 6) {
            val ni = (i + 1) % 6
            val dx = OUTER_X[ni] - OUTER_X[i]
            val dy = OUTER_Y[ni] - OUTER_Y[i]
            outerCumLen[i + 1] = outerCumLen[i] + hypot(dx.toDouble(), dy.toDouble()).toFloat()
        }
        outerTotalLen = outerCumLen[6]

        // Sample 100 targets evenly by arc length: 46 outer hex, 30 inner hex, 24 keyhole outline
        var idx = 0
        for (i in 0 until 46) {
            val pos = outerMeasure.getPosition(outerLength * i / 46f)
            pTx[idx] = pos.x
            pTy[idx] = pos.y
            idx++
        }
        for (i in 0 until 30) {
            val pos = innerMeasure.getPosition(innerLength * i / 30f)
            pTx[idx] = pos.x
            pTy[idx] = pos.y
            idx++
        }
        for (i in 0 until 24) {
            val pos = keyholeMeasure.getPosition(keyholeLength * i / 24f)
            pTx[idx] = pos.x
            pTy[idx] = pos.y
            idx++
        }

        // Deterministic Random(11) matching lattice_reference.py
        val rng = Random(11)
        for (i in 0 until INTRO_PARTICLE_COUNT) {
            val ang = rng.nextFloat() * TWO_PI
            val rr = 120f + rng.nextFloat() * 60f
            pSx[i] = 128f + rr * cos(ang)
            pSy[i] = 128f + rr * sin(ang)
            pDelay[i] = rng.nextFloat() * 0.5f
            pDur[i] = 0.7f + rng.nextFloat() * 0.25f
            val sign = if (rng.nextBoolean()) 1f else -1f
            pSwirl[i] = sign * (8f + rng.nextFloat() * 18f)
            pSize[i] = 1.6f + rng.nextFloat() * 1.0f
        }

        for (i in 0 until DUST_COUNT) {
            dustRadius[i] = 148f + rng.nextFloat() * 38f
            dustAngle[i] = rng.nextFloat() * 6.28f
            dustSize[i] = 1.2f + rng.nextFloat() * 1.0f
            dustPhase[i] = rng.nextFloat() * 6.28f
            dustDir[i] = if (rng.nextBoolean()) 1f else -1f
        }

        var filled = 0
        while (filled < BURST_COUNT) {
            val x = 52f + rng.nextFloat() * 152f
            val y = 41f + rng.nextFloat() * 170f
            val factor = when {
                y in 82f..170f -> 1f
                y < 82f -> 1f - (82f - y) / 41.4f
                else -> 1f - (y - 170f) / 41.4f
            }
            if (kotlin.math.abs(x - 128f) <= (204.2f - 51.8f) * 0.5f * factor + 0.1f) {
                val ang = atan2((y - 128f).toDouble(), (x - 128f).toDouble()).toFloat() +
                    (rng.nextFloat() * 1.2f - 0.6f)
                val sp = 35f + rng.nextFloat() * 75f
                bX[filled] = x
                bY[filled] = y
                bVx[filled] = cos(ang) * sp
                bVy[filled] = sin(ang) * sp - rng.nextFloat() * 25f
                bSize[filled] = 1.4f + rng.nextFloat() * 1.6f
                bLife[filled] = 0.5f + rng.nextFloat() * 0.35f
                bColorIdx[filled] = rng.nextInt(3)
                bStartTime[filled] = 0.3f + (211.4f - y) / 171.4f * 0.75f
                filled++
            }
        }

        fullLogoBitmap = renderFullLogoBitmap(density)
    }

    private fun renderFullLogoBitmap(density: Density): ImageBitmap {
        val bmp = ImageBitmap(BMP_PX, BMP_PX, ImageBitmapConfig.Argb8888)
        val canvas = androidx.compose.ui.graphics.Canvas(bmp)
        val drawScope = CanvasDrawScope()
        drawScope.draw(
            density = density,
            layoutDirection = LayoutDirection.Ltr,
            canvas = canvas,
            size = Size(BMP_PX.toFloat(), BMP_PX.toFloat()),
        ) {
            withTransform({
                scale(BMP_SCALE, BMP_SCALE, pivot = Offset.Zero)
                translate(BMP_PADDING, BMP_PADDING)
            }) {
                drawPath(tilePath, brush = tileBrush)
                drawPath(tilePath, color = TileStroke, style = tileBorderStroke)
                for (i in 0 until halfPaths.size) {
                    drawPath(halfPaths[i], brush = halfBrushes[i])
                }
                drawPath(keyholePath, color = KeyholeDark)
            }
        }
        return bmp
    }

    fun pointOnOuterHex(s: Float, out: FloatArray) {
        var dist = s % outerTotalLen
        if (dist < 0f) dist += outerTotalLen
        for (i in 0 until 6) {
            val end = outerCumLen[i + 1]
            if (dist <= end || i == 5) {
                val segLen = (end - outerCumLen[i]).coerceAtLeast(1e-4f)
                val f = (dist - outerCumLen[i]) / segLen
                val ni = (i + 1) % 6
                out[0] = OUTER_X[i] + (OUTER_X[ni] - OUTER_X[i]) * f
                out[1] = OUTER_Y[i] + (OUTER_Y[ni] - OUTER_Y[i]) * f
                return
            }
        }
    }

    fun fillScaledOuterHex(scale: Float) {
        ringPath.reset()
        val cy = 126f
        for (i in 0 until 6) {
            val x = 128f + (OUTER_X[i] - 128f) * scale
            val y = cy + (OUTER_Y[i] - cy) * scale
            if (i == 0) ringPath.moveTo(x, y) else ringPath.lineTo(x, y)
        }
        ringPath.close()
    }

    fun computeIntroParticlePos(i: Int, t: Float, out: FloatArray): Float {
        val q = easeOut((t - pDelay[i]) / pDur[i])
        val sw = (1f - q) * pSwirl[i] * sin(q * PI.toFloat())
        val dx = pTx[i] - pSx[i]
        val dy = pTy[i] - pSy[i]
        val n = hypot(dx.toDouble(), dy.toDouble()).toFloat().coerceAtLeast(1f)
        out[0] = pSx[i] + dx * q - (dy / n) * sw
        out[1] = pSy[i] + dy * q + (dx / n) * sw
        return q
    }
}

private fun buildPolygonPath(xs: FloatArray, ys: FloatArray): Path = Path().apply {
    moveTo(xs[0], ys[0])
    for (i in 1 until xs.size) {
        lineTo(xs[i], ys[i])
    }
    close()
}

@Composable
fun AnimatedNullKeyLogo(
    modifier: Modifier = Modifier,
    size: Dp = 120.dp,
    state: LogoState = LogoState.Idle,
    onErrorAnimationEnd: () -> Unit = {},
) {
    val reducedMotion = isReducedMotionEnabled()
    val currentOnErrorEnd by rememberUpdatedState(onErrorAnimationEnd)

    if (reducedMotion) {
        LaunchedEffect(state) {
            if (state == LogoState.Error) {
                currentOnErrorEnd()
            }
        }
        Image(
            painter = painterResource(id = R.drawable.ic_nullkey_logo),
            contentDescription = "NullKey logo",
            modifier = modifier.size(size),
        )
        return
    }

    val density = LocalDensity.current
    val assets = remember(density) { LatticeAssets(density) }
    val isLightSurface = MaterialTheme.colorScheme.background.luminance() > 0.5f

    val intro = remember { Animatable(0f) }
    val idle = remember { Animatable(0f) }
    val unlock = remember { Animatable(0f) }
    val error = remember { Animatable(0f) }

    LaunchedEffect(state) {
        when (state) {
            LogoState.Idle -> {
                if (intro.value < INTRO_DUR) {
                    val remMs = ((INTRO_DUR - intro.value) * 1000f).roundToInt().coerceAtLeast(1)
                    intro.animateTo(INTRO_DUR, tween(remMs, easing = LinearEasing))
                }
                while (true) {
                    idle.snapTo(0f)
                    idle.animateTo(IDLE_PER, tween((IDLE_PER * 1000f).roundToInt(), easing = LinearEasing))
                }
            }
            LogoState.Unlocking -> {
                unlock.snapTo(0f)
                unlock.animateTo(UNLOCK_DUR, tween((UNLOCK_DUR * 1000f).roundToInt(), easing = LinearEasing))
            }
            LogoState.Error -> {
                error.snapTo(0f)
                error.animateTo(ERROR_DUR, tween((ERROR_DUR * 1000f).roundToInt(), easing = LinearEasing))
                currentOnErrorEnd()
            }
        }
    }

    Canvas(
        modifier = modifier
            .size(size)
            .semantics { contentDescription = "NullKey logo" },
    ) {
        val s = this.size.minDimension / LOGO_SIZE
        val glowScale = if (isLightSurface) 0.20f else 0.34f
        val accentComet = if (isLightSurface) EmeraldDeep else EmeraldLight
        val accentDust = if (isLightSurface) EmeraldDeep else Emerald

        withTransform({ scale(s, s, pivot = Offset.Zero) }) {
            when (state) {
                LogoState.Idle -> {
                    if (intro.value < INTRO_DUR) {
                        drawIntro(assets, intro.value, glowScale, accentDust)
                    } else {
                        drawIdle(assets, idle.value, glowScale, accentComet, accentDust, isLightSurface)
                    }
                }
                LogoState.Unlocking -> drawUnlock(assets, unlock.value, glowScale)
                LogoState.Error -> drawError(assets, error.value, glowScale)
            }
        }
    }
}

private fun DrawScope.drawGlow(assets: LatticeAssets, alphaFactor: Float, maxAlpha: Float) {
    val a = (maxAlpha * clamp01(alphaFactor))
    if (a <= 0.004f) return
    drawCircle(
        brush = assets.glowBrush,
        radius = 175f,
        center = Offset(128f, 128f),
        alpha = a,
    )
}

private fun DrawScope.drawTile(assets: LatticeAssets, alpha: Float) {
    val a = clamp01(alpha)
    if (a <= 0.004f) return
    drawPath(assets.tilePath, brush = assets.tileBrush, alpha = a)
    drawPath(assets.tilePath, color = TileStroke, alpha = a, style = assets.tileBorderStroke)
}

private fun DrawScope.drawEmblemHalves(assets: LatticeAssets) {
    for (i in 0 until assets.halfPaths.size) {
        drawPath(assets.halfPaths[i], brush = assets.halfBrushes[i])
    }
}

private fun DrawScope.drawGlowingDot(x: Float, y: Float, r: Float, color: Color, alpha: Float) {
    val a = clamp01(alpha)
    if (a <= 0.004f) return
    val c = Offset(x, y)
    drawCircle(color = color, radius = r * 2.35f, center = c, alpha = a * 0.22f)
    drawCircle(color = color, radius = r, center = c, alpha = a)
}

private fun DrawScope.drawIntro(
    assets: LatticeAssets,
    t: Float,
    glowScale: Float,
    dustColor: Color,
) {
    drawGlow(assets, seg(t, 0f, 1.2f), glowScale)
    drawTile(assets, seg(t, 1.2f, 1.9f))

    // Draw-on outlines (0.55..1.6, fading out 1.55..2.05)
    val fadeOut = 1f - seg(t, 1.55f, 2.05f)
    if (fadeOut > 0.005f) {
        val qo = easeInOut(seg(t, 0.55f, 1.5f))
        if (qo > 0.002f) {
            assets.tempPath.reset()
            assets.outerMeasure.getSegment(0f, assets.outerLength * qo, assets.tempPath, true)
            drawPath(assets.tempPath, Emerald, alpha = 0.24f * fadeOut, style = assets.outlineHaloStroke)
            drawPath(assets.tempPath, Emerald, alpha = fadeOut, style = assets.outlineStroke)

            assets.tempPath.reset()
            assets.innerMeasure.getSegment(0f, assets.innerLength * qo, assets.tempPath, true)
            drawPath(assets.tempPath, EmeraldLight, alpha = 0.20f * fadeOut, style = assets.innerHaloStroke)
            drawPath(assets.tempPath, EmeraldLight, alpha = 0.78f * fadeOut, style = assets.innerOutlineStroke)
        }
        val qk = easeInOut(seg(t, 0.9f, 1.6f))
        if (qk > 0.002f) {
            assets.tempPath.reset()
            assets.keyholeMeasure.getSegment(0f, assets.keyholeLength * qk, assets.tempPath, true)
            drawPath(assets.tempPath, EmeraldLight, alpha = 0.78f * fadeOut, style = assets.keyholeOutlineStroke)
        }
    }

    // Center-out wipe revealing the 4 emblem halves (1.1..1.85)
    val wipe = 80f * easeOut(seg(t, 1.1f, 1.85f))
    if (wipe > 0.1f) {
        clipRect(left = 128f - wipe, top = 0f, right = 128f + wipe, bottom = LOGO_SIZE) {
            drawEmblemHalves(assets)
        }
    }

    // Keyhole pops in with overshoot (1.45..1.95)
    val ks = easeBack(seg(t, 1.45f, 1.95f))
    if (ks > 0.01f) {
        withTransform({ scale(ks, ks, pivot = Offset(128f, 128f)) }) {
            drawPath(assets.keyholePath, color = KeyholeDark)
        }
    }

    // Expanding pop-flash hex ring at assembly end (1.85..2.2)
    if (t > 1.85f) {
        val q = seg(t, 1.85f, INTRO_DUR)
        assets.fillScaledOuterHex(1f + 0.5f * easeOut(q))
        val ringAlpha = 0.90f * (1f - q)
        drawPath(assets.ringPath, Emerald, alpha = ringAlpha * 0.25f, style = assets.introRingHaloStroke)
        drawPath(assets.ringPath, Emerald, alpha = ringAlpha, style = assets.introRingStroke)
    }

    // 100 converging swirl particles with trailing line (0..1.9)
    val partFade = 1f - seg(t, 1.4f, 1.9f)
    if (partFade > 0.005f) {
        val prevT = (t - 0.07f).coerceAtLeast(0f)
        for (i in 0 until INTRO_PARTICLE_COUNT) {
            val q = assets.computeIntroParticlePos(i, t, assets.tmpPt)
            if (q <= 0.002f) continue
            val a = partFade * (0.35f + 0.65f * clamp01(q * 3f))
            if (a <= 0.005f) continue
            val x = assets.tmpPt[0]
            val y = assets.tmpPt[1]
            if (q < 1f) {
                assets.computeIntroParticlePos(i, prevT, assets.tmpPt0)
                drawLine(
                    color = dustColor,
                    start = Offset(assets.tmpPt0[0], assets.tmpPt0[1]),
                    end = Offset(x, y),
                    strokeWidth = 1.25f,
                    cap = StrokeCap.Round,
                    alpha = 0.47f * a,
                )
            }
            drawGlowingDot(x, y, assets.pSize[i], if (q < 1f) EmeraldLight else dustColor, a)
        }
    }

    // 6 vertex dots fade in from 1.5..2.0
    if (t > 1.5f) {
        val va = 0.6f * seg(t, 1.5f, 2.0f)
        for (i in 0 until 6) {
            drawGlowingDot(OUTER_X[i], OUTER_Y[i], 2.6f, EmeraldLight, va)
        }
    }
}

private fun DrawScope.drawIdle(
    assets: LatticeAssets,
    tau: Float,
    glowScale: Float,
    cometColor: Color,
    dustColor: Color,
    isLightSurface: Boolean,
) {
    val phase = tau / IDLE_PER
    val glowBreath = 0.8f + 0.2f * sin(TWO_PI * phase)
    drawGlow(assets, glowBreath, glowScale)
    drawTile(assets, 1f)
    drawEmblemHalves(assets)
    drawPath(assets.keyholePath, color = KeyholeDark)

    // Comet orbiting outer hex once per 3.0s
    val headDist = phase * assets.outerTotalLen
    val tailLen = assets.outerTotalLen * 0.26f
    for (i in COMET_TAIL_DOTS - 1 downTo 0) {
        val f = i.toFloat() / COMET_TAIL_DOTS
        val a = (1f - f).pow(1.7f) * 0.95f
        assets.pointOnOuterHex(headDist - f * tailLen, assets.tmpPt)
        drawGlowingDot(assets.tmpPt[0], assets.tmpPt[1], 3.0f - 1.6f * f, cometColor, a)
    }
    assets.pointOnOuterHex(headDist, assets.tmpPt)
    val headColor = if (isLightSurface) EmeraldLight else Color.White
    drawGlowingDot(assets.tmpPt[0], assets.tmpPt[1], 3.6f, headColor, 1f)

    // 6 pulsing hex vertex dots
    for (i in 0 until 6) {
        val va = 0.3f + 0.7f * (0.5f + 0.5f * cos(TWO_PI * (phase - i / 6f)))
        drawGlowingDot(OUTER_X[i], OUTER_Y[i], 2.6f, cometColor, va)
    }

    // 16 twinkling orbiting dust dots
    for (i in 0 until DUST_COUNT) {
        val ang = assets.dustAngle[i] + assets.dustDir[i] * TWO_PI * phase
        val a = 0.18f + 0.30f * (0.5f + 0.5f * sin(assets.dustPhase[i] + TWO_PI * phase * 2f))
        val dx = 128f + assets.dustRadius[i] * cos(ang)
        val dy = 128f + assets.dustRadius[i] * sin(ang)
        drawGlowingDot(dx, dy, assets.dustSize[i], dustColor, a)
    }
}

private fun DrawScope.drawUnlock(
    assets: LatticeAssets,
    t: Float,
    glowScale: Float,
) {
    val glowAlpha = 1f * (1f - seg(t, 0.5f, 1.3f)) + 0.5f * sin(PI.toFloat() * seg(t, 0f, 0.5f))
    drawGlow(assets, glowAlpha, glowScale)
    drawTile(assets, 1f - seg(t, 0.75f, 1.35f))

    val scanY = if (t < 0.3f) 230f else 215f - (215f - 35f) * seg(t, 0.3f, 1.05f)
    val keyholeColor = lerp(KeyholeDark, EmeraldLight, easeInOut(seg(t, 0f, 0.3f)))

    if (scanY > 36f) {
        clipRect(left = 0f, top = 0f, right = LOGO_SIZE, bottom = scanY) {
            drawEmblemHalves(assets)
            drawPath(assets.keyholePath, color = keyholeColor)
        }
    }

    // Glowing bottom-up scan line + soft feathered trail
    if (t in 0.3f..1.1f) {
        val lineFade = 1f - seg(t, 1.02f, 1.1f)
        withTransform({ translate(0f, scanY) }) {
            drawRect(
                brush = assets.scanBandBrush,
                topLeft = Offset(48f, -14f),
                size = Size(160f, 20f),
                alpha = lineFade,
            )
        }
        drawLine(
            color = Emerald,
            start = Offset(48f, scanY),
            end = Offset(208f, scanY),
            strokeWidth = 7.2f,
            cap = StrokeCap.Round,
            alpha = 0.28f * lineFade,
        )
        drawLine(
            color = EmeraldLight,
            start = Offset(48f, scanY),
            end = Offset(208f, scanY),
            strokeWidth = 2.2f,
            cap = StrokeCap.Round,
            alpha = lineFade,
        )
    }

    // Big expanding hex shockwave ring (0.15..0.6)
    val qRing = seg(t, 0.15f, 0.6f)
    if (qRing > 0.002f && qRing < 1f) {
        assets.fillScaledOuterHex(1f + 1.1f * easeOut(qRing))
        val ra = 0.78f * (1f - qRing)
        drawPath(assets.ringPath, EmeraldLight, alpha = ra * 0.24f, style = assets.unlockRingHaloStroke)
        drawPath(assets.ringPath, EmeraldLight, alpha = ra, style = assets.unlockRingStroke)
    }

    // 170 burst particles spawned as scan line passes each particle's y coordinate
    for (i in 0 until BURST_COUNT) {
        val age = t - assets.bStartTime[i]
        val life = assets.bLife[i]
        if (age > 0f && age < life) {
            val k = age / life
            val drag = 1f - 0.35f * k
            val x = assets.bX[i] + assets.bVx[i] * age * drag
            val y = assets.bY[i] + assets.bVy[i] * age * drag
            val a = (1f - k).pow(1.3f)
            val col = when (assets.bColorIdx[i]) {
                0 -> Emerald
                1 -> EmeraldLight
                else -> Color.White
            }
            drawGlowingDot(x, y, assets.bSize[i] * (1f - 0.4f * k), col, a)
        }
    }
}

private fun DrawScope.drawError(
    assets: LatticeAssets,
    t: Float,
    glowScale: Float,
) {
    val amp = 1f - seg(t, 0f, ERROR_DUR)
    drawGlow(assets, 0.9f, glowScale)

    // Pre-rendered logo RGB-split + 7 displaced horizontal glitch bands (zero allocations)
    val bmpToCanvas = 1f / BMP_SCALE
    val flipSign = if ((t * 30f).toInt() % 2 == 0) 1f else -1f
    val shiftPx = (9f * amp * flipSign * BMP_SCALE).roundToInt()
    val ghostAlpha = (0.55f * amp).coerceAtLeast(0.14f * amp)

    withTransform({
        translate(-BMP_PADDING, -BMP_PADDING)
        scale(bmpToCanvas, bmpToCanvas, pivot = Offset.Zero)
    }) {
        if (amp > 0.01f && shiftPx != 0) {
            drawImage(
                image = assets.fullLogoBitmap,
                dstOffset = IntOffset(-shiftPx, 0),
                dstSize = IntSize(BMP_PX, BMP_PX),
                alpha = ghostAlpha,
                colorFilter = assets.redTintFilter,
            )
            drawImage(
                image = assets.fullLogoBitmap,
                dstOffset = IntOffset(shiftPx, 0),
                dstSize = IntSize(BMP_PX, BMP_PX),
                alpha = ghostAlpha,
                colorFilter = assets.cyanTintFilter,
            )
        }
        drawImage(
            image = assets.fullLogoBitmap,
            dstOffset = IntOffset.Zero,
            dstSize = IntSize(BMP_PX, BMP_PX),
        )

        if (amp > 0.02f) {
            var rngState = (t * 60f).toInt() * 747796405 + 11
            val maxBandY = BMP_PX - (60f * BMP_SCALE).roundToInt()
            for (b in 0 until ERROR_BAND_COUNT) {
                rngState = xorshift32(rngState)
                val by = (randUnit(rngState) * maxBandY).roundToInt().coerceIn(0, BMP_PX - 1)
                rngState = xorshift32(rngState)
                val bh = ((14f + randUnit(rngState) * 46f) * BMP_SCALE).roundToInt().coerceIn(1, BMP_PX - by)
                rngState = xorshift32(rngState)
                val dxPx = ((randUnit(rngState) * 60f - 30f) * amp * BMP_SCALE).roundToInt()
                if (dxPx == 0) continue
                drawImage(
                    image = assets.fullLogoBitmap,
                    srcOffset = IntOffset(0, by),
                    srcSize = IntSize(BMP_PX, bh),
                    dstOffset = IntOffset(dxPx, by),
                    dstSize = IntSize(BMP_PX, bh),
                    alpha = 0.92f,
                )
            }
        }
    }

    // Decaying red error hex ring (scale 1.02)
    if (amp > 0.005f) {
        assets.fillScaledOuterHex(1.02f)
        val ea = 0.82f * amp
        drawPath(assets.ringPath, ErrorRed, alpha = ea * 0.28f, style = assets.errorRingHaloStroke)
        drawPath(assets.ringPath, ErrorRed, alpha = ea, style = assets.errorRingStroke)
    }
}

@Preview(name = "Logo Idle", showBackground = true, backgroundColor = 0xFF000000)
@Composable
private fun PreviewLogoIdle() {
    NullKeyTheme(themeMode = "dark", oledDark = true, useDynamicColor = false) {
        AnimatedNullKeyLogo(size = 120.dp, state = LogoState.Idle)
    }
}

@Preview(name = "Logo Unlocking", showBackground = true, backgroundColor = 0xFF000000)
@Composable
private fun PreviewLogoUnlocking() {
    NullKeyTheme(themeMode = "dark", oledDark = true, useDynamicColor = false) {
        AnimatedNullKeyLogo(size = 120.dp, state = LogoState.Unlocking)
    }
}

@Preview(name = "Logo Error", showBackground = true, backgroundColor = 0xFF000000)
@Composable
private fun PreviewLogoError() {
    NullKeyTheme(themeMode = "dark", oledDark = true, useDynamicColor = false) {
        AnimatedNullKeyLogo(size = 120.dp, state = LogoState.Error)
    }
}
