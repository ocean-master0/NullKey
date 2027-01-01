package com.nullkey.vault.security

import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import uniffi.apm_mobile_ffi.BehaviorWindowInput
import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.sqrt

/**
 * Passive touch neuromotor summary collector (`#7` Wave 5):
 * - Observes `PointerEventPass.Initial` WITHOUT consuming events (zero UI lag).
 * - Privacy invariant: NEVER persists `(x, y)` coordinates, typed chars, URLs, or key codes.
 * - Produces anonymous bounded timing & normalized velocity/hold summary windows every `30s`.
 */
class TouchBehaviorAccumulator {
    private val velSamples = ArrayList<Double>(64)
    private val holdMsSamples = ArrayList<Double>(32)
    private val pauseMsSamples = ArrayList<Double>(32)
    private val straightnessSamples = ArrayList<Double>(32)

    private var pointerSamples = 0
    private var lastDownTimeMs = 0L
    private var lastUpTimeMs = 0L
    private var downX = 0f
    private var downY = 0f
    private var lastX = 0f
    private var lastY = 0f
    private var lastMoveTimeMs = 0L
    private var pathLength = 0.0
    private var windowStartMs = System.currentTimeMillis()

    @Synchronized
    fun onPointerSample(
        isDown: Boolean,
        isUp: Boolean,
        x: Float,
        y: Float,
        timeMs: Long,
        diagPx: Float,
    ) {
        val safeDiag = diagPx.coerceAtLeast(300f).toDouble()
        if (isDown) {
            if (lastUpTimeMs > 0L) {
                val pause = (timeMs - lastUpTimeMs).toDouble()
                if (pause in 30.0..5000.0 && pauseMsSamples.size < 64) {
                    pauseMsSamples.add(pause)
                }
            }
            lastDownTimeMs = timeMs
            lastMoveTimeMs = timeMs
            downX = x; downY = y
            lastX = x; lastY = y
            pathLength = 0.0
            pointerSamples++
        } else if (isUp) {
            val hold = (timeMs - lastDownTimeMs).toDouble()
            if (hold in 15.0..1200.0 && holdMsSamples.size < 64) {
                holdMsSamples.add(hold)
            }
            val direct = hypot((x - downX).toDouble(), (y - downY).toDouble())
            if (pathLength > 24.0 && straightnessSamples.size < 64) {
                straightnessSamples.add((direct / pathLength).coerceIn(0.0, 1.0))
            }
            lastUpTimeMs = timeMs
            pointerSamples++
        } else if (lastMoveTimeMs > 0L) {
            val dtSec = ((timeMs - lastMoveTimeMs).coerceAtLeast(1L)) / 1000.0
            val dist = hypot((x - lastX).toDouble(), (y - lastY).toDouble())
            if (dist >= 2.0) {
                pathLength += dist
                val normVel = (dist / safeDiag) / dtSec
                if (normVel.isFinite() && normVel in 0.02..15.0 && velSamples.size < 128) {
                    velSamples.add(normVel)
                }
                lastX = x; lastY = y
                lastMoveTimeMs = timeMs
                pointerSamples++
            }
        }
    }

    @Synchronized
    fun flushIfDue(envSignature: String, minIntervalMs: Long = 30_000L): BehaviorWindowInput? {
        val now = System.currentTimeMillis()
        if (now - windowStartMs < minIntervalMs || pointerSamples < 8) {
            return null
        }
        val win = BehaviorWindowInput(
            pointerSamples = pointerSamples.toUInt(),
            keySamples = 0u,
            envSignature = envSignature.take(32),
            velMean = mean(velSamples),
            velP90 = percentile(velSamples, 0.90),
            accelP90 = null,
            straightnessMean = mean(straightnessSamples),
            turnRateHz = null,
            microJitterRatio = null,
            clickHoldMeanMs = mean(holdMsSamples),
            clickHoldStdMs = stddev(holdMsSamples),
            preClickPauseMs = mean(pauseMsSamples),
            scrollCadenceMs = null,
            keyDwellMeanMs = null,
            keyDwellStdMs = null,
            keyFlightMeanMs = null,
            keyFlightStdMs = null,
            jerkP90 = null,
            curvatureMax = null,
            submovementRatio = null,
        )
        velSamples.clear()
        holdMsSamples.clear()
        pauseMsSamples.clear()
        straightnessSamples.clear()
        pointerSamples = 0
        windowStartMs = now
        return win
    }

    private fun mean(list: List<Double>): Double? =
        if (list.isEmpty()) null else list.average()

    private fun stddev(list: List<Double>): Double? {
        if (list.size < 2) return null
        val m = list.average()
        val v = list.sumOf { (it - m) * (it - m) } / (list.size - 1)
        return sqrt(abs(v))
    }

    private fun percentile(list: List<Double>, p: Double): Double? {
        if (list.isEmpty()) return null
        val sorted = list.sorted()
        val idx = ((sorted.size - 1) * p).toInt().coerceIn(0, sorted.lastIndex)
        return sorted[idx]
    }
}

fun Modifier.observeTouchBehavior(
    accumulator: TouchBehaviorAccumulator,
    diagPx: Float,
): Modifier = this.pointerInput(accumulator) {
    awaitPointerEventScope {
        while (true) {
            val event = awaitPointerEvent(PointerEventPass.Initial)
            val change = event.changes.firstOrNull() ?: continue
            val isDown = !change.previousPressed && change.pressed
            val isUp = change.previousPressed && !change.pressed
            accumulator.onPointerSample(
                isDown = isDown,
                isUp = isUp,
                x = change.position.x,
                y = change.position.y,
                timeMs = change.uptimeMillis,
                diagPx = diagPx,
            )
        }
    }
}
