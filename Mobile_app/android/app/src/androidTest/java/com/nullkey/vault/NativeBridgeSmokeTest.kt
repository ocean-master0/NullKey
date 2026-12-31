package com.nullkey.vault

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.apm_mobile_ffi.MobileException
import uniffi.apm_mobile_ffi.MobileVaultEngine
import java.io.File

@RunWith(AndroidJUnit4::class)
class NativeBridgeSmokeTest {

    @Test
    fun loadsNativeEngineCreatesUnlocksAndGuardsEpochs() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val tmpRoot = File(ctx.cacheDir, "m1_smoke_${System.nanoTime()}")
        try {
            val engine = MobileVaultEngine.open(tmpRoot.absolutePath)
            assertTrue(engine.smokeSelfTest().startsWith("ok:schema=v3:"))
            assertEquals(3u, engine.constants().syncSchemaVersion)
            assertFalse(engine.isUnlocked())

            val pw = "Str0ng#Mobile!Vault99".encodeToByteArray()
            val created = engine.createVault(pw.copyOf())
            assertTrue(created.migratedToV3)
            assertTrue(engine.isUnlocked())

            val summaries = engine.listPasswordSummaries(created.sessionEpoch, "")
            assertTrue(summaries.isEmpty())

            try {
                engine.listPasswordSummaries(created.sessionEpoch + 1uL, "")
                fail("expected StaleSession")
            } catch (_: MobileException.StaleSession) {
                // expected
            }

            engine.lockVault()
            assertFalse(engine.isUnlocked())

            val unlocked = engine.unlockVault(pw.copyOf())
            pw.fill(0)
            assertTrue(unlocked.sessionEpoch > created.sessionEpoch)
            assertFalse(unlocked.migratedToV3)

            // Verify pure-Rust QR decoder rejects short buffers safely without JNI crash.
            try {
                engine.decodeQrLuma(10u, 10u, 16u, 0u, ByteArray(10))
                fail("expected InvalidInput")
            } catch (_: MobileException.InvalidInput) {
                // expected
            }
        } finally {
            tmpRoot.deleteRecursively()
        }
    }
}
