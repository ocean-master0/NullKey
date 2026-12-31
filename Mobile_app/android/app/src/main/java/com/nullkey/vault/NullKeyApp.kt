package com.nullkey.vault

import android.app.Application
import android.content.Context
import uniffi.apm_mobile_ffi.MobileVaultEngine

/**
 * Application bootstrap enforcing exact native initialization order:
 * 1. Load `libapm_mobile_ffi.so`
 * 2. Initialize `rustls` ring provider + Android platform TLS verifier via JNI
 * 3. Construct the shared [MobileVaultEngine] and [AppContainer]
 */
class NullKeyApp : Application() {

    lateinit var engine: MobileVaultEngine
        private set

    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        initRustlsVerifier(applicationContext)
        engine = MobileVaultEngine.open(filesDir.absolutePath)
        container = AppContainer(applicationContext, engine)
    }

    private external fun initRustlsVerifier(context: Context)

    companion object {
        init {
            System.loadLibrary("apm_mobile_ffi")
        }
    }
}
