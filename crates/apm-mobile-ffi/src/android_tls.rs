//! Rustls `ring` crypto provider + Android platform TLS verifier initialization (`jni 0.22.4`).
//!
//! Call order required inside `NullKeyApp.onCreate()`:
//! 1. `System.loadLibrary("apm_mobile_ffi")`
//! 2. `initRustlsVerifier(applicationContext)` -> installs `ring` provider, then calls
//!    `rustls_platform_verifier::android::init_with_refs(...)` so `reqwest` never panics.

/// Idempotently install the `ring` crypto provider for `rustls`.
pub fn ensure_rustls_ring_provider() {
    // Retain pure-Rust/C-minimal `ring` provider so F-Droid & NDK r28 builds avoid `aws-lc-sys` CMake/NASM.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[cfg(target_os = "android")]
mod android_jni {
    use jni::EnvUnowned;
    use jni::errors::ThrowRuntimeExAndDefault;
    use jni::objects::{Global, JClass, JClassLoader, JObject};

    use super::ensure_rustls_ring_provider;

    // JVM requires an exact C-ABI symbol name matching `com.nullkey.vault.NullKeyApp.initRustlsVerifier`.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_nullkey_vault_NullKeyApp_initRustlsVerifier<'local>(
        mut unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        context: JObject<'local>,
    ) {
        unowned_env
            .with_env(|env| -> jni::errors::Result<()> {
                ensure_rustls_ring_provider();

                let java_vm = env.get_java_vm()?;
                let class_object = env.get_object_class(&context)?;
                let class_loader = class_object.get_class_loader(env)?;

                let global_context: Global<JObject<'static>> = env.new_global_ref(&context)?;
                let global_loader: Global<JClassLoader<'static>> =
                    env.new_global_ref(&class_loader)?;

                rustls_platform_verifier::android::init_with_refs(
                    java_vm,
                    global_context,
                    global_loader,
                );
                Ok(())
            })
            .resolve::<ThrowRuntimeExAndDefault>();
    }
}
