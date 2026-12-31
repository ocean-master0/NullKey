# Keep rustls-platform-verifier JVM/JNI bridge classes
-keep,includedescriptorclasses class org.rustls.platformverifier.** { *; }

# Keep annotations/generics/inner-class metadata required by JNA & UniFFI under R8 fullMode.
# Without *Annotation*, R8 strips @Structure.FieldOrder from RustBuffer, ForeignBytes, and
# UniffiRustCallStatus, causing an immediate crash on the first FFI call at app launch!
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,Exceptions

# Keep JNA runtime and all Structure/Callback/Union/PointerType subclasses intact
-keep class com.sun.jna.** { *; }
-keep class * extends com.sun.jna.Structure { *; }
-keep class * extends com.sun.jna.Callback { *; }
-keep class * extends com.sun.jna.Union { *; }
-keep class * extends com.sun.jna.PointerType { *; }
-keepclassmembers class * extends com.sun.jna.* { *; }

# Keep generated UniFFI bindings (UniffiLib, IntegrityCheckingUniffiLib, RustBuffer,
# UniffiRustCallStatus, MobileVaultEngine, MobileException, cleaners, callbacks)
-keep class uniffi.** { *; }

# Keep NullKeyApp JNI native entry point (`initRustlsVerifier`)
-keep class com.nullkey.vault.NullKeyApp {
    native <methods>;
}

# Desktop AWT references inside com.sun.jna.Native$AWT are never executed on Android
-dontwarn java.awt.Component
-dontwarn java.awt.GraphicsEnvironment
-dontwarn java.awt.HeadlessException
-dontwarn java.awt.Window
