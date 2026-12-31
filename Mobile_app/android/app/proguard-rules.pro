# Keep rustls-platform-verifier JVM/JNI bridge classes
-keep,includedescriptorclasses class org.rustls.platformverifier.** { *; }

# Keep JNA & UniFFI native hooks (prevents UnsatisfiedLinkError under R8 fullMode)
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.* { *; }
-keepclassmembers class uniffi.** { *; }

# Keep NullKeyApp JNI native entry point (`initRustlsVerifier`)
-keep class com.nullkey.vault.NullKeyApp {
    native <methods>;
}
