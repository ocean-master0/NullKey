plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.nullkey.vault"
    compileSdk {
        version = release(37) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "com.nullkey.vault"
        minSdk = 29
        targetSdk = 36
        versionCode = (providers.gradleProperty("versionCode").orNull ?: "1").toInt()
        versionName = providers.gradleProperty("versionName").orNull ?: "1.0.0-m1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    flavorDimensions += listOf("distribution")
    productFlavors {
        create("github") {
            dimension = "distribution"
        }
        create("fdroid") {
            dimension = "distribution"
            // Anti-self-updater compliant: ships no-op UpdaterBridge.kt
        }
    }

    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "x86_64")
            isUniversalApk = false
        }
    }

    val releaseStorePath = System.getenv("ANDROID_KEYSTORE_PATH").orEmpty().trim()
    val releaseStorePass = System.getenv("ANDROID_KEYSTORE_PASSWORD").orEmpty()
    val releaseKeyAlias = System.getenv("ANDROID_KEY_ALIAS").orEmpty()
    val releaseKeyPass = System.getenv("ANDROID_KEY_PASSWORD").orEmpty()
    val hasReleaseKeystore = releaseStorePath.isNotEmpty() &&
        releaseStorePass.isNotEmpty() &&
        releaseKeyAlias.isNotEmpty() &&
        releaseKeyPass.isNotEmpty() &&
        file(releaseStorePath).isFile

    signingConfigs {
        if (hasReleaseKeystore) {
            create("release") {
                storeFile = file(releaseStorePath)
                storePassword = releaseStorePass
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPass
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
                enableV4Signing = false
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (hasReleaseKeystore) {
                signingConfig = signingConfigs.getByName("release")
            } else {
                logger.warn("NullKey: ANDROID_KEYSTORE_* env vars not set; using debug signing for local/non-tag build.")
                signingConfig = signingConfigs.getByName("debug")
            }
        }
        debug {
            isMinifyEnabled = false
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
        resources {
            excludes += setOf("/META-INF/{AL2.0,LGPL2.1}")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        // NullKey intentionally excludes Play Services (`credentials-play-services-auth`) for F-Droid.
        disable += "CredentialDependency"
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.process)
    implementation(libs.kotlinx.coroutines.android)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.androidx.autofill)
    implementation(libs.androidx.credentials)
    // Phase 5A: zero-disk Quantum Safe media & image previews (no network extensions!)
    implementation(libs.androidx.media3.exoplayer)
    implementation(libs.androidx.media3.ui)
    implementation(libs.coil3.compose)
    // Phase 5C: WorkManager background write-once Syncthing sync
    implementation(libs.androidx.work.runtime.ktx)
    // Phase 5D: zero-secret Material 3 Glance quick-actions widget
    implementation(libs.androidx.glance.appwidget)
    implementation(libs.androidx.glance.material3)
    debugImplementation(libs.androidx.compose.ui.tooling)

    // UniFFI runtime (JNA AAR) + Android platform TLS verifier (both vendored in vendor-maven/)
    implementation(libs.jna.aar) {
        artifact { type = "aar" }
    }
    implementation(libs.rustls.platform.verifier)

    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
}
