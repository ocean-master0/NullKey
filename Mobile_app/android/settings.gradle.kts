pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // Offline vendored Maven repo containing checksum-verified:
        // - org.rustls:rustls-platform-verifier:0.2.0 (from rustls maven-archive branch)
        // - net.java.dev.jna:jna:5.19.1@aar (UniFFI runtime)
        maven {
            url = uri("vendor-maven")
            content {
                includeGroup("org.rustls")
                includeGroup("net.java.dev.jna")
            }
        }
        google()
        mavenCentral()
    }
}

rootProject.name = "NullKeyMobile"
include(":app")
