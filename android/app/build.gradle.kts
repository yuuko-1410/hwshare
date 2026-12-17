import java.util.Properties

plugins {
    id("com.android.application")
}

// The Cargo workspace this project packages (tools/hwshare), and the package in it to build.
val workspace = rootDir.resolve("..")
val rustPackage = "hwshare-ui"
val abis = providers.gradleProperty("cpui.abis").get().split(',').map(String::trim)
val minimumSdk = 26

val rustLibraries = layout.buildDirectory.dir("rust").get().asFile

// Release signing reads `keystore.properties` beside this project when it exists:
// storeFile, storePassword, keyAlias and keyPassword. Never commit that file.
val keystore = rootDir.resolve("keystore.properties").takeIf(File::exists)?.let { file ->
    Properties().apply { file.inputStream().use { load(it) } }
}

android {
    namespace = "dev.hwshare.app"
    compileSdk = 36
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "dev.hwshare.app"
        minSdk = minimumSdk
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        ndk {
            abiFilters += abis
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDir(rustLibraries)
        }
    }

    signingConfigs {
        keystore?.let { properties ->
            create("release") {
                storeFile = rootDir.resolve(properties.getProperty("storeFile"))
                storePassword = properties.getProperty("storePassword")
                keyAlias = properties.getProperty("keyAlias")
                keyPassword = properties.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.findByName("release")
        }
    }
}

// Builds the Rust library for each ABI with cargo-ndk, into the directory packaging reads.
val cargoBuild = tasks.register<Exec>("cargoBuild") {
    workingDir = workspace
    environment("ANDROID_NDK_HOME", androidComponents.sdkComponents.ndkDirectory.get().asFile.path)
    commandLine(
        listOf("cargo", "ndk") +
            abis.flatMap { listOf("--target", it) } +
            listOf("--platform", minimumSdk.toString(), "--output-dir", rustLibraries.path) +
            listOf("build", "--release", "--package", rustPackage),
    )
    outputs.upToDateWhen { false }
}

tasks.named("preBuild") {
    dependsOn(cargoBuild)
}
