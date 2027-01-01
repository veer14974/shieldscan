import java.security.MessageDigest
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Signing is optional, so the repository needs no secret: a fresh clone builds an unsigned release.
// To sign (and turn on the tamper check), create your own keystore and a keystore.properties beside
// this file — see README. Never commit either; both are in .gitignore.
//   keytool -genkeypair -keystore release.keystore -alias <alias> -keyalg RSA -keysize 3072 -validity 10950
val keystoreProps = rootProject.file("keystore.properties").takeIf { it.exists() }?.let { f ->
    Properties().apply { f.inputStream().use { load(it) } }
}
// The legacy personal.keystore from early builds still works if it is present and no properties file is.
val legacyKeystore = rootProject.file("personal.keystore").takeIf { it.exists() && keystoreProps == null }

val keystoreFile = keystoreProps?.getProperty("storeFile")?.let { rootProject.file(it) } ?: legacyKeystore
val keystorePass = keystoreProps?.getProperty("storePassword") ?: "shieldscan"
val keyAliasName = keystoreProps?.getProperty("keyAlias") ?: "shieldscan"
val keyPass = keystoreProps?.getProperty("keyPassword") ?: "shieldscan"

// The SHA-256 of the signing certificate, compiled into the app so it can check at runtime that it has
// not been repackaged and re-signed. Empty (tamper check off) when there is no keystore to read.
val signingSha: String = if (keystoreFile?.exists() != true) "" else run {
    val cert = providers.exec {
        commandLine("keytool", "-exportcert", "-keystore", keystoreFile!!.path, "-alias", keyAliasName, "-storepass", keystorePass)
    }.standardOutput.asBytes.get()
    MessageDigest.getInstance("SHA-256").digest(cert).joinToString("") { "%02x".format(it) }
}

android {
    namespace = "app.shieldscan"
    compileSdk = 36
    defaultConfig {
        applicationId = "app.shieldscan"
        minSdk = 29 // getConnectionOwnerUid(), which ties a connection to an app, is Android 10+
        targetSdk = 36
        versionCode = 9
        versionName = "3.5"
    }
    signingConfigs {
        if (keystoreFile?.exists() == true) create("release") {
            storeFile = keystoreFile
            storePassword = keystorePass
            keyAlias = keyAliasName
            keyPassword = keyPass
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Signed only when a keystore is present; otherwise the release APK is unsigned (sign it yourself).
            signingConfig = signingConfigs.findByName("release")
            buildConfigField("String", "SIGNING_SHA256", "\"$signingSha\"")
        }
        debug {
            buildConfigField("String", "SIGNING_SHA256", "\"\"")
        }
    }
    // "standard" installs from a file. "full" adds the notification and address bar checks, whose permissions
    // Play Protect only accepts from an app store.
    flavorDimensions += "access"
    productFlavors {
        create("standard") { dimension = "access"; isDefault = true; buildConfigField("boolean", "FULL", "false") }
        create("full") { dimension = "access"; versionNameSuffix = "-full"; buildConfigField("boolean", "FULL", "true") }
    }
    sourceSets["main"].assets.srcDir(rootProject.file("legal")) // the privacy policy, shown in the app
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { compose = true; buildConfig = true }
    testOptions { unitTests.isReturnDefaultValues = true }
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.12.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.12.4")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")
    implementation("androidx.work:work-runtime-ktx:2.10.5")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}

// ScanTest reads the bytecode of the compiled test app.
tasks.withType<Test>().configureEach {
    dependsOn(":testapp:assembleDebug")
    systemProperty("testapk", rootProject.file("testapp/build/outputs/apk/debug/testapp-debug.apk").path)
    if (providers.gradleProperty("live").isPresent) { systemProperty("live", "true"); testLogging.showStandardStreams = true; outputs.upToDateWhen { false } }
}
