plugins { id("com.android.application") }

// A harmless app that looks dangerous, for checking that ShieldScan notices. Its risky code is never called.
android {
    namespace = "app.shieldscan.testthreat"
    compileSdk = 36
    defaultConfig { applicationId = "app.shieldscan.testthreat"; minSdk = 29; targetSdk = 36; versionCode = 1; versionName = "1.0" }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
}
