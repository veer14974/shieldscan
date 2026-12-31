-renamesourcefileattribute SourceFile
-keepattributes !SourceFile,!LineNumberTable
# ShieldScan is obfuscated with R8 in full mode: classes, methods and fields are renamed, unused code
# is removed, and the steps below strip or hide what is left. This makes the published app hard to read
# or patch. It is not unbreakable: no code that a phone runs can be. Tamper checks (Integrity.kt) are the
# second layer, and the APK signature is the real guarantee of who built it.

# Repeat the renaming passes and flatten the package tree into one.
-optimizationpasses 5
-repackageclasses ''
-allowaccessmodification

# Remove log calls, so nothing about the scan is left in logcat on a published build.
-assumenosideeffects class android.util.Log {
    public static *** d(...);
    public static *** v(...);
    public static *** i(...);
    public static *** w(...);
}

# Keep what the Android framework calls by name through the manifest.
-keep class app.shieldscan.ShieldApp
-keep class app.shieldscan.MainActivity
-keep class app.shieldscan.capture.CaptureService
-keep class app.shieldscan.GuardService
-keep class app.shieldscan.BootReceiver
-keep class app.shieldscan.WatchWorker { public <init>(...); }

# org.json ships inside Android; keep nothing of our own for it.
-dontwarn org.slf4j.**
