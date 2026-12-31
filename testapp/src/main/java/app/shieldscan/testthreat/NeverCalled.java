package app.shieldscan.testthreat;

import android.telephony.SmsManager;

/** Suspicious-looking code for the scanner to find. Nothing calls it. */
@SuppressWarnings("unused")
final class NeverCalled {
    static void root() throws Exception { Runtime.getRuntime().exec("su"); }
    static void sms() { SmsManager.getDefault().sendTextMessage("0", null, "test", null, null); }
    static String inbox() { return "content://sms/inbox"; }
    static void looksForRoot() throws Exception { Runtime.getRuntime().exec(new String[] {"/system/xbin/which", "su"}); }
    static boolean checksRoot() { return new java.io.File("/system/xbin/su").exists(); }
}
