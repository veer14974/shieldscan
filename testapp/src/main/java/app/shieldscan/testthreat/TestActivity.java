package app.shieldscan.testthreat;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
import java.net.HttpURLConnection;
import java.net.URL;

/** Opens one ordinary page and one address from Phishing Army's official, harmless filtering test. */
public class TestActivity extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView text = new TextView(this);
        text.setPadding(48, 160, 48, 48);
        text.setTextSize(18);
        text.setText("This app is harmless. ShieldScan should flag it, and should block amiprotected.it while capturing.\n");
        setContentView(text);
        for (String url : new String[] {"https://example.com/", "https://amiprotected.it/"}) new Thread(() -> {
            String result;
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
                c.setConnectTimeout(20000);
                c.setReadTimeout(20000);
                result = "connected (" + c.getResponseCode() + ")";
            } catch (Exception e) { result = "blocked or offline (" + e.getClass().getSimpleName() + ")"; }
            String line = "\n" + url + "\n" + result + "\n";
            android.util.Log.i("TestThreat", url + " " + result);
            runOnUiThread(() -> text.append(line));
        }).start();
    }
}
