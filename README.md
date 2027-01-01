# ShieldScan

An Android antivirus that reads the code of every installed app, finds spyware and malware, shows which
apps use root, checks your phone's security settings, warns about phishing sites in the
browser, and captures network traffic to catch connections to known-malicious addresses. Android 10 and newer. Nothing about your apps or traffic is uploaded.

## Install

Copy `ShieldScan.apk` to the phone, open it, allow installs from that source, then tap **Scan now**.
Play Protect may warn about an unknown developer because the app is not from the Play Store.

`ShieldScan-test-threat.apk` is a harmless app that deliberately looks dangerous. Install it, scan, and
check that it is flagged; open it during a capture and check that `amiprotected.it` is blocked; then
uninstall it from inside ShieldScan.

## What it does

| Area | How |
|---|---|
| Reads app code | `scan/DexAnalyzer.kt` parses Dalvik bytecode and names the exact method behind each risky call |
| Scores behaviour | `scan/Heuristics.kt` weighs permissions, code, origin and database matches (25+ "Worth a look", 60+ "Suspicious", a database hit is "Known threat") |
| Root | Tells apps that *use* root from apps that only *check* for it; reads Magisk's grant list if you allow it |
| Phone health | `scan/DeviceCheck.kt` checks screen lock, security-patch age, USB debugging and network proxy |
| Threat databases | `threat/ThreatDb.kt` downloads and stores ~162,000 indicators, updated daily |
| Packet capture | `capture/` is a local VPN that records to `.pcap`, names the app behind each connection, and blocks known threats. IPv4 and IPv6, with a per-app bypass list |
| Check before installing | Open or share an `.apk` with ShieldScan, read what it can access in plain words, then choose **Install** or **Don't install** |
| Watch every new app | `watch/` follows each newly installed app for 24 hours, one by one: records only that app's traffic and no other app's, warns about dangerous addresses and newly gained access, then sends a summary |
| Every link you open | A local VPN checks the site names that browsers, and apps that open links themselves (Instagram, Facebook, Telegram and others, listed in `links/Links.kt`), look up. Known phishing sites are blocked, and lookalikes get a warning. Messages are not read, and your default browser stays as it is. With usage access, the VPN connects only while a browser, messenger or mail app is open (`links/OnDemand.kt`); without it, it stays connected |
| Check one link | Paste a link or message on the Home tab, share it to ShieldScan, or select text in any app and choose **Check link with ShieldScan** |
| Links in notifications, address bar | Only in the *full* build, see below |
| Works with other protection | `scan/Partners.kt` shows Play Protect, the maker's own security app (Samsung, Xiaomi and others) and other antivirus apps, and gives way to another VPN |
| Protects itself | Optional device administrator: nothing can uninstall ShieldScan until you switch this off. It asks for no other power |
| Real-time protection | A light foreground service re-scans apps the moment they are installed |
| Catching up | New apps are also checked within ~15 minutes, and everything is rescanned daily |

## Security of the app itself

- **Obfuscation.** Release builds run R8 in full mode: classes, methods and fields are renamed
  to meaningless short names, unused code is removed, logs are stripped, and source
  and line-number attributes are dropped. The published APK is hard to read or patch.
- **Tamper detection.** `Integrity.kt` compares the certificate the app runs under against the one
  compiled in at build time. If the app is repackaged and re-signed by someone else, a red banner
  appears and online lookups and capture refuse to run.
- **Transport.** HTTPS only (`usesCleartextTraffic=false`); the HTTP layer rejects any non-HTTPS URL and
  will not follow a redirect on a request that carries an API key, so a key can't leak to another host.
- **Least exposure.** Two screens are exported: `MainActivity` (launcher, and to receive an `.apk`) and
  `LinkActivity` (to receive shared or selected text). The device administrator part, and in the full build the
  notification and accessibility parts, are exported because Android needs it, each locked with a permission only Android holds.
- **Little to read (full build).** The address bar check gets events only from the browsers listed in `res/xml/browser_guard.xml`, and
  reads only their address bar. Notification text is checked on the phone and not stored. Warnings keep the site name only.
- **Intents.** `PendingIntent`s are immutable, except the one Android's installer must add its result to; that one
  can only reach a private receiver. The install-watcher receives only protected system broadcasts and is
  registered `NOT_EXPORTED`. API keys live in private storage and are excluded from backups.
- **Hostile input.** The capture engine and `DexAnalyzer` treat all packet, TLS, DNS and bytecode data
  as hostile: bounds are checked and parsing is fuzzed in the tests.

**What "encrypt the code so it can't be copied or modified" can and cannot mean.** No app can be made
un-copyable or un-modifiable: anything a phone runs can be extracted, and anyone can re-sign a changed
copy under *their own* key. "Packers" that claim otherwise are defeatable and make Play Protect distrust
the app. ShieldScan does the two things that actually hold up — strong obfuscation, and a signature check
that makes a modified copy announce itself and disable its sensitive features. The real guarantee of who
built an APK is its signing certificate, which the installer and Play Protect verify.

## Databases

No key needed: Echap stalkerware, MVT/Amnesty mercenary spyware, URLhaus (via malware-filter), Feodo
Tracker, Spamhaus DROP, Phishing Army.

Free key (entered on the Databases tab, stored only on the phone): MalwareBazaar + ThreatFox (one key
from <https://auth.abuse.ch>), VirusTotal (<https://www.virustotal.com>). Only a file's SHA-256
fingerprint is sent, and only when you tap "Look up". Some lists are non-commercial use only.

## Limits

- **It does not run apps in a sandbox.** Android lets no ordinary app do that. ShieldScan reads an app's code
  and permissions without running it, and then watches how it behaves.
- **Installs from the Play Store and other stores cannot be paused.** Those apps are checked right after they
  are installed, and the notification offers to uninstall them. Install or Don't install works for `.apk` files;
  split packages (`.apks`, `.xapk`) are not supported.
- The 24-hour watch starts with real-time protection and needs Android's VPN permission. Apps installed before it was on are not watched. If another VPN is in use,
  traffic is not recorded, but permissions are still followed. Each recording stops growing at 50 MB.
- **The phishing check is a judgement, not a guarantee.** It uses a list of known sites plus signs such as a bank's name on
  a site that is not the bank's. New or clever fakes can be missed, and an honest site can get a warning.
- A lookalike is reported while its page loads; it is not blocked.
- With the VPN connecting on demand, a link tapped in an app that is neither a known messenger, a mail app nor a browser may open
  before the VPN is up. That first page is then not checked.
- A link is checked when it is opened, not when the message arrives. While a new app is being watched, only browsers are covered; the in-app
  pages of Instagram, Facebook and the like are left out, so that calls and messages in those apps are never disturbed.
- The full build's address bar check knows
  Chrome, Samsung Internet, Firefox, Edge, Brave, Opera, Vivaldi, Kiwi and DuckDuckGo.
- A link is only seen in a notification if the notification shows it. Hidden or shortened texts cannot be checked.
- Full build: on Android 13 and newer, an app installed from a file needs **App info > ⋮ > Allow restricted settings** before you can allow
  notification access or the browser check.
- Some banking apps refuse to run, or show a warning, while any app from outside the Play Store has Accessibility access or a VPN is on.
  If that happens, switch off **Check every link you open**.
- Android does not tell apps whether the phone maker's own protection is on, so ShieldScan can only take you there.
- Being a device administrator does not let any app see what a browser opens. The full build uses Accessibility for that.
- Android lets no app delete another silently; uninstall opens the system confirmation.
- Captured HTTPS content stays encrypted — the app sees who is contacted and how much, not the contents.
- During a capture no other VPN can run, and ShieldScan's own traffic is not shown. A few apps (some
  calls and messengers) dislike any on-device VPN — use **Leave apps out of capture** on the Network tab
  to let them bypass the tunnel and keep working (they then won't appear in the capture list).
- Code that is packed or downloaded after install can't be read; packing itself is reported.
- "No threats found" is not a guarantee. Keep Play Protect on as well.

## Privacy and store listing

The privacy policy is in [`legal/PRIVACY.md`](legal/PRIVACY.md) and is shown in the app, at the bottom of the Home tab. Texts and images for app stores are in
[`store/`](store/LISTING.md).

## Two builds

Google Play Protect [blocks](https://developers.google.com/android/play-protect/warning-dev-guidance) every app that is
installed from a file and declares notification access or an accessibility service (or SMS access), whoever made it.

- **standard** is the one in `download/`. It declares neither.
- **full** adds a check of links in notifications and of the browser's address bar. It is meant for an app store.

## Build

Android SDK 36 and JDK 17+.

    ./gradlew :app:assembleRelease      # app/build/outputs/apk/standard/release/ and .../full/release/
    ./gradlew :app:testStandardDebugUnitTest    # 56 unit tests; one of them, which downloads every free feed, only runs with -Plive

A fresh clone builds an **unsigned** release (and the tamper check stays off, hash empty). To sign and
turn on the tamper check, make your own keystore and point `keystore.properties` at it:

    keytool -genkeypair -keystore release.keystore -alias shieldscan \
            -keyalg RSA -keysize 3072 -validity 10950 -dname "CN=Your Name"
    cp keystore.properties.example keystore.properties   # then edit the passwords

The certificate's hash is read from that keystore and compiled in, so the tamper check tracks **your**
key automatically. `keystore.properties` and all `*.keystore` / `*.jks` files are git-ignored — never
commit them: a public signing key would let anyone sign a modified build that passes the tamper check.
Keep `app/build/outputs/mapping/standardRelease/mapping.txt` for each release to de-obfuscate crash reports.

## Publishing a release on GitHub

1. Build the signed APK with your own keystore (above).
2. Create a GitHub Release and upload `app/build/outputs/apk/standard/release/app-standard-release.apk` as an asset.
3. Keep your keystore and `keystore.properties` off GitHub. Store the keystore somewhere safe — you need
   the *same* key to ship updates that install over an earlier release.

## License

MIT (see `LICENSE`). Note that several of the threat feeds it downloads are free for non-commercial use only; review
each source's terms before distributing the app commercially.
