# ShieldScan privacy policy

Last changed: 1 January 2027. This policy covers the ShieldScan app for Android (app.shieldscan), made by the developer behind github.com/veer14974.

## In short

- Scans, link checks and recordings happen on your phone. The developer has no server and receives nothing from the app.
- There is no account, no advertising, no analytics and no tracking.
- The app goes online only to download public threat lists, and to look up one app's fingerprint if you ask it to.

## What the app reads on your phone

- **Installed apps:** their names, permissions, settings and code, to find malware and spyware.
- **Security settings:** such as screen lock, patch date and USB debugging, to point out weak spots.
- **Files you choose:** an app file you open with ShieldScan, to check it before you install it.
- **Links you check:** text you paste, share or select. It is checked and not stored.
- **Names of sites you open (optional):** if you turn on link checks, a VPN that runs only on your phone looks at the site names that browsers, and apps that open links themselves, look up. It does not send them to the developer. They go to your usual DNS server, as they would without ShieldScan.
- **Network traffic (optional):** if you start a capture, or let ShieldScan watch new apps, it records the traffic of the apps concerned in a file on your phone. Encrypted contents stay encrypted. Unencrypted traffic can be read in that file.
- **Which app is open (optional):** if you allow usage access, ShieldScan looks at this to connect its VPN only when needed. It is not stored.
- **Root permissions (optional):** if your phone is rooted and you ask for it, the list of apps that were given root.

## What leaves your phone

- **Threat lists.** ShieldScan downloads lists from GitHub, GitLab, abuse.ch, Spamhaus and Phishing Army. As with any download, these services see your IP address and the time. Nothing about your apps or your browsing is sent.
- **App look-ups, only if you ask.** If you enter your own key and tap "Look up", ShieldScan sends the SHA-256 fingerprint of that one app, with your key, to VirusTotal or to MalwareBazaar at abuse.ch. This can tell them which app you have. The app itself is never uploaded. Their own privacy policies apply.
- **Recordings you share.** A recording leaves your phone only if you tap Share and choose where to send it.

Nothing is sold, and nothing is shared for advertising.

## How long data is kept

- Scan results are kept until the next scan replaces them.
- ShieldScan keeps the last 5 captures. The record of a watched app is deleted about 7 days after its watch ends.
- The last 30 link warnings are kept with the site name and the reason, until you clear them.
- Your keys are kept until you remove them.

All of this is in the app's private storage and is left out of Android backups. To delete everything, clear the app's storage in Android settings or uninstall ShieldScan.

## Permissions

- **See all installed apps:** needed to scan them.
- **Internet and network state:** to download threat lists, do the look-ups you ask for and pass traffic on.
- **Notifications:** to warn you.
- **Run in the background and start with the phone:** for real-time protection.
- **Install and remove apps:** to open Android's own screens after you choose Install or Uninstall. Android always asks you first.
- **VPN (optional):** for link checks, captures and watching new apps, as described above.
- **Usage access (optional):** to connect the VPN only when it is needed.
- **Device administrator (optional):** only so that other apps cannot remove ShieldScan. It is given no other power.

You can withdraw each optional permission at any time in Android settings.

## Your choices and rights

You can see, clear or delete the data on your phone yourself, as described above. The developer holds no data about you, so there is nothing for the developer to hand over, correct or delete. For data held by VirusTotal or abuse.ch, contact them.

## Children

ShieldScan is not aimed at children, and the developer knowingly collects no data from anyone.

## Changes

If this policy changes, the new text is published here and included in the next version of the app, with a new date at the top.

## Contact

Open an issue at github.com/veer14974/shieldscan/issues. Issues are public, so please leave out personal details.
