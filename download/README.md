# Downloads

| File | What it is |
|---|---|
| `ShieldScan.apk` | The app. Copy to an Android 10+ phone, open, allow the install, tap **Scan now**. |
| `ShieldScan-test-threat.apk` | A harmless decoy that looks dangerous — install it to confirm ShieldScan flags it, then uninstall. |

Verify a download against `checksums.txt`:

    sha256sum -c checksums.txt

`ShieldScan.apk` is signed with the project's development key (certificate SHA-256
`76f6d394748e4c95cc04a5d85e5a44046e46bd35ca95ba6fe499ddaf57620f4c`). For your own distribution, build
with your own keystore (see the top-level README) so the in-app tamper check tracks your key.

Prefer attaching these to a **GitHub Release** rather than committing new APKs here on every update, to
keep the repository small.
