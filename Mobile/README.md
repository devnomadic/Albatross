# Albatross (mobile)

A .NET MAUI app for Android and iOS. It reads a QR code, shows the link without opening it, and runs it
through the Albatross URL scan API. You get a risk verdict, score, redirect destination, findings, an
optional AI summary and a screenshot of the page.

## How it talks to the API

The app calls the worker's dedicated API hostnames, which skip the web app's HMAC and browser-origin checks:

```
GET https://albatross-api.devnomadic.com/?url=<base64url>&enableai=true&screenshot=true
```

**Production** (`albatross-api.devnomadic.com`) is the default. **Preview** (`albatross-apipreview.devnomadic.com`)
and **Custom** can be chosen in Settings. Production needs a Worker build that includes URL scanning;
an older build answers `Missing required parameter: ipaddress`.

The response models (`Services/UrlScanModels.cs`, `WorkerInfo.cs`) and the URL validation and encoding
(`Services/UrlScanInput.cs`) are shared with the Blazor app, so the two apps stay in step.

## Layout

| Path | Purpose |
| --- | --- |
| `Pages/ScanPage` | Camera scanner (QR only), type-a-link, scan-from-photo |
| `Pages/ResultPage` | Assessment: verdict, actions, findings, site facts, screenshot |
| `Pages/HistoryPage` | Last 50 reports, stored on the device and viewable offline |
| `Pages/MonitorPage` | Connection monitor: on/off, block or alert-only, check every connection, list status, recent alerts (Android only) |
| `Pages/SettingsPage` | AI and screenshot toggles, auto-check, history, API environment |
| `Services/QrPayload` | Gets a link out of QR text (URL, bare domain, `URLTO:`, `MEBKM:`) and labels non-links |
| `Services/ScanReport` | Turns the API response into what the result screen shows |
| `Services/Monitor/` | Connection monitor: HaGeZi list download/cache/matching, IPv4/UDP and DNS packet handling, alert log, SOCKS5 gate |
| `Platforms/Android/Monitor/` | The monitor's `VpnService`, the hev-socks5-tunnel wrapper (`FullTunnel`) and the code that starts and stops it |

`QrPayload`, `ScanReport` and `Services/Monitor/` don't depend on MAUI. Their tests are in `Tests/MobileScanTests.cs`,
`Tests/MonitorTests.cs` and `Tests/Socks5GateTests.cs`.

## Connection monitor (Android)

The Monitor tab checks every app's DNS lookups against the same HaGeZi lists the URL scan uses
([hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists), GPL-3.0): Threat Intelligence Feeds (medium),
Fake, and the TIF IP list. That's about 268k domains and 39k IPv4 addresses, roughly 6 MB, downloaded from jsDelivr
(raw GitHub as a fallback), cached in app data and refreshed daily.

It has two modes. **DNS only** is the default. **Check every connection** (Android 10+) adds direct-IP checks.

How DNS-only mode works:

- It runs as a local `VpnService`. The only route into the tunnel is the VPN's own DNS address (`10.111.222.53`),
  so the tunnel sees lookups and nothing else. All other traffic goes out on the normal network, unproxied.
- Each query's name (and its parent domains), the CNAMEs in the answer and the IPv4 answers are checked.
  Then the query is forwarded to the real network's DNS servers from a protected socket. The app excludes
  itself from the VPN.
- The network's DNS servers are queried together and the first answer wins. If none answer within 2 s, the
  query goes to public DNS (1.1.1.1, 8.8.8.8) instead, and the network's servers are skipped for a minute. Without
  this, a network with broken DNS (an emulator after the Mac changes networks, for example) broke every app.
- **Block threats** on (the default): listed lookups get `NXDOMAIN`. Off: they resolve normally and are only logged.
- New alerts post a notification. Repeats within an hour are folded into one entry. The log keeps 200 entries
  in `monitor-events.json`.
- It supports always-on VPN. Only flagged lookups and connections are saved to disk.
- **Recently checked** on the Monitor tab lists the last 100 domains and IPs checked, with the verdict and the
  first IPv4 answer or the matching list. Repeats fold into one entry. This list is kept in memory only (never
  written to disk) and is cleared each time the monitor starts.

How **Check every connection** works:

- The tunnel takes the default route (`0.0.0.0/0`, plus `::/0` when the network has IPv6). Packets go to
  [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (MIT, lwIP-based tun2socks). It turns each
  TCP connection and UDP flow into a SOCKS5 request to `Socks5Gate`, which listens on `127.0.0.1` with a random
  username and password for each session.
- The gate checks the destination IPv4 against the TIF IP list. Listed destinations get SOCKS reply 2 and an
  alert, or are relayed and alerted when blocking is off. Everything else goes out on a protected socket.
  Results are cached per address, port and protocol for a minute.
- DNS sent to the VPN's DNS address, over UDP or TCP, gets the same domain checks as DNS-only mode.
  DNS-over-TLS to that address is refused, so clients fall back to plain DNS.
- If hev exits unexpectedly, the service stops and shows an error rather than leaving traffic blackholed.
- The native library comes from the hev-socks5-tunnel release `.aar`. The build downloads it into `obj/` and
  checks its SHA-256 (`FetchHevSocks5Tunnel` in the csproj), so no binaries are committed. Its licences, and
  those of lwIP, libyaml and hev-task-system, are in `Platforms/Android/Monitor/THIRD-PARTY-NOTICES.md`.
  They have to ship with release builds.
- The `.aar` needs Android 10 (API 29). Because .NET loads every bundled native library at startup, the whole
  app's minimum is now Android 10, not 7.
- Measured on the API 36 emulator (Debug build): a 50 MB HTTP download took 25 s through the tunnel, against
  12 s without it. Normal browsing, DNS and UDP worked, and turning it off restored the network cleanly.

Limits:

- In DNS-only mode, apps that connect to an IP **without a lookup** aren't seen. Turn on **Check every
  connection** for those. Adding the bad IPs as VPN routes was tried and dropped: Android copies the whole route
  table into every network callback, and about 2,000 routes (281 KB) already overflowed binder for Google Play
  services and the network stack (API 36 emulator).
- In full-tunnel mode, a blocked TCP connection is first accepted by lwIP and then closed. Apps see a reset,
  not "connection refused". Alerts can't name the app either, because tun2socks doesn't know which app opened
  the connection.
- The lists are IPv4-only, so IPv6 connections are relayed unchecked. DNS sent straight to a public resolver
  (for example `8.8.8.8:53`) is relayed without domain checks. The IPs it returns are still checked when the
  app connects.
- These aren't covered: apps with their own DNS-over-HTTPS, Private DNS set to a specific hostname, and work profiles.
- Only one VPN can run at a time, so turning the monitor on replaces any other VPN app.
- Google Play requires the VPN permission declaration form (core functionality: network security monitoring).

## Safety behaviour

- Scanned links are never opened automatically. The camera pauses and shows the link first.
- Opening a link always asks for confirmation. High and critical results say why and use a toned-down button.
- **Share** sends the verdict along with the link.

## Build

Requirements: .NET 10 SDK, the `maui-android` workload, JDK 21 and the Android SDK. iOS also needs full
Xcode and the `maui-ios` workload.

```bash
dotnet workload install maui-android
export JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home   # brew install openjdk@21
dotnet build -t:InstallAndroidDependencies -f net10.0-android -p:AcceptAndroidSDKLicenses=True   # first time only

cd Mobile/Albatross.Mobile
dotnet build -f net10.0-android                  # APK: bin/Debug/net10.0-android/com.devnomadic.albatross-Signed.apk
dotnet build -f net10.0-android -t:Run           # install and launch on a connected device or emulator
```

Always pass `-f`. On macOS the project also targets `net10.0-ios`, which won't build until Xcode is installed.

This project isn't in `Albatross.sln`, so the web app's CI (`dotnet restore` / `build` / `format`) is
unaffected. The root `Albatross.csproj` excludes `Mobile/**`.

## Release

Release builds are signed with the Play **upload key** when `ANDROID_KEYSTORE_PATH` is set; otherwise they
fall back to the debug key. The password is only ever read from the `ANDROID_KEYSTORE_PASSWORD` environment
variable. Keystores and other signing files are git-ignored.

**Locally:**

```bash
Mobile/scripts/publish-android-release.sh 1.1.0 2   # display version, version code
```

It uses `~/.keystores/albatross-upload.keystore`, reads the password from the macOS Keychain item
`albatross-android-keystore`, and writes `-Signed.aab` (for Play) and `-Signed.apk` (for sideloading) to
`Albatross.Mobile/bin/Release/net10.0-android/publish/`.

**CI** (`.github/workflows/mobile-release.yml`):

| Trigger | Result |
|---|---|
| Pull request touching `Mobile/**` or the shared models | Unit tests and a build |
| Tag `mobile-v1.2.0` | Signed `.aab`/`.apk` as a run artifact (kept 30 days), a **GitHub Release** with the APK and its SHA-256, and an upload to the Play **internal** track |
| Manual run (Actions tab) | Same, with a choice of track and an optional production rollout fraction |

The version code is the workflow run number, so it always increases. The display version comes from the tag.
A tag with a suffix such as `mobile-v1.2.0-beta.1` makes a pre-release. Release notes list the changes since
the previous `mobile-v*` tag. Anyone who can see the repository can download the APK from the release.

Repository secrets: `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`
(`albatross-upload`), and `PLAY_SERVICE_ACCOUNT_JSON`. Uploading to Play only happens when the repository
variable `PLAY_UPLOAD_ENABLED` is `true`. Turn it on after the Play Console app exists and the first `.aab`
has been uploaded by hand, because the Play API can't create an app.

Back up the keystore and its password. With Play App Signing a lost upload key can be reset, but it takes
days.
