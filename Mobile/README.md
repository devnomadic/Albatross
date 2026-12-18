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
| `Pages/SettingsPage` | AI and screenshot toggles, auto-check, history, API environment |
| `Services/QrPayload` | Gets a link out of QR text (URL, bare domain, `URLTO:`, `MEBKM:`) and labels non-links |
| `Services/ScanReport` | Turns the API response into what the result screen shows |

`QrPayload` and `ScanReport` don't depend on MAUI. Their tests are in `Tests/MobileScanTests.cs`.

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
Mobile/scripts/publish-android-release.sh 1.0 2   # display version, version code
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
