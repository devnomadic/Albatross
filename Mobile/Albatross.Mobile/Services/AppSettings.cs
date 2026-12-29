namespace Albatross.Mobile.Services;

public enum ApiEnvironment
{
    Preview,
    Production,
    Custom
}

/// <summary>User preferences, persisted with MAUI Preferences.</summary>
public sealed class AppSettings
{
    // The dedicated API hostnames skip the web app's HMAC / browser-origin checks (see cloudflare-worker.js),
    // so a native client can call them directly.
    public const string ProductionApiUrl = "https://albatross-api.devnomadic.com";
    public const string PreviewApiUrl = "https://albatross-apipreview.devnomadic.com";

    private readonly IPreferences _prefs = Preferences.Default;

    public ApiEnvironment Environment
    {
        // Production is the default; Preview and Custom are opt-in from Settings
        get => Enum.TryParse<ApiEnvironment>(_prefs.Get("api.environment", nameof(ApiEnvironment.Production)), out var env) ? env : ApiEnvironment.Production;
        set => _prefs.Set("api.environment", value.ToString());
    }

    public string CustomApiUrl
    {
        get => _prefs.Get("api.customUrl", string.Empty);
        set => _prefs.Set("api.customUrl", value.Trim());
    }

    public string ApiBaseUrl => Environment switch
    {
        ApiEnvironment.Production => ProductionApiUrl,
        ApiEnvironment.Custom when Uri.TryCreate(CustomApiUrl, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps
            => CustomApiUrl.TrimEnd('/'),
        _ => PreviewApiUrl
    };

    /// <summary>Include the Workers AI assessment (slower, adds a plain-language summary).</summary>
    public bool EnableAi
    {
        get => _prefs.Get("scan.enableAi", true);
        set => _prefs.Set("scan.enableAi", value);
    }

    /// <summary>Capture a screenshot of the page via the headless browser.</summary>
    public bool CaptureScreenshot
    {
        get => _prefs.Get("scan.screenshot", true);
        set => _prefs.Set("scan.screenshot", value);
    }

    /// <summary>Start the assessment as soon as a link is scanned instead of asking first.</summary>
    public bool AssessAutomatically
    {
        get => _prefs.Get("scan.auto", false);
        set => _prefs.Set("scan.auto", value);
    }

    public bool SaveHistory
    {
        get => _prefs.Get("history.enabled", true);
        set => _prefs.Set("history.enabled", value);
    }

    /// <summary>
    /// Connection monitor: answer known-bad lookups with NXDOMAIN (true), or only alert and let them resolve.
    /// </summary>
    public bool MonitorBlockThreats
    {
        get => _prefs.Get("monitor.block", true);
        set => _prefs.Set("monitor.block", value);
    }

    /// <summary>
    /// Connection monitor: route all traffic through the on-device gate so every connection's destination is checked,
    /// not just lookups (Android 10+). Off by default: it costs some battery and throughput.
    /// </summary>
    public bool MonitorFullTunnel
    {
        get => _prefs.Get("monitor.fullTunnel", false);
        set => _prefs.Set("monitor.fullTunnel", value);
    }
}
