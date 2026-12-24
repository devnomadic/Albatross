using Albatross.Mobile.Services;
using Albatross.Services;

namespace Albatross.Mobile.Pages;

public partial class ResultPage : ContentPage
{
    private readonly ScanApiClient _api;
    private readonly ScanHistory _history;
    private readonly AppSettings _settings;
    private readonly string _url;
    private UrlScanResult? _result;
    private ScanReport? _report;
    private CancellationTokenSource? _cts;

    /// <param name="existing">A stored result (from history) to show instead of running a new scan.</param>
    /// <param name="scannedAt">When <paramref name="existing"/> was produced.</param>
    public ResultPage(ScanApiClient api, ScanHistory history, AppSettings settings, string url,
        UrlScanResult? existing = null, DateTimeOffset? scannedAt = null)
    {
        InitializeComponent();
        _api = api;
        _history = history;
        _settings = settings;
        _url = url;
        LoadingUrl.Text = url;

        if (existing is not null)
        {
            ShowResult(existing, scannedAt ?? DateTimeOffset.Now);
            ToolbarItems.Add(new ToolbarItem("Scan again", null, () => _ = RunScanAsync()));
        }
        else
        {
            _ = RunScanAsync();
        }
    }

    private async Task RunScanAsync()
    {
        using var cts = new CancellationTokenSource();
        var token = cts.Token;
        var previous = _cts;
        _cts = cts;

        try
        {
            if (previous is not null) await previous.CancelAsync();
            SetState(loading: true);

            var result = await _api.ScanAsync(_url, token);
            if (token.IsCancellationRequested) return;

            ShowResult(result, DateTimeOffset.Now);
            if (_settings.SaveHistory) await _history.AddAsync(_url, result);
        }
        catch (OperationCanceledException)
        {
            // Cancelled by the user or by leaving the page
        }
        catch (ScanFailedException ex)
        {
            ShowError(ex.Message);
        }
        catch (Exception ex)
        {
            ShowError($"Something went wrong: {ex.Message}");
        }
        finally
        {
            // Never leave a disposed source behind; a newer scan may already have replaced it
            if (_cts == cts) _cts = null;
        }
    }

    private void ShowResult(UrlScanResult result, DateTimeOffset scannedAt)
    {
        _result = result;
        _report = new ScanReport(result.Response, _url);
        ResultView.BindingContext = _report;

        Screenshot.Source = _report.ScreenshotBase64 is { } b64
            ? ImageSource.FromStream(() => new MemoryStream(Convert.FromBase64String(b64)))
            : null;

        // Dangerous links get a de-emphasised Open button; the tap still asks for confirmation
        if (_report.IsDangerous)
        {
            OpenButton.Style = (Style)Application.Current!.Resources["SecondaryButton"];
            OpenButton.Text = "Open…";
        }

        Footer.Text = $"Checked {scannedAt.LocalDateTime:g}. Albatross runs a passive scan; a good score doesn't guarantee a site is safe.";
        SetState(loading: false);
        ResultView.IsVisible = true;
    }

    private void ShowError(string message)
    {
        ErrorMessage.Text = message;
        LoadingView.IsVisible = false;
        ResultView.IsVisible = false;
        ErrorView.IsVisible = true;
    }

    private void SetState(bool loading)
    {
        LoadingView.IsVisible = loading;
        ErrorView.IsVisible = false;
        ResultView.IsVisible = !loading && _report is not null;
        if (loading) _ = GlideAsync();
    }

    private bool _gliding;

    /// <summary>Bobs the pixel albatross up and down while the loading view is showing.</summary>
    private async Task GlideAsync()
    {
        if (_gliding) return;
        _gliding = true;
        try
        {
            while (LoadingView.IsVisible)
            {
                await LoadingBird.TranslateToAsync(0, -10, 1100, Easing.SinInOut);
                await LoadingBird.TranslateToAsync(0, 6, 1100, Easing.SinInOut);
            }
            LoadingBird.TranslationY = 0;
        }
        finally
        {
            _gliding = false;
        }
    }

    private async void OnCancelClicked(object? sender, EventArgs e)
    {
        if (_cts is { } cts) await cts.CancelAsync();
        await Navigation.PopAsync();
    }

    private async void OnRetryClicked(object? sender, EventArgs e) => await RunScanAsync();

    private async void OnOpenClicked(object? sender, EventArgs e)
    {
        if (_report is null) return;
        // Open the address that was scanned; the redirect chain was assessed as part of it
        var target = _report.ScannedUrl;

        var message = _report.IsDangerous
            ? $"Albatross rated this link {_report.RiskLabel.ToLowerInvariant()}. Opening it could expose you to phishing or malware.\n\n{target}"
            : $"Open this link in your browser?\n\n{target}";
        var confirmed = await DisplayAlertAsync(_report.IsDangerous ? "Open a risky link?" : "Open link",
            message, _report.IsDangerous ? "Open anyway" : "Open", "Cancel");
        if (!confirmed) return;

        await Browser.Default.OpenAsync(new Uri(target), BrowserLaunchMode.SystemPreferred);
    }

    private async void OnCopyClicked(object? sender, EventArgs e)
    {
        if (_report is null) return;
        await Clipboard.Default.SetTextAsync(_report.ScannedUrl);
        await DisplayAlertAsync("Copied", "The link was copied to the clipboard.", "OK");
    }

    private async void OnShareClicked(object? sender, EventArgs e)
    {
        if (_report is null) return;
        // Share the assessment, not just the link, so the recipient sees the verdict first
        var text = $"Albatross check: {_report.RiskLabel} ({_report.ScoreText}/100). {_report.Verdict}.\n{_report.ScannedUrl}";
        if (_report.LandsElsewhere) text += $"\nRedirects to: {_report.FinalUrl}";
        await Share.Default.RequestAsync(new ShareTextRequest { Title = "Link assessment", Text = text });
    }
}
