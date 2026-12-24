using Albatross.Mobile.Services;
using BarcodeScanning;

namespace Albatross.Mobile.Pages;

public partial class ScanPage : ContentPage
{
    private readonly ScanApiClient _api;
    private readonly ScanHistory _history;
    private readonly AppSettings _settings;
    private QrPayloadResult? _detected;
    private bool _navigating;

    public ScanPage(ScanApiClient api, ScanHistory history, AppSettings settings)
    {
        InitializeComponent();
        _api = api;
        _history = history;
        _settings = settings;
        Camera.BarcodeSymbologies = BarcodeFormats.QRCode;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        _navigating = false;

        var status = await Permissions.CheckStatusAsync<Permissions.Camera>();
        if (status != PermissionStatus.Granted)
        {
            status = await Permissions.RequestAsync<Permissions.Camera>();
        }

        var granted = status == PermissionStatus.Granted;
        PermissionPanel.IsVisible = !granted;
        Viewfinder.IsVisible = granted;
        Camera.CameraEnabled = granted;
        Camera.PauseScanning = _detected is not null;
    }

    protected override void OnDisappearing()
    {
        Camera.CameraEnabled = false;
        Camera.TorchOn = false;
        base.OnDisappearing();
    }

    private void OnDetectionFinished(object? sender, OnDetectionFinishedEventArg e)
    {
        if (e.BarcodeResults.Count == 0) return;
        var value = e.BarcodeResults.Select(b => b.RawValue ?? b.DisplayValue).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));
        if (value is null) return;

        MainThread.BeginInvokeOnMainThread(async () => await HandlePayloadAsync(value));
    }

    private async Task HandlePayloadAsync(string raw)
    {
        if (_detected is not null || _navigating) return;

        Camera.PauseScanning = true;
        var payload = QrPayload.Parse(raw);
        ShowDetected(payload);

        if (payload.IsLink && _settings.AssessAutomatically)
        {
            await AssessAsync(payload.Url!);
        }
    }

    private void ShowDetected(QrPayloadResult payload)
    {
        _detected = payload;
        IdlePanel.IsVisible = false;
        DetectedPanel.IsVisible = true;

        DetectedKind.Text = payload.IsLink ? "Link found (not opened)" : payload.Kind;
        DetectedValue.Text = payload.IsLink ? payload.Url : payload.Raw;
        AssessButton.IsVisible = payload.IsLink;

        DetectedNote.IsVisible = true;
        DetectedNote.Text = payload switch
        {
            { IsLink: true, SchemeAssumed: true } => "The code held a bare domain, so https:// was added.",
            { IsLink: true } => "Nothing has been opened yet. Check the link to see whether it's safe.",
            _ => "This QR code doesn't contain a web link, so there's nothing to check."
        };
    }

    private void ResetScanner()
    {
        _detected = null;
        DetectedPanel.IsVisible = false;
        IdlePanel.IsVisible = true;
        Camera.PauseScanning = false;
    }

    private async Task AssessAsync(string url)
    {
        if (_navigating) return;
        _navigating = true;
        ResetScanner();
        await Navigation.PushAsync(new ResultPage(_api, _history, _settings, url));
    }

    private async void OnAssessClicked(object? sender, EventArgs e)
    {
        if (_detected?.Url is { } url) await AssessAsync(url);
    }

    private void OnScanAgainClicked(object? sender, EventArgs e) => ResetScanner();

    private async void OnCopyClicked(object? sender, EventArgs e)
    {
        var text = _detected?.Url ?? _detected?.Raw;
        if (string.IsNullOrEmpty(text)) return;
        await Clipboard.Default.SetTextAsync(text);
        DetectedNote.IsVisible = true;
        DetectedNote.Text = "Copied to clipboard.";
    }

    private void OnTorchClicked(object? sender, EventArgs e) => Camera.TorchOn = !Camera.TorchOn;

    private void OnOpenSettingsClicked(object? sender, EventArgs e) => AppInfo.Current.ShowSettingsUI();

    private async void OnEnterLinkClicked(object? sender, EventArgs e)
    {
        var clipboard = Clipboard.Default.HasText ? await Clipboard.Default.GetTextAsync() : null;
        var suggestion = clipboard is not null && QrPayload.Parse(clipboard).IsLink ? clipboard.Trim() : string.Empty;

        var input = await DisplayPromptAsync("Check a link", "Type or paste the address to check.",
            accept: "Check", cancel: "Cancel", placeholder: "https://example.com",
            maxLength: 2048, keyboard: Keyboard.Url, initialValue: suggestion);
        if (string.IsNullOrWhiteSpace(input)) return;

        var payload = QrPayload.Parse(input);
        if (!payload.IsLink)
        {
            await DisplayAlertAsync("Not a web link", "Enter an address like https://example.com.", "OK");
            return;
        }
        await AssessAsync(payload.Url!);
    }

    private async void OnFromPhotoClicked(object? sender, EventArgs e)
    {
        try
        {
            var photos = await MediaPicker.Default.PickPhotosAsync(new MediaPickerOptions { SelectionLimit = 1 });
            var photo = photos?.FirstOrDefault();
            if (photo is null) return;

            var results = await Methods.ScanFromImageAsync(photo);
            var value = results
                .Where(r => r.BarcodeFormat == BarcodeFormats.QRCode)
                .Select(r => r.RawValue ?? r.DisplayValue)
                .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));

            if (value is null)
            {
                await DisplayAlertAsync("No QR code found", "Couldn't find a QR code in that photo. Try a sharper, closer image.", "OK");
                return;
            }

            _detected = null;
            await HandlePayloadAsync(value);
        }
        catch (PermissionException)
        {
            await DisplayAlertAsync("Photo access needed", "Allow photo access in Settings to scan a QR code from an image.", "OK");
        }
    }
}
