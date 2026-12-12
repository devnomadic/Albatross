using Albatross.Mobile.Services;

namespace Albatross.Mobile.Pages;

public partial class SettingsPage : ContentPage
{
    private readonly AppSettings _settings;
    private bool _loading;

    public SettingsPage(AppSettings settings)
    {
        InitializeComponent();
        _settings = settings;
        EnvironmentPicker.ItemsSource = Enum.GetNames<ApiEnvironment>();
        VersionLabel.Text = $"Albatross {AppInfo.Current.VersionString} ({AppInfo.Current.BuildString})";
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        _loading = true;
        AiSwitch.IsToggled = _settings.EnableAi;
        ScreenshotSwitch.IsToggled = _settings.CaptureScreenshot;
        AutoSwitch.IsToggled = _settings.AssessAutomatically;
        HistorySwitch.IsToggled = _settings.SaveHistory;
        EnvironmentPicker.SelectedIndex = (int)_settings.Environment;
        CustomUrlEntry.Text = _settings.CustomApiUrl;
        _loading = false;
        UpdateApiDisplay();
    }

    private void OnToggled(object? sender, ToggledEventArgs e)
    {
        if (_loading) return;
        _settings.EnableAi = AiSwitch.IsToggled;
        _settings.CaptureScreenshot = ScreenshotSwitch.IsToggled;
        _settings.AssessAutomatically = AutoSwitch.IsToggled;
        _settings.SaveHistory = HistorySwitch.IsToggled;
    }

    private void OnEnvironmentChanged(object? sender, EventArgs e)
    {
        if (_loading || EnvironmentPicker.SelectedIndex < 0) return;
        _settings.Environment = (ApiEnvironment)EnvironmentPicker.SelectedIndex;
        UpdateApiDisplay();
    }

    private void OnCustomUrlCompleted(object? sender, EventArgs e) => SaveCustomUrl();

    private void OnCustomUrlUnfocused(object? sender, FocusEventArgs e) => SaveCustomUrl();

    private void SaveCustomUrl()
    {
        _settings.CustomApiUrl = CustomUrlEntry.Text ?? string.Empty;
        UpdateApiDisplay();
    }

    private void UpdateApiDisplay()
    {
        var custom = _settings.Environment == ApiEnvironment.Custom;
        CustomUrlEntry.IsVisible = custom;
        var invalidCustom = custom && _settings.ApiBaseUrl != _settings.CustomApiUrl.TrimEnd('/');
        ApiUrlLabel.Text = invalidCustom
            ? $"Custom URL must start with https://. Using {_settings.ApiBaseUrl}"
            : _settings.ApiBaseUrl;
    }
}
