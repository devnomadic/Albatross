using Albatross.Mobile.Services;
using Albatross.Mobile.Services.Monitor;
#if ANDROID
using Albatross.Mobile.Monitor;
#endif

namespace Albatross.Mobile.Pages;

public partial class MonitorPage : ContentPage
{
    private const int ShownEvents = 50;
    private const int ShownActivity = 25;

    private readonly AppSettings _settings;
    private readonly HttpClient _http;
    private IDispatcherTimer? _timer;
    private bool _updating;
    private DateTime _startRequestedAt = DateTime.MinValue;
    private long _shownActivityVersion = -1;
    private bool _showAllActivity;

    public MonitorPage(AppSettings settings, HttpClient http)
    {
        InitializeComponent();
        _settings = settings;
        _http = http;
    }

    private static string CacheDirectory => Path.Combine(FileSystem.AppDataDirectory, "threat-lists");

    protected override void OnAppearing()
    {
        base.OnAppearing();
        MonitorLog.Initialize(Path.Combine(FileSystem.AppDataDirectory, "monitor-events.json"));
        MonitorLog.Changed += OnMonitorChanged;
        ThreatLists.Changed += OnMonitorChanged;

        _updating = true;
        BlockSwitch.IsToggled = _settings.MonitorBlockThreats;
        FullTunnelSwitch.IsToggled = _settings.MonitorFullTunnel;
        _updating = false;

        // Counters change per lookup without an event; refresh them while the page is visible
        _timer = Dispatcher.CreateTimer();
        _timer.Interval = TimeSpan.FromSeconds(2);
        _timer.Tick += (_, _) => Refresh();
        _timer.Start();

        Refresh();
        _ = LoadCachedListsAsync();
    }

    protected override void OnDisappearing()
    {
        MonitorLog.Changed -= OnMonitorChanged;
        ThreatLists.Changed -= OnMonitorChanged;
        _timer?.Stop();
        _timer = null;
        _shownActivityVersion = -1; // redraw on return
        base.OnDisappearing();
    }

    private void OnMonitorChanged(object? sender, EventArgs e) => Dispatcher.Dispatch(Refresh);

    /// <summary>Shows list sizes before the monitor is first started, if they were downloaded earlier.</summary>
    private async Task LoadCachedListsAsync()
    {
        if (ThreatLists.Current is not null || !Directory.Exists(CacheDirectory)) return;
        try
        {
            await Task.Run(() => ThreatLists.LoadAsync(_http, CacheDirectory));
        }
        catch (Exception)
        {
            // Shown as "not downloaded yet"
        }
    }

    /// <summary>
    /// What the switch should show. Stays on briefly after the user turns it on, before the service reports in,
    /// so a refresh in that gap doesn't flip it back (and the flip isn't mistaken for the user turning it off).
    /// </summary>
    private bool SwitchShouldBeOn => MonitorLog.Status switch
    {
        MonitorStatus.On or MonitorStatus.Starting => true,
        MonitorStatus.Off => DateTime.UtcNow - _startRequestedAt < TimeSpan.FromSeconds(15),
        _ => false
    };

    private void Refresh()
    {
#if ANDROID
        var supported = true;
#else
        var supported = false;
#endif
        var status = MonitorLog.Status;

        if (status != MonitorStatus.Off) _startRequestedAt = DateTime.MinValue; // the service has reported in

        _updating = true;
        if (MonitorSwitch.IsToggled != SwitchShouldBeOn) MonitorSwitch.IsToggled = SwitchShouldBeOn;
        MonitorSwitch.IsEnabled = supported && status != MonitorStatus.Starting;
        BlockSwitch.IsEnabled = supported;
        FullTunnelRow.IsVisible = FullTunnelSupported;
        _updating = false;

        (StatusLabel.Text, StatusLabel.TextColor) = status switch
        {
            MonitorStatus.On => ("On", Color.FromArgb("#1E7A46")),
            MonitorStatus.Starting => ("Starting…", Color.FromArgb("#A15C07")),
            MonitorStatus.Error => ("Couldn't start", Color.FromArgb("#B42318")),
            _ => ("Off", Color.FromArgb("#5B6875"))
        };
        StatusDetailLabel.Text = supported
            ? status switch
            {
                MonitorStatus.Off => "Turn on to start checking.",
                _ => MonitorLog.StatusDetail ?? string.Empty
            }
            : "The connection monitor is available on Android.";
        StatusDetailLabel.IsVisible = !string.IsNullOrEmpty(StatusDetailLabel.Text);

        LookupsLabel.Text = MonitorLog.LookupsChecked.ToString("N0");
        var showConnections = FullTunnelSupported && _settings.MonitorFullTunnel;
        ConnectionsStat.IsVisible = showConnections;
        Grid.SetColumn(FlaggedStat, showConnections ? 2 : 1);
        ConnectionsLabel.Text = MonitorLog.ConnectionsChecked.ToString("N0");
        FlaggedLabel.Text = MonitorLog.ThreatsFlagged.ToString("N0");
        FlaggedCaption.Text = _settings.MonitorBlockThreats ? "threats blocked" : "threats flagged";
        StatsCard.IsVisible = supported;

        var lists = ThreatLists.Current;
        ListsLabel.Text = lists is null
            ? "Threat lists download when the monitor is first turned on (about 6 MB)."
            : $"{lists.DomainCount:N0} domains and {lists.BadIPv4.Length:N0} IPs, updated {Describe(lists.OldestDownload)}."
              + (lists.Errors.Count > 0 ? $"\n{string.Join("\n", lists.Errors)}" : string.Empty);

        var events = MonitorLog.Events;
        BindableLayout.SetItemsSource(EventsList, events.Take(ShownEvents).ToList());
        NoEventsLabel.IsVisible = events.Count == 0;
        ClearButton.IsVisible = events.Count > 0;

        ActivityCard.IsVisible = supported;
        RefreshActivity();
    }

    /// <summary>Redraws the activity list only when it has changed, since the timer ticks every 2 s.</summary>
    private void RefreshActivity()
    {
        var version = MonitorLog.ActivityVersion;
        if (version == _shownActivityVersion) return;
        _shownActivityVersion = version;

        var activity = MonitorLog.Activity;
        var shown = _showAllActivity ? activity : activity.Take(ShownActivity).ToList();
        BindableLayout.SetItemsSource(ActivityList, shown);
        NoActivityLabel.IsVisible = activity.Count == 0;
        ActivityMoreButton.IsVisible = activity.Count > ShownActivity;
        ActivityMoreButton.Text = _showAllActivity ? "Show fewer" : $"Show all {activity.Count}";
    }

    private void OnActivityMoreClicked(object? sender, EventArgs e)
    {
        _showAllActivity = !_showAllActivity;
        _shownActivityVersion = -1;
        RefreshActivity();
    }

    private static string Describe(DateTimeOffset? when)
    {
        if (when is null) return "never";
        var age = DateTimeOffset.UtcNow - when.Value;
        if (age < TimeSpan.FromHours(1)) return "just now";
        if (age < TimeSpan.FromDays(1)) return $"{(int)age.TotalHours} h ago";
        return when.Value.ToLocalTime().ToString("d MMM");
    }

    private async void OnMonitorToggled(object? sender, ToggledEventArgs e)
    {
        // Ignore our own updates, which can arrive after _updating is cleared
        if (_updating || e.Value == SwitchShouldBeOn) return;
#if ANDROID
        if (e.Value)
        {
            _startRequestedAt = DateTime.UtcNow;
            // Alerts need notification permission on Android 13+; the monitor still works without it
            await Permissions.RequestAsync<Permissions.PostNotifications>();
            if (!await MonitorController.StartAsync())
            {
                _startRequestedAt = DateTime.MinValue;
                await DisplayAlertAsync("Monitor not started",
                    "Android needs your OK to run the monitor as a VPN. Nothing leaves your phone: it only checks lookups locally.",
                    "OK");
            }
        }
        else
        {
            _startRequestedAt = DateTime.MinValue;
            MonitorController.Stop();
        }
#else
        await Task.CompletedTask;
#endif
        Refresh();
    }

    /// <summary>Full-tunnel mode needs Android 10+ (and the native stack, which is only bundled for Android).</summary>
    private static bool FullTunnelSupported =>
#if ANDROID
        OperatingSystem.IsAndroidVersionAtLeast(29);
#else
        false;
#endif

    private void OnFullTunnelToggled(object? sender, ToggledEventArgs e)
    {
        if (_updating) return;
        _settings.MonitorFullTunnel = e.Value;
#if ANDROID
        MonitorController.Restart();
#endif
        Refresh();
    }

    private void OnBlockToggled(object? sender, ToggledEventArgs e)
    {
        if (_updating) return;
        _settings.MonitorBlockThreats = e.Value;
#if ANDROID
        MonitorController.Restart();
#endif
        Refresh();
    }

    private async void OnUpdateListsClicked(object? sender, EventArgs e)
    {
        UpdateListsButton.IsEnabled = false;
        UpdateListsButton.Text = "Updating…";
        try
        {
            var lists = await Task.Run(() => ThreatLists.LoadAsync(_http, CacheDirectory, forceRefresh: true));
            if (lists.Errors.Count > 0)
            {
                await DisplayAlertAsync("Some lists didn't update", string.Join("\n", lists.Errors), "OK");
            }
        }
        catch (Exception ex)
        {
            await DisplayAlertAsync("Update failed", ex.Message, "OK");
        }
        finally
        {
            UpdateListsButton.IsEnabled = true;
            UpdateListsButton.Text = "Update lists now";
            Refresh();
        }
    }

    private async void OnClearClicked(object? sender, EventArgs e)
    {
        if (await DisplayAlertAsync("Clear alerts?", "This deletes the monitor's alert history from this device.", "Clear", "Cancel"))
        {
            MonitorLog.Clear();
        }
    }
}
