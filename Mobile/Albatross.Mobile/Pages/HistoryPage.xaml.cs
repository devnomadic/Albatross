using Albatross.Mobile.Services;

namespace Albatross.Mobile.Pages;

public partial class HistoryPage : ContentPage
{
    private readonly ScanApiClient _api;
    private readonly ScanHistory _history;
    private readonly AppSettings _settings;

    public HistoryPage(ScanApiClient api, ScanHistory history, AppSettings settings)
    {
        InitializeComponent();
        _api = api;
        _history = history;
        _settings = settings;
        _history.Changed += (_, _) => MainThread.BeginInvokeOnMainThread(Refresh);
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        Refresh();
    }

    private void Refresh() => List.ItemsSource = _history.GetEntries();

    private async void OnSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (e.CurrentSelection.FirstOrDefault() is not HistoryEntry entry) return;
        List.SelectedItem = null;

        var result = await _history.LoadAsync(entry);
        if (result is null)
        {
            // Stored report is missing or unreadable: offer a fresh scan instead
            if (await DisplayAlertAsync("Report unavailable", "The saved report couldn't be read. Check the link again?", "Check again", "Cancel"))
            {
                await Navigation.PushAsync(new ResultPage(_api, _history, _settings, entry.Url));
            }
            return;
        }

        await Navigation.PushAsync(new ResultPage(_api, _history, _settings, entry.Url, result, entry.ScannedAt));
    }

    private void OnDeleteInvoked(object? sender, EventArgs e)
    {
        if (sender is SwipeItem { CommandParameter: HistoryEntry entry }) _history.Remove(entry);
    }

    private async void OnClearClicked(object? sender, EventArgs e)
    {
        if (_history.GetEntries().Count == 0) return;
        if (await DisplayAlertAsync("Clear history?", "This deletes all saved scan reports from this device.", "Clear", "Cancel"))
        {
            _history.Clear();
        }
    }
}
