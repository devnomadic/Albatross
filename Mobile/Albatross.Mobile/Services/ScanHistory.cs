using System.Text.Json;
using Albatross.Services;

namespace Albatross.Mobile.Services;

public sealed class HistoryEntry
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Url { get; set; } = string.Empty;
    public string? FinalUrl { get; set; }
    public string? Title { get; set; }
    public int? Score { get; set; }
    public string RiskLevel { get; set; } = "unknown";
    public DateTimeOffset ScannedAt { get; set; } = DateTimeOffset.Now;

    // Display helpers for the history list
    public string DisplayTitle => string.IsNullOrWhiteSpace(Title) ? (Uri.TryCreate(Url, UriKind.Absolute, out var u) ? u.Host : Url) : Title!;
    public string RiskLabel => RiskLevel.ToUpperInvariant();
    public string WhenText => ScannedAt.LocalDateTime.ToString("g");
}

/// <summary>
/// Recent scans. The index lives in Preferences; each full response (including the screenshot) is a JSON
/// file in the app data folder so a past assessment can be reopened offline.
/// </summary>
public sealed class ScanHistory
{
    private const string IndexKey = "history.index";
    private const int MaxEntries = 50;

    private readonly string _folder = Path.Combine(FileSystem.AppDataDirectory, "scans");
    private readonly SemaphoreSlim _lock = new(1, 1);

    public event EventHandler? Changed;

    public static IReadOnlyList<HistoryEntry> GetEntries()
    {
        var json = Preferences.Default.Get(IndexKey, "[]");
        try
        {
            return JsonSerializer.Deserialize<List<HistoryEntry>>(json) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    public async Task AddAsync(string scannedUrl, UrlScanResult result)
    {
        var summary = result.Response.Summary;
        var entry = new HistoryEntry
        {
            Url = scannedUrl,
            FinalUrl = summary?.FinalUrl,
            Title = summary?.Title,
            Score = summary?.SecurityScore,
            RiskLevel = string.IsNullOrWhiteSpace(summary?.RiskLevel) ? "unknown" : summary!.RiskLevel!.ToLowerInvariant()
        };

        await _lock.WaitAsync();
        try
        {
            Directory.CreateDirectory(_folder);
            await File.WriteAllTextAsync(PathFor(entry.Id), result.RawJson);

            var entries = GetEntries().ToList();
            entries.Insert(0, entry);
            foreach (var stale in entries.Skip(MaxEntries)) TryDelete(PathFor(stale.Id));
            Save(entries.Take(MaxEntries).ToList());
        }
        finally
        {
            _lock.Release();
        }
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public async Task<UrlScanResult?> LoadAsync(HistoryEntry entry)
    {
        var path = PathFor(entry.Id);
        if (!File.Exists(path)) return null;
        return ScanApiClient.FromJson(await File.ReadAllTextAsync(path));
    }

    public void Remove(HistoryEntry entry)
    {
        TryDelete(PathFor(entry.Id));
        Save(GetEntries().Where(e => e.Id != entry.Id).ToList());
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public void Clear()
    {
        if (Directory.Exists(_folder)) Directory.Delete(_folder, recursive: true);
        Preferences.Default.Remove(IndexKey);
        Changed?.Invoke(this, EventArgs.Empty);
    }

    private static void Save(List<HistoryEntry> entries) =>
        Preferences.Default.Set(IndexKey, JsonSerializer.Serialize(entries));

    // Ids are generated GUIDs ("N" format), never user input, so they are safe as file names
    private string PathFor(string id) => Path.Combine(_folder, id + ".json");

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { }
    }
}
