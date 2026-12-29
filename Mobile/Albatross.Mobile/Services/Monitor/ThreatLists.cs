using System.Net;
using System.Net.Sockets;

namespace Albatross.Mobile.Services.Monitor;

/// <summary>One HaGeZi list the connection monitor uses.</summary>
/// <param name="Kind">"domains" (wildcard onlydomains format) or "ips" (one IPv4 address per line).</param>
public sealed record ThreatSource(string Id, string Name, string Category, string Kind, string Path);

/// <summary>A downloaded domain list: sorted (ordinal) for binary search, which keeps ~270k entries compact.</summary>
public sealed class DomainList
{
    private readonly string[] _domains;

    public DomainList(ThreatSource source, string[] sortedDomains, string? version, DateTimeOffset? downloadedAt)
    {
        Source = source;
        _domains = sortedDomains;
        Version = version;
        DownloadedAt = downloadedAt;
    }

    public ThreatSource Source { get; }
    public string? Version { get; }
    public DateTimeOffset? DownloadedAt { get; }
    public int Count => _domains.Length;

    public bool Contains(string domain) => Array.BinarySearch(_domains, domain, StringComparer.Ordinal) >= 0;
}

/// <summary>Why a host or address was flagged.</summary>
/// <param name="Indicator">The host or address that was checked.</param>
/// <param name="MatchedOn">The list entry it matched (a parent domain covers its subdomains).</param>
public sealed record ThreatMatch(string Indicator, string MatchedOn, ThreatSource Source);

/// <summary>An immutable snapshot of the loaded lists. Swapped atomically when the lists refresh.</summary>
public sealed class ThreatListSet
{
    public ThreatListSet(IReadOnlyList<DomainList> domainLists, ThreatSource? ipSource, uint[] badIPv4,
        DateTimeOffset? ipDownloadedAt, IReadOnlyList<string> errors)
    {
        DomainLists = domainLists;
        IpSource = ipSource;
        BadIPv4 = badIPv4;
        IpDownloadedAt = ipDownloadedAt;
        Errors = errors;
    }

    public IReadOnlyList<DomainList> DomainLists { get; }
    public ThreatSource? IpSource { get; }

    /// <summary>Sorted, distinct IPv4 addresses (host byte order).</summary>
    public uint[] BadIPv4 { get; }

    public DateTimeOffset? IpDownloadedAt { get; }
    public IReadOnlyList<string> Errors { get; }

    public int DomainCount => DomainLists.Sum(l => l.Count);
    public bool IsEmpty => DomainLists.Count == 0 && BadIPv4.Length == 0;

    /// <summary>The oldest download among the loaded lists, which is when the set is next due a refresh.</summary>
    public DateTimeOffset? OldestDownload =>
        DomainLists.Select(l => l.DownloadedAt).Append(IpDownloadedAt).Where(d => d.HasValue).Min();

    public ThreatMatch? MatchDomain(string host)
    {
        var normalized = ThreatLists.NormalizeHost(host);
        if (normalized is null) return null;

        // Lists are ordered most severe first, so the first hit is the one to report
        foreach (var list in DomainLists)
        {
            foreach (var candidate in ThreatLists.CandidateDomains(normalized))
            {
                if (list.Contains(candidate)) return new ThreatMatch(normalized, candidate, list.Source);
            }
        }
        return null;
    }

    public ThreatMatch? MatchIPv4(uint address)
    {
        if (IpSource is null || Array.BinarySearch(BadIPv4, address) < 0) return null;
        var text = ThreatLists.FormatIPv4(address);
        return new ThreatMatch(text, text, IpSource);
    }
}

/// <summary>
/// Downloads, caches and parses the HaGeZi DNS blocklists (https://github.com/hagezi/dns-blocklists, GPL-3.0)
/// for on-device checks. The same source the URL scanner's Worker uses (worker/domain-blocklists.js).
/// Lists are rebuilt upstream daily, so a cached copy is reused for a day and kept if a refresh fails.
/// </summary>
public static class ThreatLists
{
    public const string Homepage = "https://github.com/hagezi/dns-blocklists";
    public const string License = "GPL-3.0";

    /// <summary>Most severe first: a domain on several lists is reported against the first.</summary>
    public static readonly IReadOnlyList<ThreatSource> Sources =
    [
        new("tif.medium", "Threat Intelligence Feeds", "threat", "domains", "wildcard/tif.medium-onlydomains.txt"),
        new("fake", "Fake (scam shops & sites)", "fake", "domains", "wildcard/fake-onlydomains.txt"),
        new("tif-ips", "Threat Intelligence Feeds IPs", "threat", "ips", "ips/tif.txt"),
    ];

    private static readonly string[] Mirrors =
    [
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/",
    ];

    public static readonly TimeSpan MaxAge = TimeSpan.FromHours(24);
    private const long MaxListBytes = 32L * 1024 * 1024;

    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static ThreatListSet? _current;

    /// <summary>The lists in use, or null until the first successful load.</summary>
    public static ThreatListSet? Current => Volatile.Read(ref _current);

    public static event EventHandler? Changed;

    /// <summary>
    /// Loads every list, from the cache when it's less than a day old (unless <paramref name="forceRefresh"/>),
    /// otherwise from the network with a fallback mirror. A list that can't be downloaded falls back to its
    /// stale cached copy; one with no copy at all is skipped and reported in <see cref="ThreatListSet.Errors"/>.
    /// </summary>
    public static async Task<ThreatListSet> LoadAsync(HttpClient http, string cacheDirectory, bool forceRefresh = false,
        CancellationToken cancellationToken = default)
    {
        await Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Directory.CreateDirectory(cacheDirectory);
            var domainLists = new List<DomainList>();
            var errors = new List<string>();
            ThreatSource? ipSource = null;
            uint[] ips = [];
            DateTimeOffset? ipDownloadedAt = null;

            foreach (var source in Sources)
            {
                var (text, downloadedAt, error) = await GetTextAsync(http, source, cacheDirectory, forceRefresh, cancellationToken)
                    .ConfigureAwait(false);
                if (error is not null) errors.Add($"{source.Name}: {error}");
                if (text is null) continue;

                if (source.Kind == "ips")
                {
                    ips = ParseIPv4List(text);
                    ipSource = source;
                    ipDownloadedAt = downloadedAt;
                }
                else
                {
                    var (domains, version) = ParseDomainList(text);
                    domainLists.Add(new DomainList(source, domains, version, downloadedAt));
                }
            }

            var set = new ThreatListSet(domainLists, ipSource, ips, ipDownloadedAt, errors);
            if (!set.IsEmpty)
            {
                Volatile.Write(ref _current, set);
                Changed?.Invoke(null, EventArgs.Empty);
            }
            return set;
        }
        finally
        {
            Gate.Release();
        }
    }

    private static async Task<(string? Text, DateTimeOffset? DownloadedAt, string? Error)> GetTextAsync(
        HttpClient http, ThreatSource source, string cacheDirectory, bool forceRefresh, CancellationToken cancellationToken)
    {
        var cachePath = System.IO.Path.Combine(cacheDirectory, $"hagezi-{source.Id}.txt");
        var cached = File.Exists(cachePath) ? new FileInfo(cachePath) : null;
        var cachedAt = cached is null ? (DateTimeOffset?)null : new DateTimeOffset(cached.LastWriteTimeUtc, TimeSpan.Zero);

        if (cached is not null && !forceRefresh && DateTimeOffset.UtcNow - cachedAt < MaxAge)
        {
            return (await File.ReadAllTextAsync(cachePath, cancellationToken).ConfigureAwait(false), cachedAt, null);
        }

        string? lastError = null;
        foreach (var mirror in Mirrors)
        {
            try
            {
                var text = await DownloadAsync(http, mirror + source.Path, cancellationToken).ConfigureAwait(false);
                // Write then move, so a crash mid-write never leaves a truncated list behind
                var temp = cachePath + ".tmp";
                await File.WriteAllTextAsync(temp, text, cancellationToken).ConfigureAwait(false);
                File.Move(temp, cachePath, overwrite: true);
                return (text, DateTimeOffset.UtcNow, null);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastError = ex.Message;
            }
        }

        if (cached is not null)
        {
            var stale = await File.ReadAllTextAsync(cachePath, cancellationToken).ConfigureAwait(false);
            return (stale, cachedAt, $"update failed, using the copy from {cachedAt:yyyy-MM-dd} ({lastError})");
        }
        return (null, null, $"download failed ({lastError})");
    }

    private static async Task<string> DownloadAsync(HttpClient http, string url, CancellationToken cancellationToken)
    {
        using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > MaxListBytes) throw new InvalidDataException("list is too large");

        var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (text.Length > MaxListBytes) throw new InvalidDataException("list is too large");
        // An error page or an empty file would otherwise silently replace a good cached list
        if (CountEntries(text) < 100) throw new InvalidDataException("list looks empty or malformed");
        return text;
    }

    private static int CountEntries(string text)
    {
        var count = 0;
        using var reader = new StringReader(text);
        while (reader.ReadLine() is { } line && count < 100)
        {
            var trimmed = line.AsSpan().Trim();
            if (trimmed.Length > 0 && trimmed[0] != '#') count++;
        }
        return count;
    }

    /// <summary>Parses HaGeZi's wildcard "onlydomains" format: one domain per line, '#' comments/headers.</summary>
    public static (string[] Domains, string? Version) ParseDomainList(string text)
    {
        var domains = new List<string>(capacity: Math.Max(16, text.Length / 22));
        string? version = null;
        using var reader = new StringReader(text);
        while (reader.ReadLine() is { } line)
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0) continue;
            if (trimmed[0] == '#')
            {
                if (version is null && trimmed.StartsWith("# Version:", StringComparison.OrdinalIgnoreCase))
                {
                    version = trimmed["# Version:".Length..].Trim();
                }
                continue;
            }
            if (trimmed.StartsWith("*.", StringComparison.Ordinal)) trimmed = trimmed[2..];
            var domain = NormalizeHost(trimmed);
            if (domain is not null) domains.Add(domain);
        }

        var array = domains.ToArray();
        Array.Sort(array, StringComparer.Ordinal);
        return (DistinctSorted(array), version);
    }

    /// <summary>Parses one IPv4 address per line into a sorted, distinct array. Other lines are ignored.</summary>
    public static uint[] ParseIPv4List(string text)
    {
        var list = new List<uint>(capacity: Math.Max(16, text.Length / 13));
        using var reader = new StringReader(text);
        while (reader.ReadLine() is { } line)
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed[0] == '#') continue;
            if (TryParseIPv4(trimmed, out var address)) list.Add(address);
        }

        var array = list.ToArray();
        Array.Sort(array);
        return DistinctSorted(array);
    }

    private static T[] DistinctSorted<T>(T[] sorted) where T : IEquatable<T>
    {
        if (sorted.Length < 2) return sorted;
        var write = 1;
        for (var read = 1; read < sorted.Length; read++)
        {
            if (!sorted[read].Equals(sorted[write - 1])) sorted[write++] = sorted[read];
        }
        if (write != sorted.Length) Array.Resize(ref sorted, write);
        return sorted;
    }

    /// <summary>Lower-cases and trims a hostname; null for IP literals and things that aren't hostnames.</summary>
    public static string? NormalizeHost(string host)
    {
        var trimmed = host.Trim().TrimEnd('.');
        if (trimmed.Length is 0 or > 253 || !trimmed.Contains('.')) return null;
        if (IPAddress.TryParse(trimmed, out _)) return null;
        foreach (var c in trimmed)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_')) return null;
        }
        return trimmed.ToLowerInvariant();
    }

    /// <summary>The host and each parent domain with at least two labels (a.b.example.com → b.example.com → example.com).</summary>
    public static IEnumerable<string> CandidateDomains(string normalizedHost)
    {
        var current = normalizedHost;
        while (true)
        {
            yield return current;
            var dot = current.IndexOf('.');
            if (dot < 0) yield break;
            var parent = current[(dot + 1)..];
            if (!parent.Contains('.')) yield break;
            current = parent;
        }
    }

    public static bool TryParseIPv4(string text, out uint address)
    {
        address = 0;
        if (!IPAddress.TryParse(text, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) return false;
        // Reject shorthand such as "10.1" that IPAddress accepts
        if (text.Count(c => c == '.') != 3) return false;
        var bytes = ip.GetAddressBytes();
        address = (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]);
        return true;
    }

    public static string FormatIPv4(uint address) =>
        $"{address >> 24}.{(address >> 16) & 0xFF}.{(address >> 8) & 0xFF}.{address & 0xFF}";
}
