using System.Text.Json;
using System.Text.Json.Serialization;

namespace Albatross.Mobile.Services.Monitor;

public enum MonitorStatus
{
    Off,
    Starting,
    On,
    Error
}

/// <summary>A flagged lookup. Repeats within an hour are folded into one event.</summary>
public sealed class MonitorEvent
{
    public string Key { get; set; } = string.Empty;

    /// <summary>The host that was looked up.</summary>
    public string Indicator { get; set; } = string.Empty;

    /// <summary>The list entry that matched, when it differs from the indicator (a parent domain, a CNAME, an answer IP).</summary>
    public string? MatchedOn { get; set; }

    public string ListName { get; set; } = string.Empty;
    public string Category { get; set; } = "threat";

    public bool Blocked { get; set; }
    public int Count { get; set; } = 1;
    public DateTimeOffset FirstSeen { get; set; }
    public DateTimeOffset LastSeen { get; set; }

    [JsonIgnore]
    public string Detail => MatchedOn is null || MatchedOn == Indicator
        ? ListName
        : $"{ListName} (matched {MatchedOn})";

    [JsonIgnore]
    public string StatusText
    {
        get
        {
            var action = Blocked ? "Blocked" : "Allowed";
            var count = Count > 1 ? $" · {Count}×" : string.Empty;
            return $"{action}{count} · {Ago(LastSeen)}";
        }
    }

    [JsonIgnore]
    public string RiskLevel => Category == "threat" ? "critical" : "high";

    private static string Ago(DateTimeOffset when)
    {
        var age = DateTimeOffset.Now - when;
        if (age < TimeSpan.FromMinutes(1)) return "just now";
        if (age < TimeSpan.FromHours(1)) return $"{(int)age.TotalMinutes} min ago";
        if (age < TimeSpan.FromDays(1)) return $"{(int)age.TotalHours} h ago";
        return when.ToLocalTime().ToString("d MMM HH:mm");
    }
}

public enum ActivityKind
{
    Lookup,
    Connection
}

public enum ActivityVerdict
{
    Clean,
    Flagged,
    Blocked
}

/// <summary>One recently checked lookup or connection. Repeats of the same target are folded into one entry.</summary>
public sealed class MonitorActivity
{
    public ActivityKind Kind { get; init; }

    /// <summary>The host looked up, or "address:port" for a connection.</summary>
    public string Target { get; init; } = string.Empty;

    /// <summary>For a lookup, the first IPv4 answer ("→ 93.184.215.14"); for a match, the list it's on.</summary>
    public string? Detail { get; set; }

    public ActivityVerdict Verdict { get; set; }
    public int Count { get; set; } = 1;
    public DateTimeOffset LastSeen { get; set; }

    public string KindText => Kind == ActivityKind.Lookup ? "DNS" : "IP";

    public string StatusText
    {
        get
        {
            var verdict = Verdict switch
            {
                ActivityVerdict.Blocked => "Blocked",
                ActivityVerdict.Flagged => "Flagged",
                _ => "OK"
            };
            var count = Count > 1 ? $" · {Count}×" : string.Empty;
            var detail = string.IsNullOrEmpty(Detail) ? string.Empty : $" · {Detail}";
            return $"{verdict}{count}{detail} · {LastSeen.ToLocalTime():HH:mm:ss}";
        }
    }

    /// <summary>For the colour bar: clean entries use the neutral colour.</summary>
    public string RiskLevel => Verdict == ActivityVerdict.Clean ? "info" : "critical";
}

/// <summary>
/// Shared state between the VPN service and the UI (same process): status, counters and recent events.
/// Events are kept on disk so alerts survive the app being closed.
/// Activity (everything checked, not just matches) is kept in memory only and cleared when the monitor starts.
/// </summary>
public static class MonitorLog
{
    public const int MaxEvents = 200;
    public const int MaxActivity = 100;

    /// <summary>Activity detail for a lookup the upstream servers didn't answer.</summary>
    public const string NoReply = "no reply";
    private static readonly TimeSpan MergeWindow = TimeSpan.FromHours(1);
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = false };

    private static readonly object Sync = new();
    private static List<MonitorEvent> _events = [];
    private static string? _path;
    private static long _lookups;
    private static long _flagged;
    private static long _connections;
    private static readonly LinkedList<MonitorActivity> _activity = new();
    private static readonly Dictionary<(ActivityKind, string), LinkedListNode<MonitorActivity>> _activityIndex = new();
    private static long _activityVersion;

    public static MonitorStatus Status { get; private set; } = MonitorStatus.Off;
    public static string? StatusDetail { get; private set; }

    public static DateTimeOffset? StartedAt { get; private set; }
    public static long LookupsChecked => Interlocked.Read(ref _lookups);
    public static long ThreatsFlagged => Interlocked.Read(ref _flagged);

    /// <summary>Distinct connections checked (full tunnel only; repeats within a minute aren't counted).</summary>
    public static long ConnectionsChecked => Interlocked.Read(ref _connections);

    /// <summary>Raised (on any thread) when the status or the event list changes. Not raised per lookup.</summary>
    public static event EventHandler? Changed;

    /// <summary>Loads saved events once; later calls are ignored.</summary>
    public static void Initialize(string path)
    {
        lock (Sync)
        {
            if (_path is not null) return;
            _path = path;
            try
            {
                if (File.Exists(path))
                {
                    _events = JsonSerializer.Deserialize<List<MonitorEvent>>(File.ReadAllText(path), JsonOptions) ?? [];
                }
            }
            catch (Exception)
            {
                _events = []; // unreadable log: start fresh rather than fail
            }
        }
    }

    public static void SetStatus(MonitorStatus status, string? detail = null)
    {
        lock (Sync)
        {
            if (status == MonitorStatus.On && Status != MonitorStatus.On)
            {
                StartedAt = DateTimeOffset.Now;
                Interlocked.Exchange(ref _lookups, 0);
                Interlocked.Exchange(ref _flagged, 0);
                Interlocked.Exchange(ref _connections, 0);
                ClearActivityLocked();
            }
            if (status != MonitorStatus.On) StartedAt = null;
            Status = status;
            StatusDetail = detail;
        }
        Changed?.Invoke(null, EventArgs.Empty);
    }

    public static void CountLookup() => Interlocked.Increment(ref _lookups);

    public static void CountConnection() => Interlocked.Increment(ref _connections);

    /// <summary>Changes whenever the activity list does, so the UI can skip redrawing an unchanged list.</summary>
    public static long ActivityVersion => Interlocked.Read(ref _activityVersion);

    /// <summary>
    /// Records a checked lookup or connection. A repeat of the same target moves it to the top and bumps its count,
    /// keeping the stronger verdict. Not raised through <see cref="Changed"/>; the UI polls <see cref="ActivityVersion"/>.
    /// </summary>
    public static void RecordActivity(ActivityKind kind, string target, ActivityVerdict verdict, string? detail = null)
    {
        var now = DateTimeOffset.Now;
        lock (Sync)
        {
            var key = (kind, target);
            if (_activityIndex.TryGetValue(key, out var node))
            {
                var entry = node.Value;
                entry.Count++;
                entry.LastSeen = now;
                if (verdict > entry.Verdict)
                {
                    entry.Verdict = verdict;
                    entry.Detail = detail;
                }
                else if (verdict == entry.Verdict && detail is not null && (entry.Detail is null || entry.Detail == NoReply))
                {
                    // Keep the first useful detail: an AAAA lookup that fails shouldn't hide the A lookup's address
                    entry.Detail = detail;
                }
                _activity.Remove(node);
                _activity.AddFirst(node);
            }
            else
            {
                var entry = new MonitorActivity { Kind = kind, Target = target, Verdict = verdict, Detail = detail, LastSeen = now };
                _activityIndex[key] = _activity.AddFirst(entry);
                while (_activity.Count > MaxActivity)
                {
                    var last = _activity.Last!;
                    _activityIndex.Remove((last.Value.Kind, last.Value.Target));
                    _activity.RemoveLast();
                }
            }
            Interlocked.Increment(ref _activityVersion);
        }
    }

    /// <summary>Newest first. Copies, so the service can keep updating entries while the UI shows them.</summary>
    public static IReadOnlyList<MonitorActivity> Activity
    {
        get
        {
            lock (Sync)
            {
                return _activity.Select(a => new MonitorActivity
                {
                    Kind = a.Kind,
                    Target = a.Target,
                    Detail = a.Detail,
                    Verdict = a.Verdict,
                    Count = a.Count,
                    LastSeen = a.LastSeen
                }).ToList();
            }
        }
    }

    public static void ClearActivity()
    {
        lock (Sync) ClearActivityLocked();
    }

    private static void ClearActivityLocked()
    {
        _activity.Clear();
        _activityIndex.Clear();
        Interlocked.Increment(ref _activityVersion);
    }

    /// <summary>Records a flagged lookup.</summary>
    /// <returns>The event, and whether it's new (worth a notification) rather than a repeat.</returns>
    public static (MonitorEvent Event, bool IsNew) Record(string host, ThreatMatch match, bool blocked)
    {
        Interlocked.Increment(ref _flagged);
        var now = DateTimeOffset.Now;
        var key = $"{host}|{match.MatchedOn}";
        MonitorEvent result;
        bool isNew;

        lock (Sync)
        {
            var existing = _events.FindIndex(e => e.Key == key);
            if (existing >= 0 && now - _events[existing].LastSeen < MergeWindow)
            {
                result = _events[existing];
                result.Count++;
                result.LastSeen = now;
                result.Blocked = blocked;
                _events.RemoveAt(existing);
                isNew = false;
            }
            else
            {
                result = new MonitorEvent
                {
                    Key = key,
                    Indicator = host,
                    MatchedOn = match.MatchedOn,
                    ListName = match.Source.Name,
                    Category = match.Source.Category,
                    Blocked = blocked,
                    FirstSeen = now,
                    LastSeen = now
                };
                isNew = true;
            }

            _events.Insert(0, result);
            if (_events.Count > MaxEvents) _events.RemoveRange(MaxEvents, _events.Count - MaxEvents);
            SaveLocked();
        }

        Changed?.Invoke(null, EventArgs.Empty);
        return (result, isNew);
    }

    /// <summary>Newest first.</summary>
    public static IReadOnlyList<MonitorEvent> Events
    {
        get
        {
            lock (Sync) return _events.ToList();
        }
    }

    public static void Clear()
    {
        lock (Sync)
        {
            _events.Clear();
            SaveLocked();
        }
        Changed?.Invoke(null, EventArgs.Empty);
    }

    private static void SaveLocked()
    {
        if (_path is null) return;
        try
        {
            File.WriteAllText(_path, JsonSerializer.Serialize(_events, JsonOptions));
        }
        catch (Exception)
        {
            // Best effort: the in-memory log still works
        }
    }
}
