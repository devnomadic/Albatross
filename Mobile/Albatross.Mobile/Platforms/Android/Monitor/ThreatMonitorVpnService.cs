using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Albatross.Mobile.Services;
using Albatross.Mobile.Services.Monitor;
using Android.App;
using Android.Content;
using Android.Net;
using Android.OS;
using Android.Systems;
using AndroidX.Core.App;
using OperationCanceledException = System.OperationCanceledException;
using Socket = System.Net.Sockets.Socket;
using SocketException = System.Net.Sockets.SocketException;
using SocketType = System.Net.Sockets.SocketType;
using Microsoft.Maui.Storage;

namespace Albatross.Mobile.Monitor;

/// <summary>
/// The connection monitor, a local-only VPN with two modes:
/// <list type="bullet">
/// <item><b>DNS only</b> (default): the VPN's own DNS address is the only route into the tunnel, so it sees lookups and
/// nothing else. Each lookup, its CNAMEs and its IPv4 answers are checked against the HaGeZi lists, then forwarded to the
/// real network's DNS servers. Other traffic goes straight out, unproxied.</item>
/// <item><b>Full tunnel</b> (Android 10+): all traffic is routed into the tunnel. hev-socks5-tunnel turns packets back
/// into connections and hands each one to <see cref="Socks5Gate"/>, which checks the destination IP before relaying it.
/// This also catches apps that connect to an IP without a lookup.</item>
/// </list>
/// Listed names get NXDOMAIN, and listed addresses are refused, when blocking is on.
/// </summary>
/// <remarks>
/// Known-bad IPs can't simply be added as VPN routes instead of a full tunnel: Android copies the whole route table into
/// every network callback, and even ~2,000 routes overflow binder for system apps (tested on API 36).
/// </remarks>
[Service(Label = "Albatross connection monitor", Permission = "android.permission.BIND_VPN_SERVICE", Exported = true)]
[IntentFilter(["android.net.VpnService"])]
[MetaData("android.net.VpnService.SUPPORTS_ALWAYS_ON", Value = "true")]
public sealed class ThreatMonitorVpnService : VpnService
{
    public const string ActionStart = "com.devnomadic.albatross.monitor.START";
    public const string ActionStop = "com.devnomadic.albatross.monitor.STOP";

#pragma warning disable S1313 // "Do not hardcode IP addresses": these are fixed by design
    // Private addresses used only inside the tunnel
    private const string TunAddress = "10.111.222.1";
    private const string DnsAddress = "10.111.222.53";
    private static readonly uint DnsAddressValue = 0x0A6FDE35; // 10.111.222.53

    private const int Mtu = 1500;
    private const int FullTunnelMtu = 8500; // hev-socks5-tunnel's recommended size; packets never leave the device
    private const string TunAddress6 = "fd6e:6d6f:6e69:746f::1";
#pragma warning restore S1313
    private const string LogTag = "AlbatrossMonitor";

    private const string StatusChannel = "monitor_status";
    private const string AlertChannel = "monitor_alerts";
    private const int StatusNotificationId = 4100;
    private static int _alertNotificationId = 4200;

    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(60) };

    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly object _writeLock = new();

    private ParcelFileDescriptor? _tun;
    private FullTunnel? _fullTunnel;
    private readonly ConcurrentDictionary<(IPAddress, int, GateProtocol), (bool Allow, DateTime At)> _decisions = new();
    private CancellationTokenSource? _cts;
    private Thread? _reader;
    private System.Threading.Timer? _refreshTimer;
    private bool _block;
    private IPAddress[] _upstreams = [];
    private DateTime _upstreamsAt;

    public static string CacheDirectory => Path.Combine(FileSystem.AppDataDirectory, "threat-lists");
    public static string EventLogPath => Path.Combine(FileSystem.AppDataDirectory, "monitor-events.json");

    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        MonitorLog.Initialize(EventLogPath);
        global::Android.Util.Log.Info(LogTag, $"Start command: {intent?.Action ?? "(restart)"}");

        // Start and stop run with CancellationToken.None on purpose: _cts belongs to the running tunnel, and these
        // are the calls that cancel and replace it
        if (intent?.Action == ActionStop)
        {
            _ = Task.Run(async () =>
            {
                await StopAsync();
                StopSelf();
            }, CancellationToken.None);
            return StartCommandResult.NotSticky;
        }

        // ActionStart, the always-on VPN intent, or a sticky restart (null intent)
        _ = Task.Run(StartAsync, CancellationToken.None);
        return StartCommandResult.Sticky;
    }

    public override void OnRevoke()
    {
        // The user turned the VPN off in system settings, or another VPN app took over
        global::Android.Util.Log.Info(LogTag, "Revoked");
        _ = Task.Run(async () =>
        {
            await StopAsync();
            StopSelf();
        }, CancellationToken.None);
        base.OnRevoke();
    }

    public override void OnDestroy()
    {
        global::Android.Util.Log.Info(LogTag, "Destroyed");
        StopTunnel();
        _refreshTimer?.Dispose();
        // Keep an error visible; anything else means the monitor is now off
        if (MonitorLog.Status is MonitorStatus.On or MonitorStatus.Starting) MonitorLog.SetStatus(MonitorStatus.Off);
        NotificationManagerCompat.From(this)!.Cancel(StatusNotificationId);
        base.OnDestroy();
    }

    private async Task StartAsync()
    {
        await _lifecycle.WaitAsync(CancellationToken.None);
        try
        {
            MonitorLog.SetStatus(MonitorStatus.Starting, "Loading threat lists…");
            CreateChannels();

            var lists = ThreatLists.Current;
            if (lists is null || DateTimeOffset.UtcNow - lists.OldestDownload > ThreatLists.MaxAge)
            {
                lists = await ThreatLists.LoadAsync(Http, CacheDirectory, cancellationToken: CancellationToken.None);
            }
            if (lists.IsEmpty)
            {
                MonitorLog.SetStatus(MonitorStatus.Error,
                    "Couldn't download the threat lists. Check your connection and try again.");
                StopSelf();
                return;
            }

            var settings = new AppSettings();
            _block = settings.MonitorBlockThreats;
            var full = settings.MonitorFullTunnel && OperatingSystem.IsAndroidVersionAtLeast(29);
            _decisions.Clear();
            Interlocked.Exchange(ref _networkDnsDownUntilTicks, 0);

            // DNS only: bring the new tunnel up before closing the old one, so lookups never drop out on a restart.
            // Full tunnel: hev-socks5-tunnel is a singleton, so the old one has to stop first.
            if (full || _fullTunnel is not null) StopTunnel();

            var tun = Establish(full);
            if (tun is null)
            {
                // Permission not granted (or revoked): the UI asks again on the next start
                StopTunnel();
                MonitorLog.SetStatus(MonitorStatus.Error, "VPN permission wasn't granted.");
                StopSelf();
                return;
            }

            StopTunnel();
            _tun = tun;
            if (full)
            {
                _fullTunnel = new FullTunnel(CreateGate(), tun.Fd, FullTunnelMtu);
                _fullTunnel.Failed += OnFullTunnelFailed;
                _fullTunnel.Start();
            }
            else
            {
                _cts = new CancellationTokenSource();
                var token = _cts.Token;
                _reader = new Thread(() => ReadLoop(tun, token)) { IsBackground = true, Name = "monitor-tun" };
                _reader.Start();
            }

            _refreshTimer ??= new System.Threading.Timer(_ => _ = RefreshListsAsync(), null,
                TimeSpan.FromHours(6), TimeSpan.FromHours(6));

            var scope = full ? "every connection and lookup" : "lookups";
            var detail = $"{(_block ? "Blocking" : "Alert only")}. Checking {scope} against {lists.DomainCount:N0} domains and {lists.BadIPv4.Length:N0} IPs.";
            MonitorLog.SetStatus(MonitorStatus.On, detail);
            UpdateStatusNotification();
        }
        catch (Exception ex)
        {
            global::Android.Util.Log.Error(LogTag, $"Start failed: {ex}");
            StopTunnel();
            MonitorLog.SetStatus(MonitorStatus.Error, $"The monitor couldn't start: {ex.Message}");
            StopSelf();
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    private async Task StopAsync()
    {
        await _lifecycle.WaitAsync(CancellationToken.None);
        try
        {
            StopTunnel();
            MonitorLog.SetStatus(MonitorStatus.Off);
            NotificationManagerCompat.From(this)!.Cancel(StatusNotificationId);
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    private void StopTunnel()
    {
        // The native stack reads the tun fd, so it stops before the fd is closed
        _fullTunnel?.Dispose();
        _fullTunnel = null;
        _cts?.Cancel();
        _reader?.Join(TimeSpan.FromSeconds(2)); // the poll loop wakes every 500 ms
        _reader = null;
        _cts?.Dispose();
        _cts = null;
        try { _tun?.Close(); } catch (Java.IO.IOException) { }
        _tun = null;
    }

    private static async Task RefreshListsAsync()
    {
        try
        {
            var lists = ThreatLists.Current;
            if (lists is not null && DateTimeOffset.UtcNow - lists.OldestDownload < ThreatLists.MaxAge) return;
            // Lookups use the new lists straight away
            await ThreatLists.LoadAsync(Http, CacheDirectory, cancellationToken: CancellationToken.None);
        }
        catch (Exception)
        {
            // Keep the lists we have
        }
    }

    private ParcelFileDescriptor? Establish(bool full)
    {
        var builder = new Builder(this)
            .SetSession("Albatross connection monitor")
            .AddAddress(TunAddress, 32)
            .AddDnsServer(DnsAddress)
            .SetMtu(full ? FullTunnelMtu : Mtu)
            .SetBlocking(false);

        if (full)
        {
            builder.AddRoute("0.0.0.0", 0);
            // Route IPv6 only when the real network has it: otherwise apps would try IPv6 first and wait for it to fail
            if (UnderlyingHasIPv6())
            {
                builder.AddAddress(TunAddress6, 128);
                builder.AddRoute("::", 0);
            }
        }
        else
        {
            builder.AddRoute(DnsAddress, 32);
        }

        // Our own traffic (list downloads, forwarded DNS, relayed connections) never enters the tunnel
        builder.AddDisallowedApplication(PackageName!);
        if (OperatingSystem.IsAndroidVersionAtLeast(29)) builder.SetMetered(false);

        var configure = PendingIntent.GetActivity(this, 0, MonitorIntents.OpenMonitor(this),
            PendingIntentFlags.Immutable | PendingIntentFlags.UpdateCurrent);
        if (configure is not null) builder.SetConfigureIntent(configure);

        return builder.Establish();
    }

    private Socks5Gate CreateGate() => new(new Socks5GateOptions
    {
        DnsAddress = IPAddress.Parse(DnsAddress),
        Allow = AllowConnection,
        ResolveDns = ResolveAsync,
        Protect = socket =>
        {
            try { Protect((int)socket.Handle); } catch (Exception) { } // also excluded from the VPN; belt and braces
        }
    });

    private void OnFullTunnelFailed(int result)
    {
        // With every route pointing into the tunnel, a dead stack would cut the phone off: take the VPN down instead
        global::Android.Util.Log.Error(LogTag, $"Full tunnel stopped unexpectedly ({result})");
        _ = Task.Run(async () =>
        {
            await _lifecycle.WaitAsync(CancellationToken.None);
            try
            {
                StopTunnel();
                MonitorLog.SetStatus(MonitorStatus.Error, "The full tunnel stopped unexpectedly, so the monitor was turned off.");
                NotificationManagerCompat.From(this)!.Cancel(StatusNotificationId);
            }
            finally
            {
                _lifecycle.Release();
            }
            StopSelf();
        }, CancellationToken.None);
    }

    /// <summary>
    /// The gate's check for each outbound connection (full tunnel). Decisions are cached per destination for a minute,
    /// so UDP flows and retries don't repeat the work or the alert.
    /// </summary>
    private bool AllowConnection(IPEndPoint destination, GateProtocol protocol)
    {
        var address = destination.Address.IsIPv4MappedToIPv6 ? destination.Address.MapToIPv4() : destination.Address;
        var key = (address, destination.Port, protocol);
        var now = DateTime.UtcNow;
        if (_decisions.TryGetValue(key, out var cached) && now - cached.At < TimeSpan.FromMinutes(1)) return cached.Allow;

        MonitorLog.CountConnection();
        var allow = true;
        var indicator = protocol == GateProtocol.Udp ? $"{address}:{destination.Port} (UDP)" : $"{address}:{destination.Port}";
        ThreatMatch? match = null;
        // The lists are IPv4-only
        if (address.AddressFamily == AddressFamily.InterNetwork && ThreatLists.Current is { } lists)
        {
            var bytes = address.GetAddressBytes();
            match = lists.MatchIPv4((uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]));
            if (match is not null)
            {
                allow = !_block;
                Flag(indicator, match with { MatchedOn = indicator }, _block, connection: true);
            }
        }
        MonitorLog.RecordActivity(ActivityKind.Connection, indicator,
            match is null ? ActivityVerdict.Clean : _block ? ActivityVerdict.Blocked : ActivityVerdict.Flagged,
            match?.Source.Name ?? (address.AddressFamily == AddressFamily.InterNetworkV6 ? "IPv6, not checked" : null));

        if (_decisions.Count > 4096) _decisions.Clear();
        _decisions[key] = (allow, now);
        return allow;
    }

    private bool UnderlyingHasIPv6()
    {
        try
        {
            var connectivity = (ConnectivityManager)GetSystemService(ConnectivityService)!;
#pragma warning disable CA1422 // see GetUpstreamDns
            foreach (var network in connectivity.GetAllNetworks())
#pragma warning restore CA1422
            {
                var caps = connectivity.GetNetworkCapabilities(network);
                if (caps is null || caps.HasTransport(TransportType.Vpn) || !caps.HasCapability(NetCapability.Internet)) continue;
                var properties = connectivity.GetLinkProperties(network);
                // A global unicast address (2000::/3) and a default route
                var hasGlobal = properties?.LinkAddresses.Any(a =>
                    a.Address?.GetAddress() is { Length: 16 } b && (b[0] & 0xE0) == 0x20) == true;
                var hasDefault = properties?.Routes.Any(r => r.IsDefaultRoute && r.Destination?.Address is Java.Net.Inet6Address) == true;
                if (hasGlobal && hasDefault) return true;
            }
        }
        catch (Exception)
        {
            // Treat as IPv4-only
        }
        return false;
    }

    private void ReadLoop(ParcelFileDescriptor tun, CancellationToken token)
    {
        var fd = tun.FileDescriptor!;
        var buffer = new byte[32767];
        var poll = new[] { new StructPollfd { Fd = fd, Events = (short)OsConstants.Pollin } };

        while (!token.IsCancellationRequested)
        {
            try
            {
                poll[0].Revents = 0;
                if (Os.Poll(poll, 500) <= 0) continue;
                var read = Os.Read(fd, buffer, 0, buffer.Length);
                if (read <= 0) continue;
                HandlePacket(buffer.AsSpan(0, read).ToArray(), token);
            }
            catch (ErrnoException ex) when (ex.Errno == OsConstants.Eagain || ex.Errno == OsConstants.Eintr)
            {
                // Nothing to read after all
            }
            catch (Exception) when (token.IsCancellationRequested)
            {
                return; // the tunnel was closed under us
            }
            catch (Exception)
            {
                // A bad packet must never stop the loop: if it did, DNS would stop working for every app
                Thread.Sleep(50);
            }
        }
    }

    private void HandlePacket(byte[] packet, CancellationToken token)
    {
        if (!IPv4Packet.TryParse(packet, out var header)) return; // IPv6 isn't routed here

        if (header.Destination == DnsAddressValue)
        {
            if (header.Protocol == IPv4Packet.Udp && header.DestinationPort == 53)
            {
                _ = Task.Run(() => HandleDnsAsync(packet, header, token), token);
            }
            // Anything else to the DNS address (DNS-over-TLS probes on 853, DNS over TCP) is dropped,
            // and Android falls back to plain DNS over UDP
        }
    }

    private async Task HandleDnsAsync(byte[] packet, IPv4Header header, CancellationToken token)
    {
        try
        {
            var query = IPv4Packet.UdpPayload(packet, header).ToArray();
            var response = await ResolveAsync(query, token);
            if (response is null) return;

            // Too big for one packet: ask the resolver to retry (rare; Android advertises a 1232-byte EDNS buffer)
            if (response.Length > Mtu - 28 && DnsMessage.TryParseQuestion(query, out var question))
            {
                response = DnsMessage.BuildReply(query, question, 0, truncated: true);
            }
            Reply(header, response);
        }
        catch (Exception)
        {
            // Drop: the resolver retries
        }
    }

    /// <summary>
    /// Checks a DNS query and returns the reply to send: NXDOMAIN for a listed name (or one pointing at a listed CNAME
    /// or IPv4 address) when blocking, otherwise the upstream answer, or SERVFAIL if no upstream answered.
    /// Null for something that isn't a DNS query. Used by both modes.
    /// </summary>
    private async Task<byte[]?> ResolveAsync(byte[] query, CancellationToken token)
    {
        if (!DnsMessage.TryParseQuestion(query, out var question)) return null;
        MonitorLog.CountLookup();

        var lists = ThreatLists.Current;
        var match = lists?.MatchDomain(question.Name);
        if (match is not null)
        {
            Flag(question.Name, match, _block);
            RecordLookup(question.Name, _block ? ActivityVerdict.Blocked : ActivityVerdict.Flagged, Describe(question.Name, match));
            if (_block) return DnsMessage.BuildReply(query, question, DnsMessage.RcodeNxDomain);
        }

        var response = await ForwardAsync(query, question.Id, token);
        if (response is null)
        {
            if (match is null) RecordLookup(question.Name, ActivityVerdict.Clean, MonitorLog.NoReply);
            return DnsMessage.BuildReply(query, question, DnsMessage.RcodeServFail);
        }
        if (match is not null) return response; // already recorded as flagged

        // The name was fine; check where it actually points (CNAME cloaking, known-bad hosting)
        var answers = DnsMessage.ReadAnswers(response);
        if (lists is not null)
        {
            var answerMatch = answers.Cnames.Select(lists.MatchDomain).FirstOrDefault(m => m is not null)
                              ?? answers.IPv4.Select(lists.MatchIPv4).FirstOrDefault(m => m is not null);
            if (answerMatch is not null)
            {
                Flag(question.Name, answerMatch, _block);
                RecordLookup(question.Name, _block ? ActivityVerdict.Blocked : ActivityVerdict.Flagged, Describe(question.Name, answerMatch));
                if (_block) return DnsMessage.BuildReply(query, question, DnsMessage.RcodeNxDomain);
                return response;
            }
        }
        RecordLookup(question.Name, ActivityVerdict.Clean,
            answers.IPv4.Count > 0 ? $"→ {ThreatLists.FormatIPv4(answers.IPv4[0])}" : null);
        return response;
    }

    private static void RecordLookup(string name, ActivityVerdict verdict, string? detail) =>
        MonitorLog.RecordActivity(ActivityKind.Lookup, name, verdict, detail);

    /// <summary>The list name, plus what matched when it isn't the looked-up name itself (a parent, CNAME or answer IP).</summary>
    private static string Describe(string name, ThreatMatch match) =>
        string.Equals(match.MatchedOn, name, StringComparison.OrdinalIgnoreCase)
            ? match.Source.Name
            : $"{match.Source.Name} ({match.MatchedOn})";

    private void Reply(IPv4Header query, byte[] dns)
    {
        var packet = IPv4Packet.BuildUdp(query.Destination, query.DestinationPort, query.Source, query.SourcePort, dns);
        var tun = _tun;
        if (tun is null) return;
        lock (_writeLock)
        {
            Os.Write(tun.FileDescriptor!, packet, 0, packet.Length);
        }
    }

    /// <summary>Public resolvers used only when the network's own DNS servers stop answering.</summary>
#pragma warning disable S1313 // well-known public resolvers, used only when the network's DNS fails
    private static readonly IPAddress[] FallbackDns = [IPAddress.Parse("1.1.1.1"), IPAddress.Parse("8.8.8.8")];
#pragma warning restore S1313

    /// <summary>How long to skip the network's DNS servers after they all failed to answer.</summary>
    private static readonly TimeSpan NetworkDnsRetry = TimeSpan.FromSeconds(60);

    private long _networkDnsDownUntilTicks;

    /// <summary>
    /// Sends the query to the network's DNS servers (all at once; the first answer wins). If none answer,
    /// tries public resolvers, and skips the network's servers for a minute so each lookup doesn't wait for them.
    /// </summary>
    private async Task<byte[]?> ForwardAsync(byte[] query, ushort id, CancellationToken token)
    {
        var now = DateTime.UtcNow.Ticks;
        if (now >= Interlocked.Read(ref _networkDnsDownUntilTicks))
        {
            var answer = await QueryFirstAsync(GetUpstreamDns(), query, id, TimeSpan.FromSeconds(2), token);
            if (answer is not null) return answer;
            if (token.IsCancellationRequested) return null;

            if (Interlocked.Exchange(ref _networkDnsDownUntilTicks, (DateTime.UtcNow + NetworkDnsRetry).Ticks) <= now)
            {
                global::Android.Util.Log.Warn(LogTag, "The network's DNS servers aren't answering; using public DNS for a minute.");
            }
        }
        return await QueryFirstAsync(FallbackDns, query, id, TimeSpan.FromSeconds(3), token);
    }

    private async Task<byte[]?> QueryFirstAsync(IPAddress[] servers, byte[] query, ushort id, TimeSpan timeout, CancellationToken token)
    {
        using var race = CancellationTokenSource.CreateLinkedTokenSource(token);
        race.CancelAfter(timeout);
        var pending = servers.Select(server => QueryAsync(server, query, id, race.Token)).ToList();
        try
        {
            while (pending.Count > 0)
            {
                var done = await Task.WhenAny(pending);
                pending.Remove(done);
                if (await done is { } answer) return answer;
            }
            return null;
        }
        finally
        {
            await race.CancelAsync(); // stop the slower queries
        }
    }

    private async Task<byte[]?> QueryAsync(IPAddress server, byte[] query, ushort id, CancellationToken token)
    {
        try
        {
            using var socket = new Socket(server.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try { Protect((int)socket.Handle); } catch (Exception) { } // also excluded from the VPN; belt and braces

            var endpoint = new IPEndPoint(server, 53);
            await socket.SendToAsync(query, SocketFlags.None, endpoint, token);
            var buffer = new byte[4096];
            while (true)
            {
                var received = await socket.ReceiveFromAsync(buffer, SocketFlags.None, endpoint, token);
                if (received.ReceivedBytes >= 12 && (buffer[0] << 8 | buffer[1]) == id)
                {
                    return buffer.AsSpan(0, received.ReceivedBytes).ToArray();
                }
            }
        }
        catch (OperationCanceledException)
        {
            return null; // timed out, or another server answered first
        }
        catch (SocketException)
        {
            return null; // unreachable
        }
    }

    private IPAddress[] GetUpstreamDns()
    {
        if (_upstreams.Length > 0 && DateTime.UtcNow - _upstreamsAt < TimeSpan.FromSeconds(30)) return _upstreams;

        var servers = new List<IPAddress>();
        try
        {
            var connectivity = (ConnectivityManager)GetSystemService(ConnectivityService)!;
#pragma warning disable CA1422 // GetAllNetworks is deprecated on API 31+ but still the simplest way to find the underlying network
            var networks = connectivity.GetAllNetworks();
#pragma warning restore CA1422
            foreach (var network in networks.OrderByDescending(n =>
                         connectivity.GetNetworkCapabilities(n)?.HasCapability(NetCapability.Validated) == true))
            {
                var caps = connectivity.GetNetworkCapabilities(network);
                if (caps is null || caps.HasTransport(TransportType.Vpn) || !caps.HasCapability(NetCapability.Internet)) continue;
                foreach (var dns in connectivity.GetLinkProperties(network)?.DnsServers ?? [])
                {
                    var text = dns.HostAddress?.Split('%')[0];
                    if (IPAddress.TryParse(text, out var address) && !servers.Contains(address) && text != DnsAddress)
                    {
                        servers.Add(address);
                    }
                }
            }
        }
        catch (Exception)
        {
            // Fall back below
        }

        if (servers.Count == 0) servers.AddRange(FallbackDns);
        _upstreams = servers.Take(3).ToArray();
        _upstreamsAt = DateTime.UtcNow;
        return _upstreams;
    }

    private void Flag(string indicator, ThreatMatch match, bool blocked, bool connection = false)
    {
        var (evt, isNew) = MonitorLog.Record(indicator, match, blocked);
        if (isNew) ShowAlert(evt, connection);
        UpdateStatusNotification();
    }

    private void CreateChannels()
    {
        if (!OperatingSystem.IsAndroidVersionAtLeast(26)) return;
        var manager = (NotificationManager)GetSystemService(NotificationService)!;
        manager.CreateNotificationChannel(new NotificationChannel(StatusChannel, "Connection monitor status", NotificationImportance.Low)
        {
            Description = "Shows that the connection monitor is running"
        });
        manager.CreateNotificationChannel(new NotificationChannel(AlertChannel, "Threat alerts", NotificationImportance.High)
        {
            Description = "An app looked up or connected to a known-bad site or address"
        });
    }

    private DateTime _statusUpdatedAt;

    private void UpdateStatusNotification()
    {
        if (MonitorLog.Status != MonitorStatus.On || !CanNotify()) return;
        if (DateTime.UtcNow - _statusUpdatedAt < TimeSpan.FromSeconds(3)) return;
        _statusUpdatedAt = DateTime.UtcNow;

        var open = PendingIntent.GetActivity(this, 1, MonitorIntents.OpenMonitor(this),
            PendingIntentFlags.Immutable | PendingIntentFlags.UpdateCurrent);
        var stop = PendingIntent.GetService(this, 2, new Intent(this, typeof(ThreatMonitorVpnService)).SetAction(ActionStop),
            PendingIntentFlags.Immutable | PendingIntentFlags.UpdateCurrent);

        var flagged = MonitorLog.ThreatsFlagged;
        var text = flagged == 0
            ? "Watching lookups and connections for known threats"
            : $"{flagged:N0} threat{(flagged == 1 ? "" : "s")} {(_block ? "blocked" : "flagged")} since it started";

#pragma warning disable CS8602 // the binding marks every builder call nullable
        var notification = new NotificationCompat.Builder(this, StatusChannel)
            .SetSmallIcon(Resource.Drawable.ic_monitor)
            .SetContentTitle("Connection monitor is on")
            .SetContentText(text)
            .SetOngoing(true)
            .SetOnlyAlertOnce(true)
            .SetContentIntent(open)
            .AddAction(0, "Turn off", stop)
            .Build();
#pragma warning restore CS8602
        NotificationManagerCompat.From(this)!.Notify(StatusNotificationId, notification);
    }

    private void ShowAlert(MonitorEvent evt, bool connection)
    {
        if (!CanNotify()) return;
        var open = PendingIntent.GetActivity(this, 3, MonitorIntents.OpenMonitor(this),
            PendingIntentFlags.Immutable | PendingIntentFlags.UpdateCurrent);

        var verb = evt.Blocked ? "Blocked" : "Flagged";
        var title = connection ? $"{verb} a connection to a known-bad address" : $"{verb} a lookup of a known-bad site";
#pragma warning disable CS8602 // the binding marks every builder call nullable
        var notification = new NotificationCompat.Builder(this, AlertChannel)
            .SetSmallIcon(Resource.Drawable.ic_monitor)
            .SetContentTitle(title)
            .SetContentText($"{evt.Indicator} · {evt.ListName}")
            .SetStyle(new NotificationCompat.BigTextStyle().BigText($"{evt.Indicator}\n{evt.Detail}"))
            .SetPriority(NotificationCompat.PriorityHigh)
            .SetCategory(NotificationCompat.CategoryStatus)
            .SetAutoCancel(true)
            .SetContentIntent(open)
            .Build();
#pragma warning restore CS8602
        NotificationManagerCompat.From(this)!.Notify(Interlocked.Increment(ref _alertNotificationId), notification);
    }

    private bool CanNotify() => NotificationManagerCompat.From(this)!.AreNotificationsEnabled();
}

/// <summary>Intents that open the app on the Monitor tab.</summary>
public static class MonitorIntents
{
    public const string ExtraOpenTab = "albatross.openTab";

    public static Intent OpenMonitor(Context context) =>
        new Intent(context, typeof(MainActivity))
            .SetFlags(ActivityFlags.SingleTop | ActivityFlags.ClearTop)
            .PutExtra(ExtraOpenTab, "monitor");
}
