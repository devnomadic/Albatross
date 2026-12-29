using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Albatross.Mobile.Services.Monitor;

public enum GateProtocol
{
    Tcp,
    Udp
}

public sealed class Socks5GateOptions
{
    /// <summary>The VPN's DNS address: lookups sent there are answered by <see cref="ResolveDns"/>, never relayed.</summary>
    public required IPAddress DnsAddress { get; init; }

    /// <summary>
    /// Whether a connection may go out. Called for every TCP connection and every UDP datagram, so it must be fast
    /// (the caller caches its decisions).
    /// </summary>
    public required Func<IPEndPoint, GateProtocol, bool> Allow { get; init; }

    /// <summary>Answers a DNS query (raw message, no length prefix). Null drops it.</summary>
    public required Func<byte[], CancellationToken, Task<byte[]?>> ResolveDns { get; init; }

    /// <summary>Called on each outbound socket before it's used (VpnService.protect on Android).</summary>
    public Action<Socket>? Protect { get; init; }

    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);
}

/// <summary>
/// A SOCKS5 server on 127.0.0.1 that the user-space network stack (hev-socks5-tunnel) hands every app connection to.
/// Each destination is checked before anything is relayed; allowed traffic goes out on protected sockets.
/// Supports CONNECT and UDP ASSOCIATE (RFC 1928) with username/password auth (RFC 1929): the credentials are random
/// per run, so other apps on the device can't use it as an open proxy.
/// </summary>
public sealed class Socks5Gate : IDisposable
{
    private const byte Version = 5;
    private const byte AuthUserPass = 2;
    private const byte CmdConnect = 1;
    private const byte CmdUdpAssociate = 3;
    private const byte AtypIPv4 = 1;
    private const byte AtypDomain = 3;
    private const byte AtypIPv6 = 4;

    public const byte ReplySucceeded = 0;
    public const byte ReplyGeneralFailure = 1;
    public const byte ReplyNotAllowed = 2;
    public const byte ReplyNetworkUnreachable = 3;
    public const byte ReplyHostUnreachable = 4;
    public const byte ReplyConnectionRefused = 5;
    public const byte ReplyCommandNotSupported = 7;
    public const byte ReplyAddressTypeNotSupported = 8;

    private readonly Socks5GateOptions _options;
    private readonly CancellationTokenSource _cts = new();
    private Socket? _listener;
    private long _tcpConnections;
    private long _udpAssociations;
    private long _refused;

    public Socks5Gate(Socks5GateOptions options)
    {
        _options = options;
        Username = Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
        Password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    }

    public string Username { get; }
    public string Password { get; }
    public int Port { get; private set; }

    public long TcpConnections => Interlocked.Read(ref _tcpConnections);
    public long UdpAssociations => Interlocked.Read(ref _udpAssociations);
    public long Refused => Interlocked.Read(ref _refused);

    public void Start()
    {
        _listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        _listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        _listener.Listen(512);
        Port = ((IPEndPoint)_listener.LocalEndPoint!).Port;
        _ = AcceptLoopAsync(_listener, _cts.Token);
    }

    public void Dispose()
    {
        _cts.Cancel();
        _listener?.Dispose();
        _cts.Dispose();
    }

    private async Task AcceptLoopAsync(Socket listener, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await listener.AcceptAsync(token).ConfigureAwait(false);
            }
            catch (Exception) when (token.IsCancellationRequested)
            {
                return;
            }
            catch (SocketException)
            {
                await Task.Delay(50, CancellationToken.None).ConfigureAwait(false); // e.g. out of file descriptors
                continue;
            }
            _ = HandleClientAsync(client, token);
        }
    }

    private async Task HandleClientAsync(Socket client, CancellationToken token)
    {
        using var _ = client;
        await using var registration = token.Register(client.Dispose);
        try
        {
            client.NoDelay = true;
            var buffer = new byte[600];

            // Greeting: VER, NMETHODS, METHODS. Only username/password is accepted.
            await ReadExactlyAsync(client, buffer.AsMemory(0, 2), token).ConfigureAwait(false);
            if (buffer[0] != Version) return;
            await ReadExactlyAsync(client, buffer.AsMemory(0, buffer[1]), token).ConfigureAwait(false);
            var offersUserPass = buffer.AsSpan(0, buffer[1]).Contains(AuthUserPass);
            await SendAllAsync(client, new byte[] { Version, offersUserPass ? AuthUserPass : (byte)0xFF }, token).ConfigureAwait(false);
            if (!offersUserPass) return;

            // RFC 1929: VER(1), ULEN, UNAME, PLEN, PASSWD
            await ReadExactlyAsync(client, buffer.AsMemory(0, 2), token).ConfigureAwait(false);
            var username = await ReadBytesAsync(client, buffer[1], token).ConfigureAwait(false);
            await ReadExactlyAsync(client, buffer.AsMemory(0, 1), token).ConfigureAwait(false);
            var password = await ReadBytesAsync(client, buffer[0], token).ConfigureAwait(false);
            // Both are always compared, so the timing doesn't reveal which one was wrong
            var usernameMatches = CryptographicOperations.FixedTimeEquals(username, Encoding.ASCII.GetBytes(Username));
            var passwordMatches = CryptographicOperations.FixedTimeEquals(password, Encoding.ASCII.GetBytes(Password));
            var authorised = usernameMatches && passwordMatches;
            await SendAllAsync(client, new byte[] { 1, authorised ? (byte)0 : (byte)1 }, token).ConfigureAwait(false);
            if (!authorised) return;

            // Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
            await ReadExactlyAsync(client, buffer.AsMemory(0, 4), token).ConfigureAwait(false);
            var command = buffer[1];
            var destination = await ReadAddressAsync(client, buffer[3], buffer, token).ConfigureAwait(false);
            if (destination is null)
            {
                await SendReplyAsync(client, ReplyAddressTypeNotSupported, null, token).ConfigureAwait(false);
                return;
            }

            switch (command)
            {
                case CmdConnect:
                    await ConnectAsync(client, destination, token).ConfigureAwait(false);
                    break;
                case CmdUdpAssociate:
                    await UdpAssociateAsync(client, token).ConfigureAwait(false);
                    break;
                default:
                    await SendReplyAsync(client, ReplyCommandNotSupported, null, token).ConfigureAwait(false);
                    break;
            }
        }
        catch (Exception)
        {
            // Client went away or sent garbage: just close
        }
    }

    private async Task ConnectAsync(Socket client, IPEndPoint destination, CancellationToken token)
    {
        if (destination.Address.Equals(_options.DnsAddress))
        {
            // DNS over TCP to the VPN's resolver is answered locally; anything else there (DNS-over-TLS probes) is refused
            if (destination.Port != 53)
            {
                await SendReplyAsync(client, ReplyConnectionRefused, null, token).ConfigureAwait(false);
                return;
            }
            await SendReplyAsync(client, ReplySucceeded, null, token).ConfigureAwait(false);
            await ServeDnsOverTcpAsync(client, token).ConfigureAwait(false);
            return;
        }

        if (!_options.Allow(destination, GateProtocol.Tcp))
        {
            Interlocked.Increment(ref _refused);
            await SendReplyAsync(client, ReplyNotAllowed, null, token).ConfigureAwait(false);
            return;
        }

        using var remote = new Socket(destination.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        _options.Protect?.Invoke(remote);
        remote.NoDelay = true;

        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            timeout.CancelAfter(_options.ConnectTimeout);
            try
            {
                await remote.ConnectAsync(destination, timeout.Token).ConfigureAwait(false);
            }
            catch (SocketException ex)
            {
                await SendReplyAsync(client, MapError(ex.SocketErrorCode), null, token).ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested)
            {
                await SendReplyAsync(client, ReplyHostUnreachable, null, token).ConfigureAwait(false);
                return;
            }
        }

        Interlocked.Increment(ref _tcpConnections);
        await SendReplyAsync(client, ReplySucceeded, remote.LocalEndPoint as IPEndPoint, token).ConfigureAwait(false);
        await RelayAsync(client, remote, token).ConfigureAwait(false);
    }

    private async Task ServeDnsOverTcpAsync(Socket client, CancellationToken token)
    {
        var lengthBuffer = new byte[2];
        while (true)
        {
            await ReadExactlyAsync(client, lengthBuffer, token).ConfigureAwait(false);
            var query = await ReadBytesAsync(client, BinaryPrimitives.ReadUInt16BigEndian(lengthBuffer), token).ConfigureAwait(false);
            var response = await _options.ResolveDns(query, token).ConfigureAwait(false);
            if (response is null) return;

            var framed = new byte[2 + response.Length];
            BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)response.Length);
            response.CopyTo(framed, 2);
            await SendAllAsync(client, framed, token).ConfigureAwait(false);
        }
    }

    private async Task UdpAssociateAsync(Socket client, CancellationToken token)
    {
        using var session = CancellationTokenSource.CreateLinkedTokenSource(token);
        using var association = new UdpAssociation(_options, session.Token);
        Interlocked.Increment(ref _udpAssociations);
        await SendReplyAsync(client, ReplySucceeded, association.RelayEndPoint, token).ConfigureAwait(false);

        // The association lives as long as the control connection (RFC 1928 §7)
        var relay = association.RunAsync();
        var buffer = new byte[64];
        try
        {
            while (await client.ReceiveAsync(buffer, SocketFlags.None, session.Token).ConfigureAwait(false) > 0)
            {
                // Nothing is expected on the control connection; keep reading until it closes
            }
        }
        finally
        {
            await session.CancelAsync().ConfigureAwait(false);
            await relay.ConfigureAwait(false);
        }
    }

    /// <summary>Relays a UDP association: datagrams from the tunnel (with SOCKS headers) out to the internet and back.</summary>
    private sealed class UdpAssociation : IDisposable
    {
        private readonly Socks5GateOptions _options;
        private readonly CancellationToken _token;
        private readonly Socket _relay;
        private readonly object _sync = new();
        private Socket? _outbound4;
        private Socket? _outbound6;
        private EndPoint? _client;
        private readonly List<Task> _loops = [];

        public UdpAssociation(Socks5GateOptions options, CancellationToken token)
        {
            _options = options;
            _token = token;
            _relay = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            _relay.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        }

        public IPEndPoint RelayEndPoint => (IPEndPoint)_relay.LocalEndPoint!;

        public async Task RunAsync()
        {
            var buffer = ArrayPool<byte>.Shared.Rent(65536);
            try
            {
                while (!_token.IsCancellationRequested)
                {
                    var received = await _relay.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), _token)
                        .ConfigureAwait(false);
                    var from = (IPEndPoint)received.RemoteEndPoint;
                    if (!IPAddress.IsLoopback(from.Address)) continue; // only the local tunnel may use the relay
                    _client = from;
                    HandleFromClient(buffer.AsSpan(0, received.ReceivedBytes));
                }
            }
            catch (Exception)
            {
                // Association closed
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
                Task[] loops;
                lock (_sync) loops = _loops.ToArray();
                Dispose();
                try { await Task.WhenAll(loops).ConfigureAwait(false); } catch (Exception) { }
            }
        }

        private void HandleFromClient(ReadOnlySpan<byte> datagram)
        {
            // RSV(2), FRAG, ATYP, DST.ADDR, DST.PORT, DATA. Fragments aren't supported (FRAG must be 0).
            if (datagram.Length < 4 || datagram[2] != 0) return;
            if (!TryParseAddress(datagram[3..], out var destination, out var headerLength)) return;
            var payload = datagram[(3 + headerLength)..].ToArray();

            if (destination.Address.Equals(_options.DnsAddress))
            {
                if (destination.Port == 53) _ = AnswerDnsAsync(destination, payload);
                return;
            }
            if (!_options.Allow(destination, GateProtocol.Udp)) return;

            var outbound = GetOutbound(destination.AddressFamily);
            if (outbound is null) return;
            _ = SendQuietlyAsync(outbound, payload, destination);
        }

        private async Task AnswerDnsAsync(IPEndPoint resolver, byte[] query)
        {
            try
            {
                var response = await _options.ResolveDns(query, _token).ConfigureAwait(false);
                if (response is not null) await ReplyToClientAsync(resolver, response).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Dropped: the resolver retries
            }
        }

        private Socket? GetOutbound(AddressFamily family)
        {
            lock (_sync)
            {
                if (_token.IsCancellationRequested) return null;
                ref var socket = ref family == AddressFamily.InterNetworkV6 ? ref _outbound6 : ref _outbound4;
                if (socket is not null) return socket;

                socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
                _options.Protect?.Invoke(socket);
                socket.Bind(new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
                _loops.Add(ReceiveFromInternetAsync(socket));
                return socket;
            }
        }

        private async Task ReceiveFromInternetAsync(Socket outbound)
        {
            var buffer = ArrayPool<byte>.Shared.Rent(65536);
            var any = new IPEndPoint(outbound.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            try
            {
                while (!_token.IsCancellationRequested)
                {
                    var received = await outbound.ReceiveFromAsync(buffer, SocketFlags.None, any, _token).ConfigureAwait(false);
                    await ReplyToClientAsync((IPEndPoint)received.RemoteEndPoint, buffer.AsMemory(0, received.ReceivedBytes))
                        .ConfigureAwait(false);
                }
            }
            catch (Exception)
            {
                // Association closed
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        private async Task ReplyToClientAsync(IPEndPoint source, ReadOnlyMemory<byte> data)
        {
            var client = _client;
            if (client is null) return;
            var header = EncodeAddress(source);
            var datagram = new byte[3 + header.Length + data.Length];
            header.CopyTo(datagram, 3);
            data.Span.CopyTo(datagram.AsSpan(3 + header.Length));
            await _relay.SendToAsync(datagram, SocketFlags.None, client, _token).ConfigureAwait(false);
        }

        private async Task SendQuietlyAsync(Socket socket, byte[] payload, IPEndPoint destination)
        {
            try
            {
                await socket.SendToAsync(payload, SocketFlags.None, destination, _token).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Unreachable destinations are normal for UDP
            }
        }

        public void Dispose()
        {
            lock (_sync)
            {
                _relay.Dispose();
                _outbound4?.Dispose();
                _outbound6?.Dispose();
            }
        }
    }

    private static async Task RelayAsync(Socket a, Socket b, CancellationToken token)
    {
        await Task.WhenAll(PumpAsync(a, b, token), PumpAsync(b, a, token)).ConfigureAwait(false);
    }

    /// <summary>Copies one direction until EOF, then half-closes the other side so the reverse direction can finish.</summary>
    private static async Task PumpAsync(Socket from, Socket to, CancellationToken token)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            while (true)
            {
                var read = await from.ReceiveAsync(buffer, SocketFlags.None, token).ConfigureAwait(false);
                if (read == 0) break;
                await SendAllAsync(to, buffer.AsMemory(0, read), token).ConfigureAwait(false);
            }
            try { to.Shutdown(SocketShutdown.Send); } catch (Exception) { }
        }
        catch (Exception)
        {
            // A reset on either side ends both directions
            try { from.Shutdown(SocketShutdown.Both); } catch (Exception) { }
            try { to.Shutdown(SocketShutdown.Both); } catch (Exception) { }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task<IPEndPoint?> ReadAddressAsync(Socket client, byte atyp, byte[] buffer, CancellationToken token)
    {
        switch (atyp)
        {
            case AtypIPv4:
                await ReadExactlyAsync(client, buffer.AsMemory(0, 6), token).ConfigureAwait(false);
                return new IPEndPoint(new IPAddress(buffer.AsSpan(0, 4)), BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(4)));
            case AtypIPv6:
                await ReadExactlyAsync(client, buffer.AsMemory(0, 18), token).ConfigureAwait(false);
                return new IPEndPoint(new IPAddress(buffer.AsSpan(0, 16)), BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(16)));
            case AtypDomain:
                // The tunnel only ever sends addresses; consume the name so the reply is well-formed, then refuse
                await ReadExactlyAsync(client, buffer.AsMemory(0, 1), token).ConfigureAwait(false);
                await ReadExactlyAsync(client, buffer.AsMemory(0, buffer[0] + 2), token).ConfigureAwait(false);
                return null;
            default:
                return null;
        }
    }

    /// <summary>Parses ATYP, ADDR, PORT from a UDP datagram header. <paramref name="length"/> includes the ATYP byte.</summary>
    internal static bool TryParseAddress(ReadOnlySpan<byte> data, out IPEndPoint endPoint, out int length)
    {
        endPoint = null!;
        length = 0;
        if (data.Length < 1) return false;
        var addressLength = data[0] switch { AtypIPv4 => 4, AtypIPv6 => 16, _ => -1 };
        if (addressLength < 0 || data.Length < 1 + addressLength + 2) return false;
        endPoint = new IPEndPoint(new IPAddress(data.Slice(1, addressLength)),
            BinaryPrimitives.ReadUInt16BigEndian(data[(1 + addressLength)..]));
        length = 1 + addressLength + 2;
        return true;
    }

    /// <summary>ATYP, ADDR, PORT for an IP endpoint.</summary>
    internal static byte[] EncodeAddress(IPEndPoint endPoint)
    {
        var address = endPoint.Address.IsIPv4MappedToIPv6 ? endPoint.Address.MapToIPv4() : endPoint.Address;
        var bytes = address.GetAddressBytes();
        var encoded = new byte[1 + bytes.Length + 2];
        encoded[0] = bytes.Length == 4 ? AtypIPv4 : AtypIPv6;
        bytes.CopyTo(encoded, 1);
        BinaryPrimitives.WriteUInt16BigEndian(encoded.AsSpan(1 + bytes.Length), (ushort)endPoint.Port);
        return encoded;
    }

    private static Task SendReplyAsync(Socket client, byte reply, IPEndPoint? bound, CancellationToken token)
    {
        var address = EncodeAddress(bound ?? new IPEndPoint(IPAddress.Any, 0));
        var message = new byte[3 + address.Length];
        message[0] = Version;
        message[1] = reply;
        address.CopyTo(message, 3);
        return SendAllAsync(client, message, token);
    }

    private static byte MapError(SocketError error) => error switch
    {
        SocketError.ConnectionRefused => ReplyConnectionRefused,
        SocketError.NetworkUnreachable or SocketError.NetworkDown => ReplyNetworkUnreachable,
        SocketError.HostUnreachable or SocketError.HostDown or SocketError.TimedOut => ReplyHostUnreachable,
        _ => ReplyGeneralFailure
    };

    private static async Task<byte[]> ReadBytesAsync(Socket socket, int count, CancellationToken token)
    {
        var bytes = new byte[count];
        await ReadExactlyAsync(socket, bytes, token).ConfigureAwait(false);
        return bytes;
    }

    private static async Task ReadExactlyAsync(Socket socket, Memory<byte> buffer, CancellationToken token)
    {
        while (buffer.Length > 0)
        {
            var read = await socket.ReceiveAsync(buffer, SocketFlags.None, token).ConfigureAwait(false);
            if (read == 0) throw new EndOfStreamException();
            buffer = buffer[read..];
        }
    }

    private static async Task SendAllAsync(Socket socket, ReadOnlyMemory<byte> data, CancellationToken token)
    {
        while (data.Length > 0)
        {
            var sent = await socket.SendAsync(data, SocketFlags.None, token).ConfigureAwait(false);
            data = data[sent..];
        }
    }
}
