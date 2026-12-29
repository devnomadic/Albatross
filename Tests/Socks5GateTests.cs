using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Albatross.Mobile.Services.Monitor;

namespace Albatross.Tests;

/// <summary>Drives the SOCKS5 gate over real loopback sockets, the way hev-socks5-tunnel does.</summary>
public sealed class Socks5GateTests : IDisposable
{
    private static readonly IPAddress DnsAddress = IPAddress.Parse("10.111.222.53");
    private static readonly byte[] DnsAnswer = [0xAB, 0xCD, 0x81, 0x80];

    private readonly ConcurrentBag<(IPEndPoint Destination, GateProtocol Protocol)> _checked = [];
    private readonly HashSet<int> _blockedPorts = [];
    private readonly Socks5Gate _gate;

    public Socks5GateTests()
    {
        _gate = new Socks5Gate(new Socks5GateOptions
        {
            DnsAddress = DnsAddress,
            Allow = (destination, protocol) =>
            {
                _checked.Add((destination, protocol));
                return !_blockedPorts.Contains(destination.Port);
            },
            ResolveDns = (query, _) => Task.FromResult<byte[]?>([.. query, .. DnsAnswer]),
            ConnectTimeout = TimeSpan.FromSeconds(2)
        });
        _gate.Start();
    }

    public void Dispose() => _gate.Dispose();

    [Fact]
    public async Task Connect_Allowed_RelaysBothWays()
    {
        using var echo = StartTcpEcho(out var echoEndPoint);
        using var client = await OpenAsync();

        Assert.Equal(Socks5Gate.ReplySucceeded, await RequestAsync(client, 1, echoEndPoint));
        await client.SendAsync(Encoding.ASCII.GetBytes("ping"));
        Assert.Equal("ping", Encoding.ASCII.GetString(await ReadAsync(client, 4)));
        Assert.Contains(_checked, c => c.Destination.Equals(echoEndPoint) && c.Protocol == GateProtocol.Tcp);
    }

    [Fact]
    public async Task Connect_Blocked_RepliesNotAllowed()
    {
        using var echo = StartTcpEcho(out var echoEndPoint);
        _blockedPorts.Add(echoEndPoint.Port);
        using var client = await OpenAsync();

        Assert.Equal(Socks5Gate.ReplyNotAllowed, await RequestAsync(client, 1, echoEndPoint));
        Assert.Equal(1, _gate.Refused);
    }

    [Fact]
    public async Task Connect_ClosedPort_RepliesRefused()
    {
        var unused = new TcpListener(IPAddress.Loopback, 0);
        unused.Start();
        var endPoint = (IPEndPoint)unused.LocalEndpoint;
        unused.Stop();
        using var client = await OpenAsync();

        Assert.Equal(Socks5Gate.ReplyConnectionRefused, await RequestAsync(client, 1, endPoint));
    }

    [Fact]
    public async Task WrongPassword_IsRejected()
    {
        using var client = await OpenAsync(password: "wrong", expectSuccess: false);
        var status = await ReadAsync(client, 2);
        Assert.Equal(1, status[1]);
    }

    [Fact]
    public async Task DnsOverTcp_ToResolverAddress_IsAnsweredLocally()
    {
        using var client = await OpenAsync();
        Assert.Equal(Socks5Gate.ReplySucceeded, await RequestAsync(client, 1, new IPEndPoint(DnsAddress, 53)));

        var query = new byte[] { 0x12, 0x34, 1, 0 };
        await client.SendAsync(new byte[] { 0, (byte)query.Length }.Concat(query).ToArray());
        var length = BinaryPrimitives.ReadUInt16BigEndian(await ReadAsync(client, 2));
        Assert.Equal([.. query, .. DnsAnswer], await ReadAsync(client, length));
        Assert.Empty(_checked); // never relayed or checked as a connection
    }

    [Fact]
    public async Task DnsOverTls_ToResolverAddress_IsRefused()
    {
        using var client = await OpenAsync();
        Assert.Equal(Socks5Gate.ReplyConnectionRefused, await RequestAsync(client, 1, new IPEndPoint(DnsAddress, 853)));
    }

    [Fact]
    public async Task UdpAssociate_RelaysDatagramsAndAnswersDns()
    {
        using var echo = StartUdpEcho(out var echoEndPoint);
        using var control = await OpenAsync();
        var (reply, relayEndPoint) = await RequestWithBoundAsync(control, 3, new IPEndPoint(IPAddress.Any, 0));
        Assert.Equal(Socks5Gate.ReplySucceeded, reply);

        using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        udp.Bind(new IPEndPoint(IPAddress.Loopback, 0));

        // Relayed to the echo server and back, with the echo server as the source in the header
        await udp.SendToAsync(Datagram(echoEndPoint, "hello"u8.ToArray()), relayEndPoint);
        var (source, data) = await ReceiveDatagramAsync(udp);
        Assert.Equal(echoEndPoint, source);
        Assert.Equal("hello", Encoding.ASCII.GetString(data));
        Assert.Contains(_checked, c => c.Destination.Equals(echoEndPoint) && c.Protocol == GateProtocol.Udp);

        // DNS to the resolver address is answered by the gate itself
        var query = new byte[] { 0x55, 0x66, 1, 0 };
        await udp.SendToAsync(Datagram(new IPEndPoint(DnsAddress, 53), query), relayEndPoint);
        (source, data) = await ReceiveDatagramAsync(udp);
        Assert.Equal(new IPEndPoint(DnsAddress, 53), source);
        Assert.Equal([.. query, .. DnsAnswer], data);
    }

    [Fact]
    public async Task UdpAssociate_BlockedDestination_IsDropped()
    {
        using var echo = StartUdpEcho(out var echoEndPoint);
        _blockedPorts.Add(echoEndPoint.Port);
        using var control = await OpenAsync();
        var (_, relayEndPoint) = await RequestWithBoundAsync(control, 3, new IPEndPoint(IPAddress.Any, 0));

        using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        udp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        await udp.SendToAsync(Datagram(echoEndPoint, "hello"u8.ToArray()), relayEndPoint);

        using var wait = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await udp.ReceiveFromAsync(new byte[100], SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), wait.Token));
    }

    [Fact]
    public void UdpHeader_RoundTrips()
    {
        var endPoint = new IPEndPoint(IPAddress.Parse("2001:db8::7"), 4433);
        var encoded = Socks5Gate.EncodeAddress(endPoint);

        Assert.True(Socks5Gate.TryParseAddress(encoded, out var parsed, out var length));
        Assert.Equal(endPoint, parsed);
        Assert.Equal(encoded.Length, length);
    }

    private async Task<Socket> OpenAsync(string? password = null, bool expectSuccess = true)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, _gate.Port));
        await socket.SendAsync(new byte[] { 5, 1, 2 });
        Assert.Equal(new byte[] { 5, 2 }, await ReadAsync(socket, 2));

        var user = Encoding.ASCII.GetBytes(_gate.Username);
        var pass = Encoding.ASCII.GetBytes(password ?? _gate.Password);
        await socket.SendAsync(new byte[] { 1, (byte)user.Length }.Concat(user).Append((byte)pass.Length).Concat(pass).ToArray());
        if (expectSuccess) Assert.Equal(new byte[] { 1, 0 }, await ReadAsync(socket, 2));
        return socket;
    }

    private static async Task<byte> RequestAsync(Socket socket, byte command, IPEndPoint destination) =>
        (await RequestWithBoundAsync(socket, command, destination)).Reply;

    private static async Task<(byte Reply, IPEndPoint Bound)> RequestWithBoundAsync(Socket socket, byte command, IPEndPoint destination)
    {
        await socket.SendAsync(new byte[] { 5, command, 0 }.Concat(Socks5Gate.EncodeAddress(destination)).ToArray());
        var head = await ReadAsync(socket, 4);
        var rest = await ReadAsync(socket, head[3] == 1 ? 6 : 18);
        Assert.True(Socks5Gate.TryParseAddress([head[3], .. rest], out var bound, out _));
        return (head[1], bound);
    }

    private static byte[] Datagram(IPEndPoint destination, byte[] payload) =>
        [0, 0, 0, .. Socks5Gate.EncodeAddress(destination), .. payload];

    private static async Task<(IPEndPoint Source, byte[] Data)> ReceiveDatagramAsync(Socket udp)
    {
        var buffer = new byte[2048];
        using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var received = await udp.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), wait.Token);
        Assert.Equal(0, buffer[2]);
        Assert.True(Socks5Gate.TryParseAddress(buffer.AsSpan(3, received.ReceivedBytes - 3), out var source, out var length));
        return (source, buffer.AsSpan(3 + length, received.ReceivedBytes - 3 - length).ToArray());
    }

    private static async Task<byte[]> ReadAsync(Socket socket, int count)
    {
        var buffer = new byte[count];
        var offset = 0;
        using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (offset < count)
        {
            var read = await socket.ReceiveAsync(buffer.AsMemory(offset), SocketFlags.None, wait.Token);
            if (read == 0) throw new EndOfStreamException();
            offset += read;
        }
        return buffer;
    }

    private static Socket StartTcpEcho(out IPEndPoint endPoint)
    {
        var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen();
        endPoint = (IPEndPoint)listener.LocalEndPoint!;
        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    var connection = await listener.AcceptAsync();
                    _ = Task.Run(async () =>
                    {
                        using (connection)
                        {
                            var buffer = new byte[1024];
                            int read;
                            while ((read = await connection.ReceiveAsync(buffer)) > 0) await connection.SendAsync(buffer.AsMemory(0, read));
                        }
                    });
                }
            }
            catch (Exception) { }
        });
        return listener;
    }

    private static Socket StartUdpEcho(out IPEndPoint endPoint)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        endPoint = (IPEndPoint)socket.LocalEndPoint!;
        _ = Task.Run(async () =>
        {
            var buffer = new byte[2048];
            try
            {
                while (true)
                {
                    var received = await socket.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0));
                    await socket.SendToAsync(buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None, received.RemoteEndPoint);
                }
            }
            catch (Exception) { }
        });
        return socket;
    }
}
