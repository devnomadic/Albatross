using System.Runtime.InteropServices;
using System.Text;
using Albatross.Mobile.Services.Monitor;

namespace Albatross.Mobile.Monitor;

/// <summary>
/// Full-tunnel mode: hev-socks5-tunnel (a native user-space TCP/IP stack, see THIRD-PARTY-NOTICES.md) reads every
/// packet from the VPN interface and turns each app connection into a SOCKS5 request to <see cref="Socks5Gate"/>,
/// which checks the destination before relaying it.
/// </summary>
/// <remarks>hev-socks5-tunnel is a process-wide singleton: only one instance may run at a time.</remarks>
internal sealed class FullTunnel : IDisposable
{
    private readonly Socks5Gate _gate;
    private readonly int _tunFd;
    private readonly int _mtu;
    private Thread? _thread;
    private volatile bool _stopping;

    public FullTunnel(Socks5Gate gate, int tunFd, int mtu)
    {
        _gate = gate;
        _tunFd = tunFd;
        _mtu = mtu;
    }

    /// <summary>Raised (on the tunnel thread) if the native stack stops without <see cref="Dispose"/> being called.</summary>
    public event Action<int>? Failed;

    public void Start()
    {
        _gate.Start();
        var config = Encoding.UTF8.GetBytes($"""
            tunnel:
              mtu: {_mtu}
            socks5:
              address: 127.0.0.1
              port: {_gate.Port}
              udp: 'udp'
              username: '{_gate.Username}'
              password: '{_gate.Password}'
            misc:
              connect-timeout: 10000
              log-file: null
              log-level: warn
            """);

        _thread = new Thread(() =>
        {
            var result = Native.MainFromString(config, (uint)config.Length, _tunFd);
            if (!_stopping) Failed?.Invoke(result);
        })
        {
            IsBackground = true,
            Name = "hev-socks5-tunnel"
        };
        _thread.Start();
    }

    /// <summary>Packets and bytes through the tunnel since it started.</summary>
    public (ulong TxPackets, ulong TxBytes, ulong RxPackets, ulong RxBytes) Stats()
    {
        Native.Stats(out var txPackets, out var txBytes, out var rxPackets, out var rxBytes);
        return (txPackets, txBytes, rxPackets, rxBytes); // size_t: 64-bit on the ABIs shipped
    }

    /// <summary>Stops the native stack and the gate. The tun fd stays open: it belongs to the caller.</summary>
    public void Dispose()
    {
        _stopping = true;
        if (_thread is not null)
        {
            Native.Quit();
            _thread.Join(TimeSpan.FromSeconds(5));
            _thread = null;
        }
        _gate.Dispose();
    }

    private static class Native
    {
        private const string Library = "hev-socks5-tunnel";

        /// <summary>Runs the tunnel until <see cref="Quit"/>; returns 0, or -1 on error.</summary>
        [DllImport(Library, EntryPoint = "hev_socks5_tunnel_main_from_str")]
        public static extern int MainFromString(byte[] config, uint length, int tunFd);

        [DllImport(Library, EntryPoint = "hev_socks5_tunnel_quit")]
        public static extern void Quit();

        [DllImport(Library, EntryPoint = "hev_socks5_tunnel_stats")]
        public static extern void Stats(out nuint txPackets, out nuint txBytes, out nuint rxPackets, out nuint rxBytes);
    }
}
