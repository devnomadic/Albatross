using System.Buffers.Binary;
using System.Text;

namespace Albatross.Mobile.Services.Monitor;

/// <summary>The parts of an IPv4 packet the monitor needs. Ports are 0 for other protocols and later fragments.</summary>
public readonly record struct IPv4Header(
    byte Protocol,
    uint Source,
    uint Destination,
    int HeaderLength,
    int TotalLength,
    ushort SourcePort,
    ushort DestinationPort,
    byte TcpFlags)
{
    /// <summary>Start of the UDP payload.</summary>
    public int UdpPayloadOffset => HeaderLength + 8;
}

/// <summary>Minimal IPv4/UDP parsing and building for the tunnel (only DNS replies are ever written back).</summary>
public static class IPv4Packet
{
    public const byte Tcp = 6;
    public const byte Udp = 17;
    public const byte TcpSyn = 0x02;
    public const byte TcpAck = 0x10;

    public static bool TryParse(ReadOnlySpan<byte> packet, out IPv4Header header)
    {
        header = default;
        if (packet.Length < 20 || packet[0] >> 4 != 4) return false;

        var headerLength = (packet[0] & 0x0F) * 4;
        int totalLength = BinaryPrimitives.ReadUInt16BigEndian(packet[2..]);
        if (headerLength < 20 || totalLength < headerLength || totalLength > packet.Length) return false;

        var protocol = packet[9];
        var source = BinaryPrimitives.ReadUInt32BigEndian(packet[12..]);
        var destination = BinaryPrimitives.ReadUInt32BigEndian(packet[16..]);

        ushort sourcePort = 0, destinationPort = 0;
        byte tcpFlags = 0;
        var firstFragment = (BinaryPrimitives.ReadUInt16BigEndian(packet[6..]) & 0x1FFF) == 0;
        if (firstFragment && protocol is Tcp or Udp && totalLength >= headerLength + (protocol == Tcp ? 20 : 8))
        {
            sourcePort = BinaryPrimitives.ReadUInt16BigEndian(packet[headerLength..]);
            destinationPort = BinaryPrimitives.ReadUInt16BigEndian(packet[(headerLength + 2)..]);
            if (protocol == Tcp) tcpFlags = packet[headerLength + 13];
        }

        header = new IPv4Header(protocol, source, destination, headerLength, totalLength, sourcePort, destinationPort, tcpFlags);
        return true;
    }

    /// <summary>The UDP payload of a parsed packet (empty if it isn't a complete UDP datagram).</summary>
    public static ReadOnlySpan<byte> UdpPayload(ReadOnlySpan<byte> packet, in IPv4Header header)
    {
        if (header.Protocol != Udp || header.TotalLength < header.UdpPayloadOffset) return [];
        int udpLength = BinaryPrimitives.ReadUInt16BigEndian(packet[(header.HeaderLength + 4)..]);
        var end = Math.Min(header.TotalLength, header.HeaderLength + udpLength);
        return end < header.UdpPayloadOffset ? [] : packet[header.UdpPayloadOffset..end];
    }

    public static byte[] BuildUdp(uint source, ushort sourcePort, uint destination, ushort destinationPort, ReadOnlySpan<byte> payload)
    {
        var total = 28 + payload.Length;
        var packet = new byte[total];
        var span = packet.AsSpan();

        span[0] = 0x45; // IPv4, 20-byte header
        BinaryPrimitives.WriteUInt16BigEndian(span[2..], (ushort)total);
        BinaryPrimitives.WriteUInt16BigEndian(span[6..], 0x4000); // don't fragment
        span[8] = 64; // TTL
        span[9] = Udp;
        BinaryPrimitives.WriteUInt32BigEndian(span[12..], source);
        BinaryPrimitives.WriteUInt32BigEndian(span[16..], destination);
        BinaryPrimitives.WriteUInt16BigEndian(span[10..], Checksum(span[..20]));

        var udp = span[20..];
        BinaryPrimitives.WriteUInt16BigEndian(udp, sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp[2..], destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp[4..], (ushort)(8 + payload.Length));
        payload.CopyTo(udp[8..]);

        // Pseudo-header: source, destination, zero, protocol, UDP length
        var pseudo = (source >> 16) + (source & 0xFFFF) + (destination >> 16) + (destination & 0xFFFF) + Udp + (uint)(8 + payload.Length);
        var udpChecksum = Checksum(udp, pseudo);
        BinaryPrimitives.WriteUInt16BigEndian(udp[6..], udpChecksum == 0 ? (ushort)0xFFFF : udpChecksum);
        return packet;
    }

    /// <summary>The Internet checksum (RFC 1071) of <paramref name="data"/>, with an optional pre-summed start.</summary>
    public static ushort Checksum(ReadOnlySpan<byte> data, uint initial = 0)
    {
        ulong sum = initial;
        var i = 0;
        for (; i + 1 < data.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(data[i..]);
        if (i < data.Length) sum += (uint)data[i] << 8;
        while (sum >> 16 != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }
}

/// <summary>The first question of a DNS message.</summary>
/// <param name="End">Offset just past the question, used to copy it into a reply.</param>
public sealed record DnsQuestion(ushort Id, string Name, ushort Type, int End);

/// <summary>What a DNS response pointed at: IPv4 addresses and CNAME targets.</summary>
public sealed record DnsAnswers(IReadOnlyList<uint> IPv4, IReadOnlyList<string> Cnames);

/// <summary>Just enough DNS (RFC 1035) to read questions and answers and build short replies.</summary>
public static class DnsMessage
{
    public const ushort TypeA = 1;
    public const ushort TypeCname = 5;
    public const int RcodeServFail = 2;
    public const int RcodeNxDomain = 3;

    public static bool TryParseQuestion(ReadOnlySpan<byte> message, out DnsQuestion question)
    {
        question = null!;
        if (message.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(message[4..]) == 0) return false;

        var offset = 12;
        if (!TryReadName(message, ref offset, out var name) || offset + 4 > message.Length) return false;

        var type = BinaryPrimitives.ReadUInt16BigEndian(message[offset..]);
        question = new DnsQuestion(BinaryPrimitives.ReadUInt16BigEndian(message), name, type, offset + 4);
        return true;
    }

    /// <summary>Reads the answer section. Stops quietly at the first malformed record.</summary>
    public static DnsAnswers ReadAnswers(ReadOnlySpan<byte> message)
    {
        var ipv4 = new List<uint>();
        var cnames = new List<string>();
        if (message.Length < 12) return new DnsAnswers(ipv4, cnames);

        int questions = BinaryPrimitives.ReadUInt16BigEndian(message[4..]);
        int answers = BinaryPrimitives.ReadUInt16BigEndian(message[6..]);
        var offset = 12;

        for (var i = 0; i < questions; i++)
        {
            if (!TryReadName(message, ref offset, out _) || offset + 4 > message.Length) return new DnsAnswers(ipv4, cnames);
            offset += 4;
        }

        for (var i = 0; i < answers; i++)
        {
            if (!TryReadName(message, ref offset, out _) || offset + 10 > message.Length) break;
            var type = BinaryPrimitives.ReadUInt16BigEndian(message[offset..]);
            int length = BinaryPrimitives.ReadUInt16BigEndian(message[(offset + 8)..]);
            var data = offset + 10;
            if (data + length > message.Length) break;

            if (type == TypeA && length == 4)
            {
                ipv4.Add(BinaryPrimitives.ReadUInt32BigEndian(message[data..]));
            }
            else if (type == TypeCname)
            {
                var nameOffset = data;
                if (TryReadName(message, ref nameOffset, out var target)) cnames.Add(target);
            }
            offset = data + length;
        }

        return new DnsAnswers(ipv4, cnames);
    }

    /// <summary>A reply to <paramref name="query"/> carrying only its question and the given response code.</summary>
    public static byte[] BuildReply(ReadOnlySpan<byte> query, DnsQuestion question, int rcode, bool truncated = false)
    {
        var reply = new byte[question.End];
        query[..question.End].CopyTo(reply);
        var span = reply.AsSpan();

        var queryFlags = BinaryPrimitives.ReadUInt16BigEndian(query[2..]);
        var flags = 0x8000                       // QR: response
                    | (queryFlags & 0x7800)      // opcode
                    | (truncated ? 0x0200 : 0)   // TC
                    | (queryFlags & 0x0100)      // RD
                    | 0x0080                     // RA
                    | (rcode & 0x0F);
        BinaryPrimitives.WriteUInt16BigEndian(span[2..], (ushort)flags);
        BinaryPrimitives.WriteUInt16BigEndian(span[4..], 1);
        BinaryPrimitives.WriteUInt16BigEndian(span[6..], 0);
        BinaryPrimitives.WriteUInt16BigEndian(span[8..], 0);
        BinaryPrimitives.WriteUInt16BigEndian(span[10..], 0);
        return reply;
    }

    /// <summary>Reads a (possibly compressed) name, lower-cased, without the trailing dot.</summary>
    public static bool TryReadName(ReadOnlySpan<byte> message, ref int offset, out string name)
    {
        name = string.Empty;
        var builder = new StringBuilder();
        var position = offset;
        var jumped = false;
        var jumps = 0;

        while (true)
        {
            if (position >= message.Length) return false;
            var length = message[position];

            if ((length & 0xC0) == 0xC0)
            {
                if (position + 1 >= message.Length || ++jumps > 16) return false;
                if (!jumped) offset = position + 2;
                jumped = true;
                position = ((length & 0x3F) << 8) | message[position + 1];
                continue;
            }
            if ((length & 0xC0) != 0) return false; // reserved label types

            position++;
            if (length == 0) break;
            if (position + length > message.Length || builder.Length + length > 254) return false;

            if (builder.Length > 0) builder.Append('.');
            foreach (var b in message.Slice(position, length))
            {
                builder.Append(b is >= (byte)'A' and <= (byte)'Z' ? (char)(b + 32) : (char)b);
            }
            position += length;
        }

        if (!jumped) offset = position;
        name = builder.ToString();
        return true;
    }
}
