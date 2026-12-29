using System.Buffers.Binary;
using System.Linq;
using Albatross.Mobile.Services.Monitor;

namespace Albatross.Tests;

public class ThreatListTests
{
    private const string DomainList = """
        # Title: HaGeZi's Threat Intelligence Feeds DNS Blocklist
        # Version: 2026.1229.0815.12
        # Number of entries: 3
        #
        bad.example
        Phish.Test.
        *.wild.example
        bad.example
        """;

    [Fact]
    public void ParseDomainList_NormalisesSortsAndDedupes()
    {
        var (domains, version) = ThreatLists.ParseDomainList(DomainList);

        Assert.Equal("2026.1229.0815.12", version);
        Assert.Equal(["bad.example", "phish.test", "wild.example"], domains);
    }

    [Theory]
    [InlineData("bad.example", "bad.example")]
    [InlineData("login.bad.example", "bad.example")]
    [InlineData("a.b.WILD.example.", "wild.example")]
    public void MatchDomain_CoversSubdomains(string host, string matchedOn)
    {
        var set = CreateSet();

        var match = set.MatchDomain(host);

        Assert.NotNull(match);
        Assert.Equal(matchedOn, match.MatchedOn);
        Assert.Equal("tif.medium", match.Source.Id);
    }

    [Theory]
    [InlineData("example")]       // parent "example" alone is never checked
    [InlineData("notbad.example")]
    [InlineData("192.0.2.1")]     // IP literals aren't domains
    [InlineData("")]
    public void MatchDomain_IgnoresNonMatches(string host)
    {
        Assert.Null(CreateSet().MatchDomain(host));
    }

    [Fact]
    public void ParseIPv4List_SkipsCommentsAndInvalidLines()
    {
        var ips = ThreatLists.ParseIPv4List("# comment\n10.0.0.2\n10.0.0.1\n10.0.0.1\n::1\n10.1\nnot-an-ip\n");

        Assert.Equal(["10.0.0.1", "10.0.0.2"], ips.Select(ThreatLists.FormatIPv4));
    }

    [Fact]
    public void MatchIPv4_FindsListedAddresses()
    {
        var set = CreateSet();
        Assert.True(ThreatLists.TryParseIPv4("198.51.100.7", out var listed));
        Assert.True(ThreatLists.TryParseIPv4("198.51.100.8", out var notListed));

        Assert.Equal("tif-ips", set.MatchIPv4(listed)?.Source.Id);
        Assert.Null(set.MatchIPv4(notListed));
    }

    private static ThreatListSet CreateSet()
    {
        var tif = ThreatLists.Sources.First(s => s.Id == "tif.medium");
        var ipSource = ThreatLists.Sources.First(s => s.Kind == "ips");
        var (domains, version) = ThreatLists.ParseDomainList(DomainList);
        return new ThreatListSet([new DomainList(tif, domains, version, DateTimeOffset.UtcNow)], ipSource,
            ThreatLists.ParseIPv4List("198.51.100.7\n203.0.113.9\n"), DateTimeOffset.UtcNow, []);
    }
}

public class PacketTests
{
    private const uint Client = 0x0A6FDE01; // 10.111.222.1
    private const uint Dns = 0x0A6FDE35;    // 10.111.222.53

    [Fact]
    public void BuildUdp_RoundTripsWithValidChecksums()
    {
        var payload = new byte[] { 1, 2, 3, 4, 5 };

        var packet = IPv4Packet.BuildUdp(Dns, 53, Client, 40000, payload);

        Assert.True(IPv4Packet.TryParse(packet, out var header));
        Assert.Equal(IPv4Packet.Udp, header.Protocol);
        Assert.Equal(Dns, header.Source);
        Assert.Equal(Client, header.Destination);
        Assert.Equal(53, header.SourcePort);
        Assert.Equal(40000, header.DestinationPort);
        Assert.Equal(payload, IPv4Packet.UdpPayload(packet, header).ToArray());

        // A correct header checksums to zero; so does the UDP segment with its pseudo-header
        Assert.Equal(0, IPv4Packet.Checksum(packet.AsSpan(0, 20)));
        var pseudo = (Dns >> 16) + (Dns & 0xFFFF) + (Client >> 16) + (Client & 0xFFFF) + IPv4Packet.Udp + (uint)(8 + payload.Length);
        Assert.Equal(0, IPv4Packet.Checksum(packet.AsSpan(20), pseudo));
    }

    [Fact]
    public void TryParse_ReadsTcpPortsAndFlags()
    {
        var packet = new byte[40];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), 40);
        packet[9] = IPv4Packet.Tcp;
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(12), Client);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(16), 0xC6336407);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20), 51000);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22), 443);
        packet[33] = IPv4Packet.TcpSyn;

        Assert.True(IPv4Packet.TryParse(packet, out var header));
        Assert.Equal(51000, header.SourcePort);
        Assert.Equal(443, header.DestinationPort);
        Assert.Equal(IPv4Packet.TcpSyn, header.TcpFlags);
    }

    [Theory]
    [InlineData(new byte[0])]
    [InlineData(new byte[] { 0x60, 0, 0, 0 })] // IPv6
    public void TryParse_RejectsOtherPackets(byte[] packet)
    {
        Assert.False(IPv4Packet.TryParse(packet, out _));
    }

    [Fact]
    public void DnsQuestion_ParsesAndRepliesWithNxDomain()
    {
        var query = Query(0xBEEF, "Login.Bad.Example", type: 1);

        Assert.True(DnsMessage.TryParseQuestion(query, out var question));
        Assert.Equal(0xBEEF, question.Id);
        Assert.Equal("login.bad.example", question.Name);
        Assert.Equal(DnsMessage.TypeA, question.Type);

        var reply = DnsMessage.BuildReply(query, question, DnsMessage.RcodeNxDomain);
        Assert.Equal(0xBEEF, BinaryPrimitives.ReadUInt16BigEndian(reply));
        var flags = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(2));
        Assert.Equal(0x8000, flags & 0x8000);              // response
        Assert.Equal(0x0100, flags & 0x0100);              // recursion desired, copied
        Assert.Equal(DnsMessage.RcodeNxDomain, flags & 0x0F);
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(4)));
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(6)));
        Assert.True(DnsMessage.TryParseQuestion(reply, out var echoed));
        Assert.Equal(question.Name, echoed.Name);
    }

    [Fact]
    public void ReadAnswers_FollowsCompressionForCnamesAndAddresses()
    {
        var query = Query(1, "www.example.com", type: 1);
        var response = new List<byte>(query);
        response[2] = 0x81; response[3] = 0x80;  // response, RD, RA
        response[7] = 2;                           // two answers
        // CNAME: name -> pointer to the question (offset 12), target "cdn.evil.test"
        response.AddRange([0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60]);
        var target = Name("cdn.evil.test");
        response.AddRange([0, (byte)target.Length]);
        response.AddRange(target);
        // A: name -> pointer to the CNAME target, 203.0.113.9
        var targetOffset = query.Length + 12;
        response.AddRange([0xC0, (byte)targetOffset, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9]);

        var answers = DnsMessage.ReadAnswers(response.ToArray());

        Assert.Equal(["cdn.evil.test"], answers.Cnames);
        Assert.Equal(["203.0.113.9"], answers.IPv4.Select(ThreatLists.FormatIPv4));
    }

    [Fact]
    public void TryReadName_RejectsPointerLoops()
    {
        var message = new byte[14];
        BinaryPrimitives.WriteUInt16BigEndian(message.AsSpan(4), 1);
        message[12] = 0xC0; message[13] = 12; // points at itself
        var offset = 12;

        Assert.False(DnsMessage.TryReadName(message, ref offset, out _));
    }

    private static byte[] Query(ushort id, string name, ushort type)
    {
        var bytes = new List<byte> { (byte)(id >> 8), (byte)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
        bytes.AddRange(Name(name));
        bytes.AddRange([(byte)(type >> 8), (byte)type, 0, 1]);
        return bytes.ToArray();
    }

    private static byte[] Name(string name)
    {
        var bytes = new List<byte>();
        foreach (var label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }
        bytes.Add(0);
        return bytes.ToArray();
    }
}

[Collection("MonitorLog")]
public class MonitorActivityTests
{
    [Fact]
    public void Repeats_FoldIntoOneEntry_AtTheTop_KeepingTheStrongerVerdict()
    {
        MonitorLog.ClearActivity();
        MonitorLog.RecordActivity(ActivityKind.Lookup, "a.example", ActivityVerdict.Flagged, "TIF");
        MonitorLog.RecordActivity(ActivityKind.Lookup, "b.example", ActivityVerdict.Clean, "→ 192.0.2.1");
        MonitorLog.RecordActivity(ActivityKind.Lookup, "a.example", ActivityVerdict.Clean, "→ 192.0.2.2");

        var activity = MonitorLog.Activity;
        Assert.Equal(2, activity.Count);
        Assert.Equal("a.example", activity[0].Target);
        Assert.Equal(2, activity[0].Count);
        Assert.Equal(ActivityVerdict.Flagged, activity[0].Verdict);
        Assert.Equal("TIF", activity[0].Detail);
        Assert.Equal("b.example", activity[1].Target);
    }

    [Fact]
    public void LookupsAndConnections_AreSeparate_AndTheListIsCapped()
    {
        MonitorLog.ClearActivity();
        MonitorLog.RecordActivity(ActivityKind.Lookup, "192.0.2.9", ActivityVerdict.Clean);
        MonitorLog.RecordActivity(ActivityKind.Connection, "192.0.2.9", ActivityVerdict.Blocked, "TIF IPs");
        Assert.Equal(2, MonitorLog.Activity.Count);

        for (var i = 0; i < MonitorLog.MaxActivity + 10; i++)
        {
            MonitorLog.RecordActivity(ActivityKind.Connection, $"198.51.100.{i % 250}:{i}", ActivityVerdict.Clean);
        }
        var activity = MonitorLog.Activity;
        Assert.Equal(MonitorLog.MaxActivity, activity.Count);
        Assert.StartsWith("198.51.100.", activity[0].Target);
        Assert.DoesNotContain(activity, a => a.Target == "192.0.2.9");
    }

    [Fact]
    public void Snapshot_IsNotChangedByLaterRecords()
    {
        MonitorLog.ClearActivity();
        MonitorLog.RecordActivity(ActivityKind.Lookup, "a.example", ActivityVerdict.Clean);
        var before = MonitorLog.Activity;
        var version = MonitorLog.ActivityVersion;
        MonitorLog.RecordActivity(ActivityKind.Lookup, "a.example", ActivityVerdict.Blocked);

        Assert.Equal(1, before[0].Count);
        Assert.Equal(ActivityVerdict.Clean, before[0].Verdict);
        Assert.NotEqual(version, MonitorLog.ActivityVersion);
        Assert.Equal("critical", MonitorLog.Activity[0].RiskLevel);
    }
}

[Collection("MonitorLog")]
public class MonitorActivityDetailTests
{
    [Fact]
    public void FailedRepeat_DoesNotHideAnEarlierAnswer_ButALaterAnswerReplacesNoReply()
    {
        MonitorLog.ClearActivity();
        MonitorLog.RecordActivity(ActivityKind.Lookup, "detail-a.example", ActivityVerdict.Clean, "→ 192.0.2.1");
        MonitorLog.RecordActivity(ActivityKind.Lookup, "detail-a.example", ActivityVerdict.Clean, MonitorLog.NoReply);
        MonitorLog.RecordActivity(ActivityKind.Lookup, "detail-b.example", ActivityVerdict.Clean, MonitorLog.NoReply);
        MonitorLog.RecordActivity(ActivityKind.Lookup, "detail-b.example", ActivityVerdict.Clean, "→ 192.0.2.2");

        var activity = MonitorLog.Activity;
        Assert.Equal("→ 192.0.2.1", activity.Single(a => a.Target == "detail-a.example").Detail);
        Assert.Equal("→ 192.0.2.2", activity.Single(a => a.Target == "detail-b.example").Detail);
    }
}
