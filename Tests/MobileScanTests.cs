using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Albatross.Mobile.Services;
using Albatross.Services;

namespace Albatross.Tests;

public class QrPayloadTests
{
    [Theory]
    [InlineData("https://example.com/login", "https://example.com/login")]
    [InlineData("  HTTP://Example.com  ", "HTTP://Example.com")]
    [InlineData("URLTO:https://example.com/a", "https://example.com/a")]
    [InlineData(@"MEBKM:TITLE:Example;URL:https\://example.com/x\;y;;", "https://example.com/x;y")]
    public void Parse_ExtractsLinks(string raw, string expected)
    {
        var result = QrPayload.Parse(raw);

        Assert.True(result.IsLink);
        Assert.Equal(expected, result.Url);
        Assert.False(result.SchemeAssumed);
    }

    [Fact]
    public void Parse_BareDomain_AddsHttps()
    {
        var result = QrPayload.Parse("example.com/menu");

        Assert.True(result.IsLink);
        Assert.Equal("https://example.com/menu", result.Url);
        Assert.True(result.SchemeAssumed);
    }

    [Theory]
    [InlineData("WIFI:T:WPA;S:Cafe;P:secret;;", "Wi-Fi network")]
    [InlineData("mailto:someone@example.com", "Email address")]
    [InlineData("tel:+15551234567", "Phone number")]
    [InlineData("BEGIN:VCARD\nFN:Someone\nEND:VCARD", "Contact card")]
    [InlineData("otpauth://totp/Example?secret=ABC", "Authenticator setup code")]
    [InlineData("myapp://open/thing", "App link (not a web address)")]
    [InlineData("hello world", "Plain text")]
    [InlineData("", "Empty QR code")]
    [InlineData("MEBKM:TITLE:No link;;", "Bookmark without a link")]
    public void Parse_NonLinks_AreLabelled(string raw, string kind)
    {
        var result = QrPayload.Parse(raw);

        Assert.False(result.IsLink);
        Assert.Null(result.Url);
        Assert.Equal(kind, result.Kind);
    }
}

public class ScanReportTests
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };
    private static readonly string[] ExpectedSeverities = ["critical", "low", "info"];

    private static UrlScanResponse Parse(string json) =>
        JsonSerializer.Deserialize<UrlScanResponse>(json, JsonOptions)!;

    [Theory]
    [InlineData("supported", "Supported")]
    [InlineData("likely", "Likely supported")]
    [InlineData("not-supported", "Not supported")]
    [InlineData("unknown", null)]
    public void PostQuantum_IsShownAsInformation(string status, string? expected)
    {
        var response = Parse("""{"scanType":"url","tls":{"probed":false,"postQuantum":{"status":"STATUS","source":"tls-probe"}}}""".Replace("STATUS", status));
        var report = new ScanReport(response, "https://example.com/");

        var fact = report.Facts.SingleOrDefault(f => f.Label == "Post-quantum encryption");
        Assert.Equal(expected, fact?.Value);
        Assert.NotEqual(true, fact?.Warning);
    }

    [Fact]
    public void Report_MapsVerdictFindingsAndRedirect()
    {
        var response = Parse("""
        {
          "scanType": "url",
          "target": { "url": "https://short.example/abc", "scheme": "https" },
          "summary": { "finalUrl": "https://login-paypa1.example.net/", "securityScore": 20, "riskLevel": "CRITICAL", "title": "Log in" },
          "redirects": { "count": 2, "crossDomain": true, "httpsDowngrade": false },
          "findings": [
            { "severity": "low", "category": "Headers", "title": "Missing CSP" },
            { "severity": "critical", "category": "Content", "title": "Password field on unencrypted page", "detail": "x" },
            { "severity": "bogus", "category": "Other", "title": "Odd" }
          ],
          "domain": { "registration": { "success": true, "ageDays": 3, "registrar": "Cheap Names" } },
          "screenshot": { "success": true, "image": "data:image/jpeg;base64,QUJD" },
          "aiAssessment": { "success": true, "model": "m", "analysis": { "summary": "Looks like phishing", "keyRisks": ["Lookalike domain"], "recommendations": "Don't log in" } }
        }
        """);

        var report = new ScanReport(response, "https://short.example/abc");

        Assert.Equal("critical", report.RiskLevel);
        Assert.True(report.IsDangerous);
        Assert.Equal("Don't open this link", report.Verdict);
        Assert.Equal("20", report.ScoreText);
        Assert.True(report.LandsElsewhere);
        Assert.Equal("2 redirects · goes to another domain", report.RedirectText);
        Assert.Equal(ExpectedSeverities, report.Findings.Select(f => f.Severity));
        Assert.Equal("1 critical · 1 low · 1 info", report.FindingCountsText);
        Assert.Contains(report.Facts, f => f.Label == "Domain age" && f.Value == "Registered 3 days ago" && f.Warning);
        Assert.Equal("QUJD", report.ScreenshotBase64);
        Assert.True(report.HasAi);
        Assert.Equal(new List<string> { "Don't log in" }, report.AiRecommendations);
    }

    [Fact]
    public void Report_MissingSummary_IsUnknownNotSafe()
    {
        var report = new ScanReport(Parse("""{ "scanType": "url" }"""), "https://example.com/");

        Assert.Equal("unknown", report.RiskLevel);
        Assert.False(report.IsDangerous);
        Assert.Equal("Couldn't fully assess this link", report.Verdict);
        Assert.Equal("–", report.ScoreText);
        Assert.Equal("No redirects", report.RedirectText);
        Assert.False(report.HasScreenshot);
        Assert.False(report.HasAi);
    }
}
