using System;
using System.Collections.Generic;
using System.Linq;
using Albatross.Services;

namespace Albatross.Mobile.Services
{
    public sealed record FindingRow(string Severity, string Category, string Title, string? Detail)
    {
        public string SeverityLabel => Severity.ToUpperInvariant();
        public bool HasDetail => !string.IsNullOrWhiteSpace(Detail);
    }

    public sealed record FactRow(string Label, string Value, bool Warning = false);

    /// <summary>
    /// Flattens a <see cref="UrlScanResponse"/> into what the result screen shows. MAUI-free so it can be unit tested.
    /// </summary>
    public sealed class ScanReport
    {
        private static readonly string[] SeverityOrder = { "critical", "high", "medium", "low", "info" };

        public string RiskLevel { get; }
        public string RiskLabel { get; }
        public string Verdict { get; }
        public string VerdictDetail { get; }
        public string ScoreText { get; }
        public string? ScoreNote { get; }
        public bool IsDangerous => RiskLevel is "critical" or "high";

        public string ScannedUrl { get; }
        public string? FinalUrl { get; }
        public bool LandsElsewhere { get; }
        public string? PageTitle { get; }
        public string RedirectText { get; }

        public string? FetchError { get; }
        public bool HasFetchError => !string.IsNullOrWhiteSpace(FetchError);
        public string? ScanBlockedMessage { get; }
        public bool IsScanBlocked => !string.IsNullOrWhiteSpace(ScanBlockedMessage);

        public bool HasAi { get; }
        public string? AiSummary { get; }
        public string? AiPhishingLikelihood { get; }
        public bool HasAiPhishing => !string.IsNullOrWhiteSpace(AiPhishingLikelihood);
        public IReadOnlyList<string> AiKeyRisks { get; }
        public IReadOnlyList<string> AiRecommendations { get; }
        public bool HasAiKeyRisks => AiKeyRisks.Count > 0;
        public bool HasAiRecommendations => AiRecommendations.Count > 0;
        public string? AiModel { get; }

        public IReadOnlyList<FindingRow> Findings { get; }
        public string FindingCountsText { get; }
        public bool HasFindings => Findings.Count > 0;

        public IReadOnlyList<FactRow> Facts { get; }

        /// <summary>Raw base64 JPEG (data: prefix removed), or null.</summary>
        public string? ScreenshotBase64 { get; }
        public bool HasScreenshot => ScreenshotBase64 is not null;

        public ScanReport(UrlScanResponse r, string scannedUrl)
        {
            var summary = r.Summary;
            RiskLevel = NormalizeRisk(summary?.RiskLevel);
            RiskLabel = RiskLevel == "unknown" ? "Risk unknown" : $"{Capitalize(RiskLevel)} risk";
            (Verdict, VerdictDetail) = RiskLevel switch
            {
                "critical" => ("Don't open this link", "Serious security problems were found."),
                "high" => ("Don't open this link", "Significant security problems were found."),
                "medium" => ("Open with caution", "Some weaknesses were found. Don't enter passwords or payment details unless you trust the site."),
                "low" => ("No major issues found", "Nothing alarming was detected. That doesn't guarantee the site is safe."),
                _ => ("Couldn't fully assess this link", "The scan didn't produce a score. Treat the link with caution.")
            };
            ScoreText = summary?.SecurityScore is int score ? score.ToString() : "–";
            ScoreNote = summary?.ScoreNote;

            ScannedUrl = scannedUrl;
            FinalUrl = summary?.FinalUrl ?? r.Target?.Url;
            LandsElsewhere = FinalUrl is not null && !SameHost(scannedUrl, FinalUrl);
            PageTitle = string.IsNullOrWhiteSpace(summary?.Title) ? null : summary!.Title!.Trim();
            RedirectText = DescribeRedirects(r.Redirects);
            FetchError = summary?.FetchError;
            ScanBlockedMessage = r.ScanBlocked?.Blocked == true
                ? (r.ScanBlocked.Message ?? $"The site blocked the scanner{(r.ScanBlocked.Provider is null ? "" : $" ({r.ScanBlocked.Provider})")}, so some checks may be incomplete.")
                : null;

            var ai = r.AiAssessment;
            var analysis = ai?.Success == true ? ai.Analysis : null;
            HasAi = analysis is not null;
            AiModel = ai?.Model;
            if (analysis is not null)
            {
                AiSummary = UrlScanAiAnalysis.AsText(analysis.Summary);
                AiPhishingLikelihood = UrlScanAiAnalysis.AsText(analysis.PhishingLikelihood);
                AiKeyRisks = UrlScanAiAnalysis.AsList(analysis.KeyRisks);
                AiRecommendations = UrlScanAiAnalysis.AsList(analysis.Recommendations);
            }
            else
            {
                AiKeyRisks = Array.Empty<string>();
                AiRecommendations = Array.Empty<string>();
            }

            Findings = (r.Findings ?? new List<UrlScanFinding>())
                .Where(f => !string.IsNullOrWhiteSpace(f.Title))
                .Select(f => new FindingRow(NormalizeSeverity(f.Severity), f.Category ?? string.Empty, f.Title!, f.Detail))
                .OrderBy(f => SeverityRank(f.Severity))
                .ToList();
            FindingCountsText = string.Join(" · ", SeverityOrder
                .Select(s => (s, n: Findings.Count(f => f.Severity == s)))
                .Where(x => x.n > 0)
                .Select(x => $"{x.n} {x.s}"));

            Facts = BuildFacts(r);

            var image = r.Screenshot?.Success == true ? r.Screenshot.Image : null;
            if (!string.IsNullOrEmpty(image))
            {
                var comma = image.IndexOf(',');
                ScreenshotBase64 = image.StartsWith("data:", StringComparison.OrdinalIgnoreCase) && comma > 0 ? image[(comma + 1)..] : image;
            }
        }

        private static List<FactRow> BuildFacts(UrlScanResponse r)
        {
            var facts = new List<FactRow>();

            var reg = r.Domain?.Registration;
            if (reg?.Success == true)
            {
                if (reg.AgeDays is int age)
                {
                    facts.Add(new FactRow("Domain age", DescribeAge(age), Warning: age < 30));
                }
                else if (reg.RegistrationDateRedacted)
                {
                    facts.Add(new FactRow("Domain age", "Hidden by registry"));
                }
                if (!string.IsNullOrWhiteSpace(reg.Registrar)) facts.Add(new FactRow("Registrar", reg.Registrar!));
            }

            var blocklists = r.Blocklists;
            if (blocklists?.Checked == true)
            {
                var siteLists = blocklists.Matches?.Where(m => m.Role != "resource").Select(m => m.ListName).Distinct().ToList() ?? new();
                var resourceDomains = blocklists.Matches?.Where(m => m.Role == "resource").Select(m => m.MatchedDomain).Distinct().Count() ?? 0;
                if (siteLists.Count > 0)
                {
                    facts.Add(new FactRow("Blocklists", $"Listed on {string.Join(", ", siteLists)}", Warning: true));
                }
                else
                {
                    facts.Add(new FactRow("Blocklists", "Not listed"));
                }
                if (resourceDomains > 0)
                {
                    facts.Add(new FactRow("Blocklisted resources", $"Page contacts {resourceDomains} blocklisted domain(s)", Warning: true));
                }
            }

            var cert = r.Tls?.Certificate;
            if (cert is not null && string.IsNullOrEmpty(cert.Error))
            {
                var issuer = cert.IssuerFriendlyName ?? cert.Issuer?.GetValueOrDefault("O") ?? cert.IssuerString;
                if (cert.Expired) facts.Add(new FactRow("Certificate", "Expired", Warning: true));
                else if (cert.SelfSigned) facts.Add(new FactRow("Certificate", "Self-signed", Warning: true));
                else if (cert.HostnameMatch == false) facts.Add(new FactRow("Certificate", "Doesn't match the site name", Warning: true));
                else if (issuer is not null)
                {
                    facts.Add(new FactRow("Certificate", cert.DaysRemaining is int d ? $"{issuer}, valid {d} more days" : issuer));
                }
            }
            else if (r.Target?.Scheme == "http")
            {
                facts.Add(new FactRow("Encryption", "None (plain HTTP)", Warning: true));
            }

            // Information only: plenty of sites don't support it yet, so it is never a warning
            var postQuantum = r.Tls?.PostQuantum;
            if (postQuantum?.Status == "supported") facts.Add(new FactRow("Post-quantum encryption", "Supported"));
            else if (postQuantum?.Status == "likely") facts.Add(new FactRow("Post-quantum encryption", "Likely supported"));
            else if (postQuantum?.Status == "not-supported") facts.Add(new FactRow("Post-quantum encryption", "Not supported"));

            var ip = r.Network?.Ips?.FirstOrDefault(i => !string.IsNullOrEmpty(i.AsnOrg ?? i.AsnName));
            if (ip is not null)
            {
                var host = ip.AsnOrg ?? ip.AsnName!;
                facts.Add(new FactRow("Hosted by", string.IsNullOrEmpty(ip.Country) ? host : $"{host} ({ip.Country})"));
            }
            var abusive = r.Network?.Ips?.Where(i => i.AbuseConfidenceScore >= 25).OrderByDescending(i => i.AbuseConfidenceScore).FirstOrDefault();
            if (abusive is not null)
            {
                facts.Add(new FactRow("Server IP reputation", $"{abusive.Ip} has a {abusive.AbuseConfidenceScore}% abuse score", Warning: true));
            }

            var cdn = r.Network?.Cdn;
            if (cdn?.Detected == true && cdn.Providers is { Count: > 0 })
            {
                facts.Add(new FactRow("CDN", string.Join(", ", cdn.Providers.Select(p => p.Name).Where(n => !string.IsNullOrEmpty(n)))));
            }

            var cms = r.Cms?.Detected == true ? r.Cms.Platforms?.FirstOrDefault() : null;
            if (cms?.Name is not null)
            {
                var value = cms.Version is null ? cms.Name : $"{cms.Name} {cms.Version}";
                var unsupported = cms.Support?.Status is "end-of-life" or "insecure" or "outdated";
                facts.Add(new FactRow("Platform", cms.Support?.Label is { Length: > 0 } label ? $"{value} ({label})" : value, Warning: unsupported));
            }

            if (r.Affiliate?.SuspectedStuffing == true)
            {
                facts.Add(new FactRow("Affiliate tracking", "Suspected hidden affiliate cookie stuffing", Warning: true));
            }

            return facts;
        }

        internal static string DescribeAge(int days) => days switch
        {
            < 1 => "Registered today",
            1 => "Registered yesterday",
            < 60 => $"Registered {days} days ago",
            < 730 => $"About {days / 30} months old",
            _ => $"About {days / 365} years old"
        };

        private static string DescribeRedirects(UrlScanRedirects? redirects)
        {
            if (redirects is null || redirects.Count == 0) return "No redirects";
            var parts = new List<string> { redirects.Count == 1 ? "1 redirect" : $"{redirects.Count} redirects" };
            if (redirects.CrossDomain) parts.Add("goes to another domain");
            if (redirects.HttpsDowngrade) parts.Add("drops HTTPS");
            return string.Join(" · ", parts);
        }

        private static bool SameHost(string a, string b) =>
            Uri.TryCreate(a, UriKind.Absolute, out var ua) && Uri.TryCreate(b, UriKind.Absolute, out var ub)
            && string.Equals(ua.IdnHost.TrimEnd('.'), ub.IdnHost.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);

        internal static string NormalizeRisk(string? level)
        {
            var value = level?.Trim().ToLowerInvariant();
            return value is "critical" or "high" or "medium" or "low" ? value : "unknown";
        }

        private static string NormalizeSeverity(string? severity)
        {
            var value = severity?.Trim().ToLowerInvariant() ?? "info";
            return Array.IndexOf(SeverityOrder, value) >= 0 ? value : "info";
        }

        private static int SeverityRank(string severity) => Array.IndexOf(SeverityOrder, severity);

        private static string Capitalize(string s) => s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..];
    }
}
