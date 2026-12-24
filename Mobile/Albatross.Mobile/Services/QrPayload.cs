using System;
using System.Text.RegularExpressions;
using Albatross.Services;

namespace Albatross.Mobile.Services
{
    /// <summary>What a decoded QR code contains, and the scannable link if it has one.</summary>
    /// <param name="IsLink">True when <see cref="Url"/> holds an http(s) URL to assess.</param>
    /// <param name="Url">The link to assess (only when <see cref="IsLink"/>).</param>
    /// <param name="Kind">Human readable description of the payload, e.g. "Link" or "Wi-Fi network".</param>
    /// <param name="SchemeAssumed">True when the QR held a bare domain and "https://" was added.</param>
    /// <param name="Raw">The decoded text, trimmed.</param>
    public sealed record QrPayloadResult(bool IsLink, string? Url, string Kind, bool SchemeAssumed, string Raw);

    /// <summary>
    /// Pulls a link out of decoded QR text. Handles plain URLs, bare domains and the common
    /// bookmark wrappers (URLTO:, MEBKM:URL:), and labels non-link payloads so the UI can explain
    /// why there's nothing to assess. MAUI-free so it can be unit tested.
    /// </summary>
    public static class QrPayload
    {
        // MEBKM:TITLE:Example;URL:https\://example.com;;  (NTT DoCoMo bookmark; ':' and ';' may be backslash-escaped)
        // NonBacktracking: QR text is untrusted, and this keeps matching time linear without a timeout that could throw
        private static readonly Regex MeBookmarkUrl = new(@"(?:^|;)URL:((?:\\.|[^;])+)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
        private static readonly Regex EscapedCharacter = new(@"\\(.)", RegexOptions.NonBacktracking);
        private static readonly Regex UriScheme = new(@"^[a-z][a-z0-9+.\-]*://",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

        public static QrPayloadResult Parse(string? raw)
        {
            var text = (raw ?? string.Empty).Trim().Trim('﻿');
            if (text.Length == 0) return NotLink("Empty QR code", text);

            var candidate = text;
            if (candidate.StartsWith("URLTO:", StringComparison.OrdinalIgnoreCase))
            {
                candidate = candidate.Substring("URLTO:".Length).Trim();
            }
            else if (candidate.StartsWith("MEBKM:", StringComparison.OrdinalIgnoreCase))
            {
                var match = MeBookmarkUrl.Match(candidate.Substring("MEBKM:".Length));
                if (!match.Success) return NotLink("Bookmark without a link", text);
                candidate = EscapedCharacter.Replace(match.Groups[1].Value, "$1").Trim();
            }

            if (UrlScanInput.LooksLikeUrl(candidate))
            {
                return new QrPayloadResult(true, candidate, "Link", false, text);
            }

            if (UrlScanInput.LooksLikeBareDomain(candidate))
            {
                return new QrPayloadResult(true, "https://" + candidate, "Link", true, text);
            }

            return NotLink(DescribeNonLink(text), text);
        }

        private static QrPayloadResult NotLink(string kind, string raw) => new(false, null, kind, false, raw);

        private static string DescribeNonLink(string text)
        {
            static bool Starts(string s, string prefix) => s.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);

            if (Starts(text, "WIFI:")) return "Wi-Fi network";
            if (Starts(text, "mailto:") || Starts(text, "MATMSG:")) return "Email address";
            if (Starts(text, "tel:")) return "Phone number";
            if (Starts(text, "sms:") || Starts(text, "SMSTO:")) return "Text message";
            if (Starts(text, "BEGIN:VCARD") || Starts(text, "MECARD:")) return "Contact card";
            if (Starts(text, "BEGIN:VEVENT") || Starts(text, "BEGIN:VCALENDAR")) return "Calendar event";
            if (Starts(text, "geo:")) return "Location";
            if (Starts(text, "bitcoin:") || Starts(text, "ethereum:")) return "Crypto payment request";
            if (Starts(text, "otpauth:")) return "Authenticator setup code";
            if (UriScheme.IsMatch(text))
                return "App link (not a web address)";
            return "Plain text";
        }
    }
}
