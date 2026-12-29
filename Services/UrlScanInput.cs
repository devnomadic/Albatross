using System;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Albatross.Services
{
    /// <summary>
    /// Client-side validation and encoding of URL scan targets.
    /// Mirrors the worker's rules (worker/url-scanner.js validateScanTarget) so users get
    /// immediate feedback; the worker re-validates everything server-side.
    /// </summary>
    public static class UrlScanInput
    {
        public const int MaxUrlLength = 2048;
        private static readonly int[] AllowedPorts = { 80, 443, 8080, 8443 };
        private static readonly string[] BlockedHostSuffixes = { ".localhost", ".local", ".internal", ".intranet", ".lan", ".home", ".corp", ".arpa" };

        /// <summary>
        /// Put in front of a URL to run a quick scan (no screenshot, browser checks or AI). No URL can start with it.
        /// </summary>
        public const char QuickScanPrefix = '!';

        /// <summary>
        /// Splits off the quick scan prefix, e.g. "!https://example.com" becomes "https://example.com".
        /// </summary>
        /// <param name="input">User input</param>
        /// <param name="target">The input without the prefix, trimmed</param>
        /// <returns>True when the prefix was present</returns>
        public static bool TryStripQuickPrefix(string? input, out string target)
        {
            target = input?.Trim() ?? string.Empty;
            if (!target.StartsWith(QuickScanPrefix)) return false;
            target = target[1..].TrimStart();
            return true;
        }

        /// <summary>
        /// True when the input is meant as a URL (has an http/https scheme), as opposed to an IP address.
        /// </summary>
        public static bool LooksLikeUrl(string? input)
        {
            var value = input?.Trim() ?? string.Empty;
            return value.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// True when the input looks like a bare domain or domain/path (e.g. "example.com/login"), so the UI can suggest adding a scheme.
        /// </summary>
        public static bool LooksLikeBareDomain(string? input)
        {
            var value = input?.Trim() ?? string.Empty;
            if (value.Length == 0 || value.Contains(' ') || LooksLikeUrl(value)) return false;
            var host = value.Split('/', '?', '#')[0].Split(':')[0];
            if (IPAddress.TryParse(host, out _)) return false;
            return host.Contains('.') && Uri.CheckHostName(host) == UriHostNameType.Dns && char.IsLetter(host[^1]);
        }

        /// <summary>
        /// Validates a URL for scanning.
        /// </summary>
        /// <param name="input">User input</param>
        /// <param name="normalizedUrl">Absolute URL string when valid</param>
        /// <param name="error">Human readable reason when invalid</param>
        public static bool TryValidate(string? input, out string normalizedUrl, out string error)
        {
            normalizedUrl = string.Empty;
            error = string.Empty;
            var value = input?.Trim() ?? string.Empty;

            if (value.Length == 0)
            {
                error = "Please enter a URL.";
                return false;
            }

            if (value.Length > MaxUrlLength)
            {
                error = $"URL is too long (maximum {MaxUrlLength} characters).";
                return false;
            }

            if (!LooksLikeUrl(value))
            {
                error = LooksLikeBareDomain(value)
                    ? $"URLs must include a scheme. Did you mean https://{value} ?"
                    : "Invalid URL. Enter a full http:// or https:// URL, e.g. https://example.com/login.";
                return false;
            }

            if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            {
                error = "Invalid URL. Enter a full http:// or https:// URL, e.g. https://example.com/login.";
                return false;
            }

            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                error = "URLs containing a username or password are not allowed.";
                return false;
            }

            if (!uri.IsDefaultPort && Array.IndexOf(AllowedPorts, uri.Port) < 0)
            {
                error = "Only ports 80, 443, 8080 and 8443 can be scanned.";
                return false;
            }

            var host = uri.IdnHost.Trim('[', ']').TrimEnd('.').ToLowerInvariant();
            if (host == "localhost" || Array.Exists(BlockedHostSuffixes, s => host.EndsWith(s, StringComparison.Ordinal)))
            {
                error = "Local or internal hostnames cannot be scanned.";
                return false;
            }

            if (IPAddress.TryParse(host, out var ip))
            {
                if (!IsPublicIp(ip))
                {
                    error = "Private, loopback and reserved IP addresses cannot be scanned.";
                    return false;
                }
            }
            else if (!host.Contains('.'))
            {
                error = "Hostname must be a fully qualified domain name (e.g. example.com).";
                return false;
            }

            normalizedUrl = uri.AbsoluteUri;
            return true;
        }

        /// <summary>
        /// Encodes a URL as unpadded base64url (RFC 4648 §5) for transport in the worker query string.
        /// base64url only uses [A-Za-z0-9-_], so no further escaping is needed.
        /// </summary>
        public static string ToBase64Url(string value)
        {
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(value))
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_');
        }

        /// <summary>
        /// Detects the encoding of a URL-scan target taken from a query string and decodes it.
        /// Mirrors the worker's decodeScanTarget: plain, percent-encoded, base64, base64url or hex http(s) URLs.
        /// The input must be the raw (not form-decoded) value, since form decoding turns base64 '+' into a space.
        /// </summary>
        /// <param name="raw">Raw parameter value</param>
        /// <param name="url">Decoded http(s) URL when successful</param>
        /// <param name="encoding">plain, percent, base64, base64url or hex</param>
        public static bool TryDecode(string? raw, out string url, out string encoding)
        {
            url = string.Empty;
            encoding = string.Empty;
            var value = raw?.Trim() ?? string.Empty;
            if (value.Length == 0 || value.Length > MaxUrlLength * 2) return false;

            static bool IsHttpUrl(string s) => LooksLikeUrl(s) && !s.Any(char.IsWhiteSpace);
            static bool IsBase64Char(char c) => char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '-' or '_';

            if (IsHttpUrl(value))
            {
                url = value;
                encoding = "plain";
                return true;
            }

            if (value.StartsWith("http%3a%2f%2f", StringComparison.OrdinalIgnoreCase) ||
                value.StartsWith("https%3a%2f%2f", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    var decoded = Uri.UnescapeDataString(value);
                    if (IsHttpUrl(decoded))
                    {
                        url = decoded;
                        encoding = "percent";
                        return true;
                    }
                }
                catch (UriFormatException) { /* fall through */ }
            }

            var strictUtf8 = new UTF8Encoding(false, true);

            // base64 or base64url characters with at most two '=' of padding
            var unpadded = value.TrimEnd('=');
            if (unpadded.Length > 0 && value.Length - unpadded.Length <= 2 && unpadded.All(IsBase64Char))
            {
                try
                {
                    var b64 = value.Replace('-', '+').Replace('_', '/');
                    b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
                    var decoded = strictUtf8.GetString(Convert.FromBase64String(b64)).Trim();
                    if (IsHttpUrl(decoded))
                    {
                        url = decoded;
                        var isUrlSafe = value.Contains('-') || value.Contains('_');
                        encoding = isUrlSafe || !value.EndsWith('=') ? "base64url" : "base64";
                        return true;
                    }
                }
                catch (FormatException) { /* fall through */ }
                catch (ArgumentException) { /* invalid UTF-8 */ }
            }

            if (value.Length % 2 == 0 && value.All(char.IsAsciiHexDigit))
            {
                try
                {
                    var decoded = strictUtf8.GetString(Convert.FromHexString(value)).Trim();
                    if (IsHttpUrl(decoded))
                    {
                        url = decoded;
                        encoding = "hex";
                        return true;
                    }
                }
                catch (ArgumentException) { /* invalid UTF-8 */ }
            }

            return false;
        }

        /// <summary>
        /// Decodes an unpadded base64url string (used by tests and for round-tripping).
        /// </summary>
        public static string FromBase64Url(string value)
        {
            var b64 = value.Replace('-', '+').Replace('_', '/');
            b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
            return Encoding.UTF8.GetString(Convert.FromBase64String(b64));
        }

        private static bool IsPublicIp(IPAddress ip)
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            var b = ip.GetAddressBytes();

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                if (b[0] == 0 || b[0] == 10 || b[0] == 127) return false;
                if (b[0] == 100 && (b[1] & 0xC0) == 64) return false;
                if (b[0] == 169 && b[1] == 254) return false;
                if (b[0] == 172 && (b[1] & 0xF0) == 16) return false;
                if (b[0] == 192 && b[1] == 0 && (b[2] == 0 || b[2] == 2)) return false;
                if (b[0] == 192 && b[1] == 88 && b[2] == 99) return false;
                if (b[0] == 192 && b[1] == 168) return false;
                if (b[0] == 198 && (b[1] & 0xFE) == 18) return false;
                if (b[0] == 198 && b[1] == 51 && b[2] == 100) return false;
                if (b[0] == 203 && b[1] == 0 && b[2] == 113) return false;
                if (b[0] >= 224) return false;
                return true;
            }

            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (ip.Equals(IPAddress.IPv6Loopback) || ip.Equals(IPAddress.IPv6Any)) return false;
                if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return false;
                if ((b[0] & 0xFE) == 0xFC) return false;
                if (b[0] == 0xFF) return false;
                if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) return false;
                return true;
            }

            return false;
        }
    }
}
