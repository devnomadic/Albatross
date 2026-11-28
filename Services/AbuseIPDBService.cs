using System.Net.Http;
using System.Net.Http.Json;
using System.Threading.Tasks;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Collections.Generic;
using System;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Albatross.Generated;

namespace Albatross.Services
{
    /// <summary>
    /// Complete API response model for AbuseIPDB with integrated ASN information and AI reputation
    /// </summary>
    public class AbuseIPDBApiResponse
    {
        [JsonPropertyName("aiReputation")]
        public AIReputation? AIReputation { get; set; }

        [JsonPropertyName("data")]
        public AbuseIPDBData? Data { get; set; }

        [JsonPropertyName("ipIntelligence")]
        public IpIntelligence? IpIntelligence { get; set; }

        [JsonPropertyName("asnInfo")]
        public AsnInfo? AsnInfo { get; set; }

        [JsonPropertyName("cloudMatches")]
        public object? CloudMatches { get; set; }

        [JsonPropertyName("abuseIPDBError")]
        public string? AbuseIPDBError { get; set; }

        [JsonPropertyName("workerInfo")]
        public WorkerInfo? WorkerInfo { get; set; }
    }

    /// <summary>
    /// Best-effort IP device/service type flags derived from AbuseIPDB data.
    /// Heuristic only - not an authoritative real-time lookup (e.g. is_tor is always
    /// false pending a live Tor exit-node list integration, and is_botnet is based only
    /// on AbuseIPDB report categories/comments rather than a real threat-intel feed).
    /// </summary>
    public class IpIntelligence
    {
        [JsonPropertyName("is_mobile")]
        public bool IsMobile { get; set; }

        [JsonPropertyName("is_vpn")]
        public bool IsVpn { get; set; }

        [JsonPropertyName("is_tor")]
        public bool IsTor { get; set; }

        [JsonPropertyName("is_proxy")]
        public bool IsProxy { get; set; }

        [JsonPropertyName("is_datacenter")]
        public bool IsDatacenter { get; set; }

        [JsonPropertyName("is_botnet")]
        public bool IsBotnet { get; set; }
    }

    /// <summary>
    /// AI-generated reputation analysis from Cloudflare Workers AI
    /// </summary>
    public class AIReputation
    {
        [JsonPropertyName("success")]
        public bool Success { get; set; }

        [JsonPropertyName("error")]
        public string? Error { get; set; }

        [JsonPropertyName("analysis")]
        public AIAnalysis? Analysis { get; set; }

        [JsonPropertyName("model")]
        public string? Model { get; set; }

        [JsonPropertyName("timestamp")]
        public string? Timestamp { get; set; }
    }

    /// <summary>
    /// AI analysis details
    /// </summary>
    public class AIAnalysis
    {
        [JsonPropertyName("riskLevel")]
        public string? RiskLevel { get; set; }

        [JsonPropertyName("trustScore")]
        public int TrustScore { get; set; }

        [JsonPropertyName("summary")]
        public string? Summary { get; set; }

        [JsonPropertyName("eventsSummary")]
        public string? EventsSummary { get; set; }

        [JsonPropertyName("asnReputation")]
        public string? AsnReputation { get; set; }

        [JsonPropertyName("intelligenceGuess")]
        public IntelligenceGuess? IntelligenceGuess { get; set; }

        [JsonPropertyName("recommendations")]
        public List<string>? Recommendations { get; set; }
    }

    /// <summary>
    /// AI-refined device/service type guess, informed by the heuristic IpIntelligence
    /// flags plus the model's knowledge of ASNs/ISPs/hosting/VPN providers.
    /// </summary>
    public class IntelligenceGuess
    {
        [JsonPropertyName("is_mobile")]
        public bool IsMobile { get; set; }

        [JsonPropertyName("is_vpn")]
        public bool IsVpn { get; set; }

        [JsonPropertyName("is_tor")]
        public bool IsTor { get; set; }

        [JsonPropertyName("is_proxy")]
        public bool IsProxy { get; set; }

        [JsonPropertyName("is_datacenter")]
        public bool IsDatacenter { get; set; }

        [JsonPropertyName("is_botnet")]
        public bool IsBotnet { get; set; }

        [JsonPropertyName("notes")]
        public string? Notes { get; set; }
    }

    /// <summary>
    /// ASN information from Cloudflare Radar API
    /// </summary>
    public class AsnInfo
    {
        [JsonPropertyName("success")]
        public bool Success { get; set; }

        [JsonPropertyName("data")]
        public AsnData? Data { get; set; }

        [JsonPropertyName("error")]
        public string? Error { get; set; }
    }

    /// <summary>
    /// ASN data details
    /// </summary>
    public class AsnData
    {
        [JsonPropertyName("asn")]
        public AsnDetails? Asn { get; set; }
    }

    /// <summary>
    /// Detailed ASN information
    /// </summary>
    public class AsnDetails
    {
        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("nameLong")]
        public string? NameLong { get; set; }

        [JsonPropertyName("aka")]
        public string? Aka { get; set; }

        [JsonPropertyName("asn")]
        public int AsnNumber { get; set; }

        [JsonPropertyName("website")]
        public string? Website { get; set; }

        [JsonPropertyName("country")]
        public string? Country { get; set; }

        [JsonPropertyName("countryName")]
        public string? CountryName { get; set; }

        [JsonPropertyName("orgName")]
        public string? OrgName { get; set; }

        [JsonPropertyName("source")]
        public string? Source { get; set; }

        [JsonPropertyName("related")]
        public List<RelatedAsn>? Related { get; set; }

        [JsonPropertyName("confidenceLevel")]
        public int ConfidenceLevel { get; set; }

        [JsonPropertyName("estimatedUsers")]
        public EstimatedUsers? EstimatedUsers { get; set; }
    }

    /// <summary>
    /// Related ASN information
    /// </summary>
    public class RelatedAsn
    {
        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("aka")]
        public string? Aka { get; set; }

        [JsonPropertyName("asn")]
        public int Asn { get; set; }

        [JsonPropertyName("estimatedUsers")]
        public int? EstimatedUsers { get; set; }
    }

    /// <summary>
    /// Estimated users information
    /// </summary>
    public class EstimatedUsers
    {
        [JsonPropertyName("estimatedUsers")]
        public int? TotalEstimatedUsers { get; set; }

        [JsonPropertyName("locations")]
        public List<LocationUsers>? Locations { get; set; }
    }

    /// <summary>
    /// Users by location
    /// </summary>
    public class LocationUsers
    {
        [JsonPropertyName("estimatedUsers")]
        public int? EstimatedUsers { get; set; }

        [JsonPropertyName("locationName")]
        public string? LocationName { get; set; }

        [JsonPropertyName("locationAlpha2")]
        public string? LocationAlpha2 { get; set; }
    }

    /// <summary>
    /// Worker metadata information
    /// </summary>
    public class WorkerInfo
    {
        [JsonPropertyName("buildInfo")]
        public BuildInfo? BuildInfo { get; set; }

        [JsonPropertyName("timestamp")]
        public string? Timestamp { get; set; }

        [JsonPropertyName("requestId")]
        public string? RequestId { get; set; }

        [JsonPropertyName("sources")]
        public Dictionary<string, string>? Sources { get; set; }
    }

    /// <summary>
    /// Build information from worker
    /// </summary>
    public class BuildInfo
    {
        [JsonPropertyName("buildId")]
        public string? BuildId { get; set; }

        [JsonPropertyName("buildTimestamp")]
        public string? BuildTimestamp { get; set; }

        [JsonPropertyName("keySource")]
        public string? KeySource { get; set; }
    }

    /// <summary>
    /// Main data container for AbuseIPDB response
    /// </summary>
    public class AbuseIPDBData
    {
        [JsonPropertyName("ipAddress")]
        public string? IpAddress { get; set; }

        [JsonPropertyName("isPublic")]
        public bool IsPublic { get; set; }

        [JsonPropertyName("ipVersion")]
        public int IpVersion { get; set; }

        [JsonPropertyName("isWhitelisted")]
        public bool? IsWhitelisted { get; set; }

        [JsonPropertyName("abuseConfidenceScore")]
        public int AbuseConfidenceScore { get; set; }

        [JsonPropertyName("countryCode")]
        public string? CountryCode { get; set; }

        [JsonPropertyName("countryName")]
        public string? CountryName { get; set; }

        [JsonPropertyName("usageType")]
        public string? UsageType { get; set; }

        [JsonPropertyName("isp")]
        public string? ISP { get; set; }

        [JsonPropertyName("domain")]
        public string? Domain { get; set; }

        [JsonPropertyName("hostnames")]
        public List<string>? Hostnames { get; set; }

        [JsonPropertyName("totalReports")]
        public int TotalReports { get; set; }

        [JsonPropertyName("numDistinctUsers")]
        public int NumDistinctUsers { get; set; }

        [JsonPropertyName("lastReportedAt")]
        public string? LastReportedAt { get; set; }

        [JsonPropertyName("reports")]
        public List<AbuseReport>? Reports { get; set; }
    }

    /// <summary>
    /// Individual abuse report details
    /// </summary>
    public class AbuseReport
    {
        [JsonPropertyName("reportedAt")]
        public string? ReportedAt { get; set; }

        [JsonPropertyName("comment")]
        public string? Comment { get; set; }

        [JsonPropertyName("categories")]
        public List<int>? Categories { get; set; }

        [JsonPropertyName("reporterId")]
        public int ReporterId { get; set; }

        [JsonPropertyName("reporterCountryCode")]
        public string? ReporterCountryCode { get; set; }

        [JsonPropertyName("reporterCountryName")]
        public string? ReporterCountryName { get; set; }
    }

    /// <summary>
    /// Service for interacting with AbuseIPDB via Cloudflare Worker
    /// </summary>
    public class AbuseIPDBService
    {
        private readonly HttpClient _httpClient;
        private readonly string _cloudflareWorkerUrl;
        private readonly JsonSerializerOptions _jsonOptions;
        private readonly string _authKey;

        public AbuseIPDBService(HttpClient httpClient)
        {
            _httpClient = httpClient;

            // Determine worker URL based on environment
            _cloudflareWorkerUrl = GetWorkerUrl();
            Debug.WriteLine($"AbuseIPDB Worker URL: {_cloudflareWorkerUrl}");

            // Try to use generated key first, fallback to hardcoded for development
            try
            {
                _authKey = BuildConstants.AuthKey;
                Debug.WriteLine($"Using generated auth key (Build ID: {BuildConstants.BuildId})");
            }
            catch (Exception)
            {
                throw new InvalidOperationException("BuildConstants.AuthKey is not available. Ensure the project is built with proper configuration.");
            }

            // Configure JSON options with proper property case handling
            _jsonOptions = new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true,
                WriteIndented = true,
                DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
            };
        }

        /// <summary>
        /// Determines the appropriate worker URL based on the build configuration
        /// </summary>
        private static string GetWorkerUrl()
        {
            // Try to use build-time generated worker URL first
            try
            {
                var workerUrl = BuildConstants.WorkerUrl;
                Debug.WriteLine($"Using build-time worker URL: {workerUrl} (Environment: {BuildConstants.Environment})");
                return workerUrl.ToLower();
            }
            catch (Exception)
            {
                // Fallback if BuildConstants are not available - default to production
                Debug.WriteLine("BuildConstants not available, using production worker as fallback");
                return "https://abuseipdb.devnomadic.workers.dev/";
            }
        }

        /// <summary>
        /// Decodes a Base64 encoded string
        /// </summary>
        private static string? DecodeBase64(string? encodedValue)
        {
            if (string.IsNullOrEmpty(encodedValue))
                return encodedValue;

            try
            {
                var bytes = Convert.FromBase64String(encodedValue);
                return Encoding.UTF8.GetString(bytes);
            }
            catch
            {
                // If decoding fails, return the original value (for backward compatibility)
                return encodedValue;
            }
        }

        /// <summary>
        /// Generates an HMAC-SHA256 token using the auth key and full request URL (including timestamp parameter)
        /// </summary>
        /// <param name="requestUrl">The full request URL including query parameters and timestamp</param>
        /// <returns>Base64-encoded HMAC hash</returns>
        private string GenerateHmacToken(string requestUrl)
        {
            if (string.IsNullOrEmpty(_authKey) || string.IsNullOrEmpty(requestUrl))
            {
                return string.Empty;
            }

            try
            {
                // Use the full request URL (which includes timestamp parameter) as the message
                var message = requestUrl;

                // Convert message and key to byte arrays
                var messageBytes = Encoding.UTF8.GetBytes(message);
                var keyBytes = Encoding.UTF8.GetBytes(_authKey);

                // Debug logging
                Debug.WriteLine($"HMAC Generation - Message: {message}");
                Debug.WriteLine($"HMAC Generation - Auth Key Length: {_authKey.Length}");
                Debug.WriteLine($"HMAC Generation - Auth Key Preview: {_authKey.Substring(0, Math.Min(8, _authKey.Length))}...");

                // Create and compute the HMAC
                using (var hmac = new HMACSHA256(keyBytes))
                {
                    var hashBytes = hmac.ComputeHash(messageBytes);
                    // Convert hash to Base64 string
                    var token = Convert.ToBase64String(hashBytes);
                    Debug.WriteLine($"HMAC Generation - Token Preview: {token.Substring(0, Math.Min(20, token.Length))}...");
                    return token;
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error generating HMAC token: {ex.Message}");
                return string.Empty;
            }
        }

        /// <summary>
        /// Gets the current UTC timestamp in YYYYMMDDHHMM format
        /// </summary>
        /// <returns>Timestamp string</returns>
        private string GetTimestamp()
        {
            return DateTime.UtcNow.ToString("yyyyMMddHHmm");
        }

        /// <summary>
        /// Checks an IP address against AbuseIPDB through a Cloudflare Worker
        /// </summary>
        /// <param name="ipAddress">The IP address to check, optionally with maxAgeInDays delimited by semicolon (e.g., "8.8.8.8;60")</param>
        /// <param name="maxAgeInDays">Reports older than this many days won't be included (default 30). This is overridden if specified in ipAddress parameter</param>
        /// <param name="verbose">Whether to include detailed report information</param>
        /// <param name="enableAI">Whether to enable AI reputation analysis (default true)</param>
        /// <param name="cloudProvider">Optional cloud provider to search: aws, azure, gcp, oracle, or all</param>
        /// <param name="aiModel">Optional Workers AI model override (e.g., "@cf/openai/gpt-oss-120b"). Defaults to the worker's configured model when omitted</param>
        /// <returns>Complete AbuseIPDB information for the specified IP address</returns>
        public async Task<AbuseIPDBApiResponse> CheckIPAsync(string ipAddress, int maxAgeInDays = 30, bool verbose = true, bool enableAI = true, string? cloudProvider = null, string? aiModel = null)
        {
            // Parse the input to extract IP address and optionally maxAgeInDays
            string actualIpAddress;
            int actualMaxAgeInDays = maxAgeInDays;

            if (ipAddress.Contains(';'))
            {
                var parts = ipAddress.Split(';', 2);
                actualIpAddress = parts[0].Trim();

                if (parts.Length > 1 && int.TryParse(parts[1].Trim(), out int parsedMaxAge))
                {
                    actualMaxAgeInDays = parsedMaxAge;
                    Console.WriteLine($"Parsed maxAgeInDays from input: {actualMaxAgeInDays}");
                }
                else
                {
                    Console.WriteLine($"Failed to parse maxAgeInDays from '{parts[1]}', using default: {actualMaxAgeInDays}");
                }
            }
            else
            {
                actualIpAddress = ipAddress.Trim();
            }

            // Enforce AbuseIPDB's supported maxAgeInDays range of 1-365
            actualMaxAgeInDays = Math.Clamp(actualMaxAgeInDays, 1, 365);

            Console.WriteLine($"Processing IP: {actualIpAddress}, MaxAge: {actualMaxAgeInDays} days");

            try
            {
                var verboseParam = verbose.ToString().ToLower();
                var enableAIParam = enableAI.ToString().ToLower();
                var timestamp = GetTimestamp();

                // Build request URL with optional cloudprovider parameter
                var requestUrl = $"{_cloudflareWorkerUrl}?ipAddress={actualIpAddress}&maxAgeInDays={actualMaxAgeInDays}&verbose={verboseParam}&enableAI={enableAIParam}";

                // Add cloudprovider parameter if specified (lowercase to match worker)
                if (!string.IsNullOrEmpty(cloudProvider))
                {
                    requestUrl += $"&cloudprovider={cloudProvider.ToLower()}";
                }

                // Add aimodel override parameter if specified
                if (!string.IsNullOrEmpty(aiModel))
                {
                    requestUrl += $"&aimodel={Uri.EscapeDataString(aiModel)}";
                }

                // Add timestamp
                requestUrl += $"&timestamp={timestamp}";

                // Normalize to lowercase for HMAC
                requestUrl = requestUrl.ToLower();
                Console.WriteLine($"Requesting: {requestUrl}");

                // Create request message to add custom headers
                var request = new HttpRequestMessage(HttpMethod.Get, requestUrl);

                // Add authentication using HMAC if auth key and worker URL are available
                if (!string.IsNullOrEmpty(_authKey) && !string.IsNullOrEmpty(_cloudflareWorkerUrl))
                {
                    // Generate HMAC token using the full request URL (which now includes timestamp)
                    var hmacToken = GenerateHmacToken(requestUrl);

                    // Add the HMAC token for authentication
                    request.Headers.Add("Worker-Token", hmacToken);

                    Console.WriteLine($"Added Worker-Token authentication header with HMAC and timestamp parameter: {timestamp}");
                }

                var response = await _httpClient.SendAsync(request);

                response.EnsureSuccessStatusCode();

                // Get the raw JSON string first for debugging
                var jsonString = await response.Content.ReadAsStringAsync();
                Console.WriteLine($"Response received: {jsonString}");

                if (string.IsNullOrWhiteSpace(jsonString))
                {
                    throw new Exception("Empty response received from AbuseIPDB service");
                }

                // Try to deserialize with System.Text.Json
                var result = JsonSerializer.Deserialize<AbuseIPDBApiResponse>(jsonString, _jsonOptions);

                if (result == null)
                {
                    throw new Exception("Failed to deserialize AbuseIPDB response");
                }

                return result;
            }
            catch (HttpRequestException ex)
            {
                Console.WriteLine($"HTTP request error: {ex.Message}");
                throw new Exception($"Error checking IP address: {ex.Message}", ex);
            }
            catch (JsonException ex)
            {
                Console.WriteLine($"JSON parsing error: {ex.Message}");
                throw new Exception($"Error parsing AbuseIPDB response: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Unexpected error: {ex.Message}");
                throw new Exception($"Unexpected error checking IP: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// Runs a passive security scan of a URL through the Cloudflare Worker.
        /// The URL is sent base64url-encoded in the <c>url</c> parameter. The HMAC is computed over the
        /// lowercased request URL (matching the worker's validation), but the request itself is sent with
        /// the original casing because base64 is case-sensitive.
        /// </summary>
        /// <param name="url">Absolute http(s) URL to scan</param>
        /// <param name="enableAI">Include a Workers AI assessment</param>
        /// <param name="screenshot">Capture a screenshot via Cloudflare Browser Rendering</param>
        /// <param name="aiModel">Optional Workers AI model override. Defaults to the worker's configured model when omitted</param>
        public async Task<UrlScanResult> ScanUrlAsync(string url, bool enableAI = true, bool screenshot = true, string? aiModel = null)
        {
            if (!UrlScanInput.TryValidate(url, out var normalizedUrl, out var validationError))
            {
                throw new ArgumentException(validationError, nameof(url));
            }

            var encodedUrl = UrlScanInput.ToBase64Url(normalizedUrl);
            var requestUrl = $"{_cloudflareWorkerUrl}?url={encodedUrl}" +
                             $"&enableAI={enableAI.ToString().ToLower()}" +
                             $"&screenshot={screenshot.ToString().ToLower()}" +
                             (string.IsNullOrEmpty(aiModel) ? "" : $"&aimodel={Uri.EscapeDataString(aiModel)}") +
                             $"&timestamp={GetTimestamp()}";

            Console.WriteLine($"Scanning URL: {normalizedUrl} (base64url: {encodedUrl})");

            try
            {
                var request = new HttpRequestMessage(HttpMethod.Get, requestUrl);
                if (!string.IsNullOrEmpty(_authKey) && !string.IsNullOrEmpty(_cloudflareWorkerUrl))
                {
                    request.Headers.Add("Worker-Token", GenerateHmacToken(requestUrl.ToLower()));
                }

                var response = await _httpClient.SendAsync(request);
                var jsonString = await response.Content.ReadAsStringAsync();

                UrlScanResponse? result = null;
                if (!string.IsNullOrWhiteSpace(jsonString))
                {
                    try
                    {
                        result = JsonSerializer.Deserialize<UrlScanResponse>(jsonString, _jsonOptions);
                    }
                    catch (JsonException) when (!response.IsSuccessStatusCode)
                    {
                        // Non-JSON error body; fall through to the status code error below
                    }
                }

                if (!response.IsSuccessStatusCode || result == null)
                {
                    var reason = result?.Error ?? $"HTTP {(int)response.StatusCode} {response.ReasonPhrase}";
                    throw new Exception(reason);
                }

                if (!string.IsNullOrEmpty(result.Error))
                {
                    throw new Exception(result.Error);
                }

                return new UrlScanResult { Response = result, RawJson = jsonString };
            }
            catch (JsonException ex)
            {
                Console.WriteLine($"JSON parsing error: {ex.Message}");
                throw new Exception($"Error parsing URL scan response: {ex.Message}", ex);
            }
            catch (HttpRequestException ex)
            {
                Console.WriteLine($"HTTP request error: {ex.Message}");
                throw new Exception($"Error scanning URL: {ex.Message}", ex);
            }
        }
    }
}