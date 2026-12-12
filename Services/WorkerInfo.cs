using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Albatross.Services
{
    // Kept in its own file (no Blazor dependencies) so the MAUI app in Mobile/ can share it
    // along with UrlScanModels.cs and UrlScanInput.cs.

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
}
