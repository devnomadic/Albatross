using System.Net.Http.Headers;
using System.Text.Json;
using Albatross.Services;

namespace Albatross.Mobile.Services;

public sealed class ScanFailedException(string message) : Exception(message);

/// <summary>
/// Calls the Albatross worker's URL scan (same contract as AbuseIPDBService.ScanUrlAsync in the web app):
/// GET {api}/?url={base64url}&amp;enableai=..&amp;screenshot=..
/// </summary>
public sealed class ScanApiClient(HttpClient http, AppSettings settings)
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public async Task<UrlScanResult> ScanAsync(string url, CancellationToken cancellationToken = default)
    {
        if (!UrlScanInput.TryValidate(url, out var normalizedUrl, out var validationError))
        {
            throw new ScanFailedException(validationError);
        }

        var requestUrl = $"{settings.ApiBaseUrl}/?url={UrlScanInput.ToBase64Url(normalizedUrl)}" +
                         $"&enableai={(settings.EnableAi ? "true" : "false")}" +
                         $"&screenshot={(settings.CaptureScreenshot ? "true" : "false")}";

        using var request = new HttpRequestMessage(HttpMethod.Get, requestUrl);
        request.Headers.UserAgent.Add(new ProductInfoHeaderValue("AlbatrossScan", AppInfo.Current.VersionString));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, cancellationToken);
        }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ScanFailedException("The scan timed out. Try again, or turn off screenshots and AI in Settings for a faster scan.");
        }
        catch (HttpRequestException ex)
        {
            throw new ScanFailedException($"Couldn't reach the Albatross API. Check your connection and try again. ({ex.Message})");
        }

        using (response)
        {
            var json = await response.Content.ReadAsStringAsync(cancellationToken);

            UrlScanResponse? result = null;
            if (!string.IsNullOrWhiteSpace(json))
            {
                try
                {
                    result = JsonSerializer.Deserialize<UrlScanResponse>(json, JsonOptions);
                }
                catch (JsonException) when (!response.IsSuccessStatusCode)
                {
                    // Non-JSON error body (e.g. a Cloudflare error page); reported by status below
                }
                catch (JsonException)
                {
                    throw new ScanFailedException("The API returned a response the app couldn't read.");
                }
            }

            // Hosts running a worker build without URL scanning fall through to the IP lookup
            if (result?.Error?.Contains("ipaddress", StringComparison.OrdinalIgnoreCase) == true)
            {
                throw new ScanFailedException($"The selected API ({settings.Environment}) doesn't support URL scans yet. Switch the API environment in Settings.");
            }

            if (!response.IsSuccessStatusCode || result is null)
            {
                var reason = result?.Error ?? $"HTTP {(int)response.StatusCode} {response.ReasonPhrase}";
                throw new ScanFailedException(reason);
            }

            if (!string.IsNullOrEmpty(result.Error))
            {
                throw new ScanFailedException(string.IsNullOrEmpty(result.Details) ? result.Error : $"{result.Error}: {result.Details}");
            }

            return new UrlScanResult { Response = result, RawJson = json };
        }
    }

    /// <summary>Re-reads a stored raw response (from history).</summary>
    public static UrlScanResult? FromJson(string json)
    {
        try
        {
            var response = JsonSerializer.Deserialize<UrlScanResponse>(json, JsonOptions);
            return response is null ? null : new UrlScanResult { Response = response, RawJson = json };
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
