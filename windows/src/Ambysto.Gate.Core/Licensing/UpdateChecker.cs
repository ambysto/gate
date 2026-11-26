using System;
using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace Ambysto.Gate.Core.Licensing;

public sealed record ReleaseFeedEntry(
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("downloadUrl")] string DownloadUrl,
    [property: JsonPropertyName("publishedAtUtc")] DateTimeOffset? PublishedAtUtc = null);

public sealed record UpdateCheckResult(
    bool IsUpdateAvailable,
    string CurrentVersion,
    string? LatestVersion,
    string? DownloadUrl,
    string? ErrorMessage = null);

/// <summary>
/// SPEC §12 &amp; §13: Manual, bounded update check against https://gate.ambysto.com/windows/latest.json.
/// Sends no user data and never installs silently.
/// </summary>
public sealed class UpdateChecker
{
    public const string DefaultFeedUrl = "https://gate.ambysto.com/windows/latest.json";
    public static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(5);

    private static readonly HttpClient SharedHttpClient = new()
    {
        Timeout = RequestTimeout,
    };

    public static async Task<UpdateCheckResult> CheckAsync(
        string currentVersion,
        string feedUrl = DefaultFeedUrl,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(currentVersion);
        ArgumentException.ThrowIfNullOrWhiteSpace(feedUrl);

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(RequestTimeout);

            string json = await SharedHttpClient.GetStringAsync(feedUrl, cts.Token).ConfigureAwait(false);
            ReleaseFeedEntry? entry = JsonSerializer.Deserialize<ReleaseFeedEntry>(json);
            if (entry is null || string.IsNullOrWhiteSpace(entry.Version))
            {
                return new UpdateCheckResult(false, currentVersion, null, null, "Invalid release feed response.");
            }

            bool newer = IsNewerVersion(currentVersion, entry.Version);
            return new UpdateCheckResult(
                IsUpdateAvailable: newer,
                CurrentVersion: currentVersion,
                LatestVersion: entry.Version,
                DownloadUrl: entry.DownloadUrl);
        }
        catch (Exception ex)
        {
            return new UpdateCheckResult(
                IsUpdateAvailable: false,
                CurrentVersion: currentVersion,
                LatestVersion: null,
                DownloadUrl: null,
                ErrorMessage: ex.Message);
        }
    }

    public static bool IsNewerVersion(string currentVersion, string candidateVersion)
    {
        if (Version.TryParse(TrimPreRelease(currentVersion), out Version? cur) &&
            Version.TryParse(TrimPreRelease(candidateVersion), out Version? cand))
        {
            return cand > cur;
        }

        return !string.Equals(currentVersion.Trim(), candidateVersion.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    private static string TrimPreRelease(string v)
    {
        string s = v.Trim().TrimStart('v', 'V');
        int dash = s.IndexOf('-');
        return dash > 0 ? s[..dash] : s;
    }
}
