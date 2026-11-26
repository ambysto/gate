using System;

namespace Ambysto.Gate.Core.Lists;

public enum ListSourceKind
{
    LocalFile,
    HttpsUrl,
}

public sealed record ListSourceConfig
{
    public static readonly TimeSpan MinRefreshInterval = TimeSpan.FromHours(1);
    public static readonly TimeSpan MaxRefreshInterval = TimeSpan.FromDays(7);
    public static readonly TimeSpan DefaultRefreshInterval = TimeSpan.FromHours(24);

    public string Location { get; }
    public ListSourceKind Kind { get; }
    public TimeSpan RefreshInterval { get; }

    public ListSourceConfig(string location, TimeSpan? refreshInterval = null)
    {
        if (string.IsNullOrWhiteSpace(location))
        {
            throw new ArgumentException("List source location must not be empty.", nameof(location));
        }

        string trimmed = location.Trim();
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri) &&
            (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("Remote list sources must use HTTPS.", nameof(location));
            }

            Kind = ListSourceKind.HttpsUrl;
        }
        else
        {
            Kind = ListSourceKind.LocalFile;
        }

        TimeSpan interval = refreshInterval ?? DefaultRefreshInterval;
        if (interval < MinRefreshInterval || interval > MaxRefreshInterval)
        {
            throw new ArgumentOutOfRangeException(
                nameof(refreshInterval),
                $"Refresh interval must be between {MinRefreshInterval.TotalHours} hour and {MaxRefreshInterval.TotalDays} days.");
        }

        Location = trimmed;
        RefreshInterval = interval;
    }
}

/// <summary>
/// SPEC §9: Tracks the single list source, last good copy, refresh scheduling, and quiet warning on load failure.
/// </summary>
public sealed class ListSourceState
{
    public ListSourceConfig? Config { get; private set; }
    public EndpointList ActiveList { get; private set; } = EndpointList.Empty;
    public string? LastGoodRawText { get; private set; }
    public DateTimeOffset? LastLoadedAtUtc { get; private set; }
    public DateTimeOffset? LastAttemptedAtUtc { get; private set; }
    public string? WarningMessage { get; private set; }

    public bool HasLoadedCopy => LastLoadedAtUtc.HasValue;

    public void SetSource(ListSourceConfig? newConfig)
    {
        bool changedLocation = !string.Equals(
            Config?.Location,
            newConfig?.Location,
            StringComparison.Ordinal);

        Config = newConfig;
        if (newConfig is null || changedLocation)
        {
            ActiveList = EndpointList.Empty;
            LastGoodRawText = null;
            LastLoadedAtUtc = null;
            LastAttemptedAtUtc = null;
            WarningMessage = null;
        }
    }

    public void RecordLoadSuccess(string rawText, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(rawText);
        EndpointList parsed = EndpointList.Parse(rawText);
        ActiveList = parsed;
        LastGoodRawText = rawText;
        LastLoadedAtUtc = nowUtc;
        LastAttemptedAtUtc = nowUtc;
        WarningMessage = parsed.SkippedInvalidLineCount > 0
            ? $"Skipped {parsed.SkippedInvalidLineCount} invalid line(s) in endpoint list."
            : null;
    }

    public void RecordLoadFailure(string errorReason, DateTimeOffset nowUtc)
    {
        LastAttemptedAtUtc = nowUtc;
        WarningMessage = string.IsNullOrWhiteSpace(errorReason)
            ? "Endpoint list could not be loaded; keeping the last good copy."
            : errorReason.Trim();
        // ActiveList and LastGoodRawText are preserved untouched (or remain Empty if never loaded).
    }

    public bool IsRefreshDue(DateTimeOffset nowUtc)
    {
        if (Config is null)
        {
            return false;
        }

        if (LastAttemptedAtUtc is not { } lastAttempt)
        {
            return true;
        }

        return nowUtc - lastAttempt >= Config.RefreshInterval;
    }
}
