using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Modes;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Trust;

namespace Ambysto.Gate.Core.Filter;

public enum ActivityVerdict
{
    Allowed,
    Blocked,
    TimedOutAllowed,
    TimedOutBlocked,
    AllowedWhileNobodyCouldBeAsked,
    GatePaused,
    AppGaveUp,
}

public enum TopTalkersWindow
{
    LastHour,
    Last24Hours,
    Last7Days,
}

public enum TopTalkersRankBy
{
    Bytes,
    Destinations,
    Connections,
}

public sealed record ActivityRawEvent(
    Guid ConnectionId,
    DateTimeOffset TimestampUtc,
    ProgramIdentity Program,
    string ExecutableName,
    string ProgramPath,
    ProcessAccountKind AccountKind,
    bool IsSystemService,
    bool IsKernel,
    bool IsGateItself,
    string? ProvidedName,
    IpAddressValue RemoteIp,
    string DisplayDestination,
    ushort RemotePort,
    RuleProtocol Protocol,
    ActivityVerdict Verdict,
    DecisionStep DecisionStep,
    long BytesIn,
    long BytesOut,
    bool IsLive = false)
{
    public long TotalBytes => BytesIn + BytesOut;

    /// <summary>
    /// SPEC §15 line 244: Activity rows for other accounts, "macOS kernel" and Gate itself have no "create rule" actions.
    /// </summary>
    public bool CanCreateRule =>
        !IsKernel &&
        !IsGateItself &&
        AccountKind != ProcessAccountKind.OtherHuman;

    public int EstimatedByteFootprint =>
        256 +
        (ExecutableName.Length * 2) +
        (ProgramPath.Length * 2) +
        ((ProvidedName?.Length ?? 0) * 2) +
        (DisplayDestination.Length * 2);
}

public sealed record ActivityHistoryKey(
    DateOnly DayUtc,
    ProgramIdentity Program,
    string DestinationKey,
    ProcessAccountKind AccountKind,
    bool IsKernel,
    bool IsGateItself);

public sealed record ActivityHistoryRow(
    ActivityHistoryKey Key,
    string ExecutableName,
    string ProgramPath,
    bool IsSystemService,
    string? ProvidedName,
    IpAddressValue RemoteIp,
    string DisplayDestination,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc,
    int ConnectionCount,
    int AllowedCount,
    int BlockedCount,
    int TimedOutAllowedCount,
    int TimedOutBlockedCount,
    int AllowedWhileNobodyAskedCount,
    int GatePausedCount,
    int AppGaveUpCount,
    long BytesIn,
    long BytesOut)
{
    public long TotalBytes => BytesIn + BytesOut;

    public bool CanCreateRule =>
        !Key.IsKernel &&
        !Key.IsGateItself &&
        Key.AccountKind != ProcessAccountKind.OtherHuman;

    public string AccountLabel => Key.IsKernel
        ? "macOS kernel"
        : Key.IsGateItself
            ? "Gate"
            : Key.AccountKind == ProcessAccountKind.OtherHuman
                ? "other account"
                : ExecutableName;

    public int EstimatedByteFootprint =>
        256 +
        (ExecutableName.Length * 2) +
        (ProgramPath.Length * 2) +
        ((ProvidedName?.Length ?? 0) * 2) +
        (DisplayDestination.Length * 2);

    /// <summary>
    /// SPEC §10 &amp; §15 line 249:
    /// Creates a rule from this Activity row ("Block this destination for this app" or "Always allow this app").
    /// Uses the provided name if there was one (else the IP), any port, any protocol, always.
    /// </summary>
    public Rule CreateRuleFromRow(bool blockThisDestination, DateTimeOffset nowUtc)
    {
        if (!CanCreateRule)
        {
            throw new InvalidOperationException("Rules cannot be created for kernel, Gate itself, or other accounts' Activity rows.");
        }

        DestinationPattern destination;
        RuleAction action;
        if (blockThisDestination)
        {
            action = RuleAction.Block;
            if (!string.IsNullOrWhiteSpace(ProvidedName) &&
                HostNameValue.TryParse(ProvidedName, out HostNameValue host))
            {
                destination = DestinationPattern.ExactName(host);
            }
            else
            {
                destination = DestinationPattern.SingleIp(RemoteIp);
            }
        }
        else
        {
            action = RuleAction.Allow;
            destination = DestinationPattern.Any;
        }

        return new Rule(
            id: Guid.NewGuid(),
            program: ProgramTarget.ForProgram(Key.Program),
            destination: destination,
            port: null,
            protocol: RuleProtocol.Any,
            action: action,
            scope: RuleScope.App,
            duration: RuleDuration.Always,
            origin: RuleOrigin.User,
            enabled: true,
            createdAtUtc: nowUtc,
            note: null);
    }
}

public sealed record TopTalkerEntry(
    ProgramIdentity Program,
    string ExecutableName,
    long TotalBytes,
    int DestinationCount,
    int ConnectionCount);

/// <summary>
/// SPEC §10, §13 &amp; §15:
/// Stores live connections, 24 h raw events, 30-day daily history aggregates (24 h visible in Free),
/// 500 MB size cap (oldest evicted first), and Pro Top Talkers.
/// </summary>
public sealed class ActivityStore
{
    public const long DefaultMaxStoreBytes = 500L * 1024L * 1024L;
    public static readonly TimeSpan RawEventRetention = TimeSpan.FromHours(24);
    public static readonly TimeSpan ProHistoryRetention = TimeSpan.FromDays(30);
    public static readonly TimeSpan FreeVisibleWindow = TimeSpan.FromHours(24);

    private readonly List<ActivityRawEvent> _rawEvents = new();
    private readonly Dictionary<Guid, ActivityRawEvent> _liveConnections = new();
    private readonly Dictionary<ActivityHistoryKey, ActivityHistoryRow> _dailyAggregates = new();

    public long MaxStoreBytes { get; set; } = DefaultMaxStoreBytes;
    public bool BytesCountingEnabled { get; set; } = true;

    public IReadOnlyList<ActivityRawEvent> AllRawEvents => _rawEvents;
    public IReadOnlyCollection<ActivityHistoryRow> AllDailyAggregates => _dailyAggregates.Values;

    public long EstimatedTotalBytes =>
        _rawEvents.Sum(e => (long)e.EstimatedByteFootprint) +
        _dailyAggregates.Values.Sum(r => (long)r.EstimatedByteFootprint);

    public static ActivityVerdict MapVerdict(DecisionResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        if (result.Step == DecisionStep.Step1PausedOrSetupIncomplete &&
            string.Equals(result.ActivityLabel, "Gate paused", StringComparison.Ordinal))
        {
            return ActivityVerdict.GatePaused;
        }

        if (result.Step == DecisionStep.Step14AllowedWhileNobodyCouldBeAsked)
        {
            return ActivityVerdict.AllowedWhileNobodyCouldBeAsked;
        }

        if (result.Verdict == DecisionVerdict.TimedOut || result.Step == DecisionStep.Step15QuietPeriodTimedOut)
        {
            return result.AppliedAction == RuleAction.Block
                ? ActivityVerdict.TimedOutBlocked
                : ActivityVerdict.TimedOutAllowed;
        }

        return result.Verdict == DecisionVerdict.Block || result.AppliedAction == RuleAction.Block
            ? ActivityVerdict.Blocked
            : ActivityVerdict.Allowed;
    }

    public ActivityRawEvent RecordConnection(
        ConnectionAttempt connection,
        DecisionResult decision,
        string? displayDestination,
        long bytesIn,
        long bytesOut,
        DateTimeOffset nowUtc,
        bool isLive = false)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(decision);

        ActivityVerdict verdict = MapVerdict(decision);
        return RecordEvent(
            connectionId: connection.Id,
            process: decision.AttributedProcess,
            providedName: connection.ProvidedName,
            remoteIp: connection.RemoteIp,
            displayDestination: displayDestination,
            remotePort: connection.RemotePort,
            protocol: connection.Protocol,
            verdict: verdict,
            step: decision.Step,
            bytesIn: bytesIn,
            bytesOut: bytesOut,
            nowUtc: nowUtc,
            isLive: isLive);
    }

    public ActivityRawEvent RecordAppGaveUp(
        ConnectionAttempt connection,
        string? displayDestination,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ProcessSnapshot proc = connection.OwningService ?? connection.Process;
        return RecordEvent(
            connectionId: connection.Id,
            process: proc,
            providedName: connection.ProvidedName,
            remoteIp: connection.RemoteIp,
            displayDestination: displayDestination,
            remotePort: connection.RemotePort,
            protocol: connection.Protocol,
            verdict: ActivityVerdict.AppGaveUp,
            step: DecisionStep.Step16Ask,
            bytesIn: 0,
            bytesOut: 0,
            nowUtc: nowUtc,
            isLive: false);
    }

    public ActivityRawEvent RecordEvent(
        Guid connectionId,
        ProcessSnapshot process,
        string? providedName,
        IpAddressValue remoteIp,
        string? displayDestination,
        ushort remotePort,
        RuleProtocol protocol,
        ActivityVerdict verdict,
        DecisionStep step,
        long bytesIn,
        long bytesOut,
        DateTimeOffset nowUtc,
        bool isLive = false)
    {
        ArgumentNullException.ThrowIfNull(process);
        ArgumentNullException.ThrowIfNull(remoteIp);

        long inBytes = BytesCountingEnabled ? Math.Max(0, bytesIn) : 0;
        long outBytes = BytesCountingEnabled ? Math.Max(0, bytesOut) : 0;

        string? normalizedProvided = null;
        if (!string.IsNullOrWhiteSpace(providedName) &&
            HostNameValue.TryParse(providedName, out HostNameValue parsedHost))
        {
            normalizedProvided = parsedHost.Normalized;
        }

        string effectiveDisplay = !string.IsNullOrWhiteSpace(displayDestination)
            ? displayDestination.Trim()
            : normalizedProvided ?? remoteIp.CanonicalString;

        bool isSysService = BuiltInTrust.IsSystemService(process);

        var raw = new ActivityRawEvent(
            ConnectionId: connectionId == Guid.Empty ? Guid.NewGuid() : connectionId,
            TimestampUtc: nowUtc,
            Program: process.Identity,
            ExecutableName: process.ExecutableName,
            ProgramPath: process.Path,
            AccountKind: process.AccountKind,
            IsSystemService: isSysService,
            IsKernel: process.IsKernel,
            IsGateItself: process.IsGateItself,
            ProvidedName: normalizedProvided,
            RemoteIp: remoteIp,
            DisplayDestination: effectiveDisplay,
            RemotePort: remotePort,
            Protocol: protocol,
            Verdict: verdict,
            DecisionStep: step,
            BytesIn: inBytes,
            BytesOut: outBytes,
            IsLive: isLive);

        _rawEvents.Add(raw);
        if (isLive)
        {
            _liveConnections[raw.ConnectionId] = raw;
        }
        else
        {
            _liveConnections.Remove(raw.ConnectionId);
        }

        UpsertDailyAggregate(raw);
        PruneExpired(nowUtc);
        EnforceSizeCap(MaxStoreBytes);

        return raw;
    }

    public void UpdateLiveBytes(Guid connectionId, long additionalBytesIn, long additionalBytesOut, DateTimeOffset nowUtc)
    {
        if (!BytesCountingEnabled)
        {
            return;
        }

        long addIn = Math.Max(0, additionalBytesIn);
        long addOut = Math.Max(0, additionalBytesOut);
        if (addIn == 0 && addOut == 0)
        {
            return;
        }

        int rawIdx = _rawEvents.FindIndex(e => e.ConnectionId == connectionId);
        if (rawIdx >= 0)
        {
            ActivityRawEvent existing = _rawEvents[rawIdx];
            ActivityRawEvent updated = existing with
            {
                BytesIn = existing.BytesIn + addIn,
                BytesOut = existing.BytesOut + addOut,
            };
            _rawEvents[rawIdx] = updated;
            if (_liveConnections.ContainsKey(connectionId))
            {
                _liveConnections[connectionId] = updated;
            }

            string destKey = existing.ProvidedName ?? existing.RemoteIp.CanonicalString;
            var histKey = new ActivityHistoryKey(
                DateOnly.FromDateTime(existing.TimestampUtc.UtcDateTime),
                existing.Program,
                destKey,
                existing.AccountKind,
                existing.IsKernel,
                existing.IsGateItself);

            if (_dailyAggregates.TryGetValue(histKey, out ActivityHistoryRow? row))
            {
                _dailyAggregates[histKey] = row with
                {
                    BytesIn = row.BytesIn + addIn,
                    BytesOut = row.BytesOut + addOut,
                    LastSeenUtc = nowUtc > row.LastSeenUtc ? nowUtc : row.LastSeenUtc,
                };
            }
        }
    }

    public void EndLiveConnection(Guid connectionId)
    {
        _liveConnections.Remove(connectionId);
        int idx = _rawEvents.FindIndex(e => e.ConnectionId == connectionId);
        if (idx >= 0)
        {
            _rawEvents[idx] = _rawEvents[idx] with { IsLive = false };
        }
    }

    public IReadOnlyList<ActivityRawEvent> GetLiveConnections() =>
        _liveConnections.Values
            .OrderByDescending(e => e.TimestampUtc)
            .ToList();

    public IReadOnlyList<ActivityRawEvent> GetRawEvents(DateTimeOffset nowUtc)
    {
        PruneExpired(nowUtc);
        return _rawEvents
            .OrderByDescending(e => e.TimestampUtc)
            .ToList();
    }

    /// <summary>
    /// SPEC §10 &amp; §13: Returns visible history rows for the current edition
    /// (Free: 24 hours; Pro: up to 30 days). History beyond 24 h is kept in storage
    /// during Free mode so upgrading or switching back to Pro preserves it.
    /// </summary>
    public IReadOnlyList<ActivityHistoryRow> GetHistoryRows(GateEdition edition, DateTimeOffset nowUtc)
    {
        PruneExpired(nowUtc);

        DateTimeOffset cutoff = edition == GateEdition.Pro
            ? nowUtc - ProHistoryRetention
            : nowUtc - FreeVisibleWindow;

        return _dailyAggregates.Values
            .Where(r => r.LastSeenUtc >= cutoff)
            .OrderByDescending(r => r.LastSeenUtc)
            .ToList();
    }

    public IReadOnlyList<ObservedActivityProgram> GetObservedProgramsForLockdown(
        GateEdition edition,
        DateTimeOffset nowUtc)
    {
        IReadOnlyList<ActivityHistoryRow> rows = GetHistoryRows(edition, nowUtc);
        return rows
            .GroupBy(r => r.Key.Program)
            .Select(g =>
            {
                ActivityHistoryRow latest = g.OrderByDescending(r => r.LastSeenUtc).First();
                return new ObservedActivityProgram(
                    Program: latest.Key.Program,
                    ExecutableName: latest.ExecutableName,
                    Path: latest.ProgramPath,
                    LastSeenAtUtc: latest.LastSeenUtc,
                    AccountKind: latest.Key.AccountKind,
                    IsSystemService: latest.IsSystemService,
                    IsKernel: latest.Key.IsKernel,
                    IsGateItself: latest.Key.IsGateItself);
            })
            .ToList();
    }

    /// <summary>
    /// SPEC §10, §13 &amp; §15: Top Talkers (Pro only; empty in Free).
    /// Ranks apps over 1 h / 24 h / 7 d by bytes, destination count, or connection count.
    /// When bytes counting is disabled (§15 line 223), ranking by Bytes falls back to ConnectionCount.
    /// </summary>
    public IReadOnlyList<TopTalkerEntry> GetTopTalkers(
        GateEdition edition,
        TopTalkersWindow window,
        TopTalkersRankBy rankBy,
        DateTimeOffset nowUtc)
    {
        if (edition == GateEdition.Free)
        {
            return Array.Empty<TopTalkerEntry>();
        }

        PruneExpired(nowUtc);

        TimeSpan span = window switch
        {
            TopTalkersWindow.LastHour => TimeSpan.FromHours(1),
            TopTalkersWindow.Last24Hours => TimeSpan.FromHours(24),
            TopTalkersWindow.Last7Days => TimeSpan.FromDays(7),
            _ => TimeSpan.FromHours(24),
        };
        DateTimeOffset cutoff = nowUtc - span;

        List<TopTalkerEntry> entries;
        if (window is TopTalkersWindow.LastHour or TopTalkersWindow.Last24Hours)
        {
            entries = _rawEvents
                .Where(e => e.TimestampUtc >= cutoff)
                .GroupBy(e => e.Program)
                .Select(g =>
                {
                    ActivityRawEvent first = g.First();
                    long bytes = BytesCountingEnabled ? g.Sum(x => x.TotalBytes) : 0;
                    int dests = g.Select(x => x.ProvidedName ?? x.RemoteIp.CanonicalString)
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .Count();
                    return new TopTalkerEntry(
                        Program: g.Key,
                        ExecutableName: first.ExecutableName,
                        TotalBytes: bytes,
                        DestinationCount: dests,
                        ConnectionCount: g.Count());
                })
                .ToList();
        }
        else
        {
            entries = _dailyAggregates.Values
                .Where(r => r.LastSeenUtc >= cutoff)
                .GroupBy(r => r.Key.Program)
                .Select(g =>
                {
                    ActivityHistoryRow first = g.First();
                    long bytes = BytesCountingEnabled ? g.Sum(x => x.TotalBytes) : 0;
                    int dests = g.Select(x => x.Key.DestinationKey)
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .Count();
                    int conns = g.Sum(x => x.ConnectionCount);
                    return new TopTalkerEntry(
                        Program: g.Key,
                        ExecutableName: first.ExecutableName,
                        TotalBytes: bytes,
                        DestinationCount: dests,
                        ConnectionCount: conns);
                })
                .ToList();
        }

        TopTalkersRankBy effectiveRank = (!BytesCountingEnabled && rankBy == TopTalkersRankBy.Bytes)
            ? TopTalkersRankBy.Connections
            : rankBy;

        return effectiveRank switch
        {
            TopTalkersRankBy.Bytes => entries
                .OrderByDescending(e => e.TotalBytes)
                .ThenByDescending(e => e.ConnectionCount)
                .ThenBy(e => e.ExecutableName, StringComparer.OrdinalIgnoreCase)
                .ToList(),
            TopTalkersRankBy.Destinations => entries
                .OrderByDescending(e => e.DestinationCount)
                .ThenByDescending(e => e.ConnectionCount)
                .ThenBy(e => e.ExecutableName, StringComparer.OrdinalIgnoreCase)
                .ToList(),
            _ => entries
                .OrderByDescending(e => e.ConnectionCount)
                .ThenByDescending(e => e.DestinationCount)
                .ThenBy(e => e.ExecutableName, StringComparer.OrdinalIgnoreCase)
                .ToList(),
        };
    }

    public void PruneExpired(DateTimeOffset nowUtc)
    {
        DateTimeOffset rawCutoff = nowUtc - RawEventRetention;
        _rawEvents.RemoveAll(e => e.TimestampUtc < rawCutoff && !e.IsLive);

        DateTimeOffset histCutoff = nowUtc - ProHistoryRetention;
        var expiredKeys = _dailyAggregates
            .Where(kv => kv.Value.LastSeenUtc < histCutoff)
            .Select(kv => kv.Key)
            .ToList();

        foreach (ActivityHistoryKey key in expiredKeys)
        {
            _dailyAggregates.Remove(key);
        }
    }

    /// <summary>
    /// SPEC §10: Capped at 500 MB (or configured cap); oldest data removed first.
    /// </summary>
    public int EnforceSizeCap(long maxBytes)
    {
        if (maxBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxBytes));
        }

        int evicted = 0;
        while (EstimatedTotalBytes > maxBytes)
        {
            DateTimeOffset oldestRaw = _rawEvents.Count > 0
                ? _rawEvents.Min(e => e.TimestampUtc)
                : DateTimeOffset.MaxValue;

            DateTimeOffset oldestAgg = _dailyAggregates.Count > 0
                ? _dailyAggregates.Values.Min(r => r.LastSeenUtc)
                : DateTimeOffset.MaxValue;

            if (oldestRaw == DateTimeOffset.MaxValue && oldestAgg == DateTimeOffset.MaxValue)
            {
                break;
            }

            if (oldestRaw <= oldestAgg && _rawEvents.Count > 0)
            {
                int idx = _rawEvents.FindIndex(e => e.TimestampUtc == oldestRaw);
                if (idx >= 0)
                {
                    _liveConnections.Remove(_rawEvents[idx].ConnectionId);
                    _rawEvents.RemoveAt(idx);
                    evicted++;
                    continue;
                }
            }

            if (_dailyAggregates.Count > 0)
            {
                ActivityHistoryKey oldestKey = _dailyAggregates
                    .OrderBy(kv => kv.Value.LastSeenUtc)
                    .First()
                    .Key;
                _dailyAggregates.Remove(oldestKey);
                evicted++;
            }
            else
            {
                break;
            }
        }

        return evicted;
    }

    private void UpsertDailyAggregate(ActivityRawEvent raw)
    {
        DateOnly day = DateOnly.FromDateTime(raw.TimestampUtc.UtcDateTime);
        string destKey = raw.ProvidedName ?? raw.RemoteIp.CanonicalString;
        var key = new ActivityHistoryKey(
            DayUtc: day,
            Program: raw.Program,
            DestinationKey: destKey,
            AccountKind: raw.AccountKind,
            IsKernel: raw.IsKernel,
            IsGateItself: raw.IsGateItself);

        int allowed = raw.Verdict == ActivityVerdict.Allowed ? 1 : 0;
        int blocked = raw.Verdict == ActivityVerdict.Blocked ? 1 : 0;
        int timedOutAllow = raw.Verdict == ActivityVerdict.TimedOutAllowed ? 1 : 0;
        int timedOutBlock = raw.Verdict == ActivityVerdict.TimedOutBlocked ? 1 : 0;
        int nobodyAsked = raw.Verdict == ActivityVerdict.AllowedWhileNobodyCouldBeAsked ? 1 : 0;
        int paused = raw.Verdict == ActivityVerdict.GatePaused ? 1 : 0;
        int gaveUp = raw.Verdict == ActivityVerdict.AppGaveUp ? 1 : 0;

        if (_dailyAggregates.TryGetValue(key, out ActivityHistoryRow? existing))
        {
            _dailyAggregates[key] = existing with
            {
                DisplayDestination = raw.DisplayDestination,
                LastSeenUtc = raw.TimestampUtc > existing.LastSeenUtc ? raw.TimestampUtc : existing.LastSeenUtc,
                ConnectionCount = existing.ConnectionCount + 1,
                AllowedCount = existing.AllowedCount + allowed,
                BlockedCount = existing.BlockedCount + blocked,
                TimedOutAllowedCount = existing.TimedOutAllowedCount + timedOutAllow,
                TimedOutBlockedCount = existing.TimedOutBlockedCount + timedOutBlock,
                AllowedWhileNobodyAskedCount = existing.AllowedWhileNobodyAskedCount + nobodyAsked,
                GatePausedCount = existing.GatePausedCount + paused,
                AppGaveUpCount = existing.AppGaveUpCount + gaveUp,
                BytesIn = existing.BytesIn + raw.BytesIn,
                BytesOut = existing.BytesOut + raw.BytesOut,
            };
        }
        else
        {
            _dailyAggregates[key] = new ActivityHistoryRow(
                Key: key,
                ExecutableName: raw.ExecutableName,
                ProgramPath: raw.ProgramPath,
                IsSystemService: raw.IsSystemService,
                ProvidedName: raw.ProvidedName,
                RemoteIp: raw.RemoteIp,
                DisplayDestination: raw.DisplayDestination,
                FirstSeenUtc: raw.TimestampUtc,
                LastSeenUtc: raw.TimestampUtc,
                ConnectionCount: 1,
                AllowedCount: allowed,
                BlockedCount: blocked,
                TimedOutAllowedCount: timedOutAllow,
                TimedOutBlockedCount: timedOutBlock,
                AllowedWhileNobodyAskedCount: nobodyAsked,
                GatePausedCount: paused,
                AppGaveUpCount: gaveUp,
                BytesIn: raw.BytesIn,
                BytesOut: raw.BytesOut);
        }
    }
}
