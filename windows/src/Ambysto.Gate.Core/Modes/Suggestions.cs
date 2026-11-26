using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;

namespace Ambysto.Gate.Core.Modes;

public sealed record SuggestionKey(
    ProgramIdentity Program,
    DestinationPattern Destination,
    ushort? Port);

public sealed record SuggestionRecord(
    Guid Id,
    SuggestionKey Key,
    bool IsExcludedTool,
    int ConnectionCount,
    DateTimeOffset FirstSeenAtUtc,
    DateTimeOffset LastSeenAtUtc,
    bool Dismissed = false,
    bool Accepted = false)
{
    public bool IsPending => !Dismissed && !Accepted;

    public Rule ToSuggestedRule() =>
        new(
            id: Id,
            program: ProgramTarget.ForProgram(Key.Program),
            destination: Key.Destination,
            port: Key.Port,
            protocol: RuleProtocol.Any,
            action: RuleAction.Allow,
            scope: RuleScope.App,
            duration: RuleDuration.Always,
            origin: RuleOrigin.SuggestedFromWatch,
            enabled: true,
            createdAtUtc: LastSeenAtUtc,
            note: null);
}

public sealed record SuggestionBookSnapshot(
    IReadOnlyList<SuggestionRecord> AllRecords);

/// <summary>
/// SPEC §4 &amp; §15: Tracks Watch-mode suggestions.
/// - Normal programs: at most one suggestion per program (allow, any destination, always).
/// - Excluded tools (§8): one suggestion per destination+port, exposing at most the 10 most frequent pending destinations;
///   when one is accepted or dismissed, the next most frequent destination takes its place.
/// - Dismissed suggestions never come back for the same program (and destination).
/// </summary>
public sealed class SuggestionBook
{
    public const int MaxExcludedToolPendingSuggestions = 10;

    private readonly Dictionary<SuggestionKey, SuggestionRecord> _records = new();

    public IReadOnlyCollection<SuggestionRecord> AllRecords => _records.Values;

    /// <summary>
    /// Returns all visible pending suggestions (1 per normal program, up to 10 most frequent per excluded tool).
    /// </summary>
    public IReadOnlyList<SuggestionRecord> GetPendingSuggestions()
    {
        var result = new List<SuggestionRecord>();

        foreach (IGrouping<ProgramIdentity, SuggestionRecord> group in _records.Values
                     .Where(r => r.IsPending)
                     .GroupBy(r => r.Key.Program))
        {
            bool anyExcluded = group.Any(r => r.IsExcludedTool);
            if (!anyExcluded)
            {
                SuggestionRecord? top = group
                    .OrderByDescending(r => r.ConnectionCount)
                    .ThenByDescending(r => r.LastSeenAtUtc)
                    .FirstOrDefault();
                if (top is not null)
                {
                    result.Add(top);
                }
            }
            else
            {
                IEnumerable<SuggestionRecord> topTen = group
                    .OrderByDescending(r => r.ConnectionCount)
                    .ThenByDescending(r => r.LastSeenAtUtc)
                    .ThenBy(r => r.Key.Destination.CanonicalString, StringComparer.Ordinal)
                    .ThenBy(r => r.Key.Port ?? 0)
                    .Take(MaxExcludedToolPendingSuggestions);
                result.AddRange(topTen);
            }
        }

        return result
            .OrderBy(r => r.Key.Program)
            .ThenByDescending(r => r.ConnectionCount)
            .ToList();
    }

    public SuggestionRecord? GetById(Guid id) =>
        _records.Values.FirstOrDefault(r => r.Id == id);

    public SuggestionRecord? GetByKey(SuggestionKey key) =>
        _records.GetValueOrDefault(key);

    public void RecordWatchConnection(
        ProgramIdentity program,
        bool isExcludedTool,
        string? providedName,
        IpAddressValue remoteIp,
        ushort remotePort,
        bool programAlreadyHasRuleOrTrustedEntry,
        bool programHasDoNotTrustMark,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        ArgumentNullException.ThrowIfNull(remoteIp);

        if (programHasDoNotTrustMark)
        {
            return;
        }

        DestinationPattern destination;
        ushort? port;
        if (isExcludedTool)
        {
            if (!string.IsNullOrWhiteSpace(providedName) &&
                HostNameValue.TryParse(providedName, out HostNameValue host))
            {
                destination = DestinationPattern.ExactName(host);
            }
            else
            {
                destination = DestinationPattern.SingleIp(remoteIp);
            }

            port = remotePort;
        }
        else
        {
            destination = DestinationPattern.Any;
            port = null;
        }

        var key = new SuggestionKey(program, destination, port);
        if (_records.TryGetValue(key, out SuggestionRecord? existing))
        {
            if (existing.Dismissed || existing.Accepted)
            {
                return;
            }

            _records[key] = existing with
            {
                ConnectionCount = existing.ConnectionCount + 1,
                LastSeenAtUtc = nowUtc,
            };
            return;
        }

        if (programAlreadyHasRuleOrTrustedEntry)
        {
            return;
        }

        var created = new SuggestionRecord(
            Id: Guid.NewGuid(),
            Key: key,
            IsExcludedTool: isExcludedTool,
            ConnectionCount: 1,
            FirstSeenAtUtc: nowUtc,
            LastSeenAtUtc: nowUtc);
        _records[key] = created;
    }

    public SuggestionRecord? MarkAccepted(Guid id)
    {
        SuggestionRecord? rec = GetById(id);
        if (rec is null || !rec.IsPending)
        {
            return null;
        }

        SuggestionRecord updated = rec with { Accepted = true };
        _records[rec.Key] = updated;
        return updated;
    }

    public SuggestionRecord? MarkDismissed(Guid id)
    {
        SuggestionRecord? rec = GetById(id);
        if (rec is null || !rec.IsPending)
        {
            return null;
        }

        SuggestionRecord updated = rec with { Dismissed = true };
        _records[rec.Key] = updated;
        return updated;
    }

    public void RestoreRecord(SuggestionRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        _records[record.Key] = record;
    }

    public bool RemoveProgram(ProgramIdentity program)
    {
        ArgumentNullException.ThrowIfNull(program);
        List<SuggestionKey> keys = _records.Keys.Where(k => k.Program == program).ToList();
        foreach (SuggestionKey key in keys)
        {
            _records.Remove(key);
        }

        return keys.Count > 0;
    }

    public SuggestionBookSnapshot CreateSnapshot() =>
        new(_records.Values.ToList());

    public void RestoreSnapshot(SuggestionBookSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        _records.Clear();
        foreach (SuggestionRecord rec in snapshot.AllRecords)
        {
            _records[rec.Key] = rec;
        }
    }
}
