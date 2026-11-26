using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;

namespace Ambysto.Gate.Core.Trust;

public enum TrustedEntryStatus
{
    Active,
    OffBySwitch,
    NotTrustedByUserChoice,
}

public sealed record TrustedEntry(
    Guid RuleId,
    ProgramIdentity Program,
    IReadOnlySet<TrustSwitch> QualifyingSwitches,
    bool IsSystemService,
    bool DisabledByUser,
    bool UserEnabledException,
    DateTimeOffset CreatedAtUtc)
{
    public TrustedEntryStatus GetStatus(GateSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        if (DisabledByUser)
        {
            return TrustedEntryStatus.NotTrustedByUserChoice;
        }

        if (IsSystemService || UserEnabledException)
        {
            return TrustedEntryStatus.Active;
        }

        foreach (TrustSwitch sw in QualifyingSwitches)
        {
            if (settings.IsSwitchOn(sw))
            {
                return TrustedEntryStatus.Active;
            }
        }

        return TrustedEntryStatus.OffBySwitch;
    }

    public bool IsActive(GateSettings settings) =>
        GetStatus(settings) == TrustedEntryStatus.Active;

    public Rule ToRule(GateSettings settings) =>
        new(
            id: RuleId,
            program: ProgramTarget.ForProgram(Program),
            destination: DestinationPattern.Any,
            port: null,
            protocol: RuleProtocol.Any,
            action: RuleAction.Allow,
            scope: RuleScope.App,
            duration: RuleDuration.Always,
            origin: RuleOrigin.BuiltInTrust,
            enabled: IsActive(settings),
            createdAtUtc: CreatedAtUtc,
            note: null);
}

public sealed record TrustStoreSnapshot(
    IReadOnlyList<TrustedEntry> Entries,
    IReadOnlySet<ProgramIdentity> DoNotTrustMarks);

/// <summary>
/// SPEC §8: Manages built-in trust entries, qualifying switches, "do not trust" marks,
/// user-enabled exceptions, and per-program "Restore built-in trust".
/// </summary>
public sealed class TrustStore
{
    private readonly Dictionary<ProgramIdentity, TrustedEntry> _entries = new();
    private readonly HashSet<ProgramIdentity> _doNotTrustMarks = new();

    public IReadOnlyCollection<TrustedEntry> Entries => _entries.Values;
    public IReadOnlySet<ProgramIdentity> DoNotTrustMarks => _doNotTrustMarks;

    public TrustedEntry? GetEntry(ProgramIdentity program)
    {
        ArgumentNullException.ThrowIfNull(program);
        return _entries.GetValueOrDefault(program);
    }

    public bool HasDoNotTrustMark(ProgramIdentity program)
    {
        ArgumentNullException.ThrowIfNull(program);
        return _doNotTrustMarks.Contains(program);
    }

    /// <summary>
    /// Records or updates the single trusted entry for <paramref name="program"/> with all qualifying switches.
    /// Does nothing if <paramref name="program"/> carries a "do not trust" mark.
    /// </summary>
    public TrustedEntry? RecordTrustedEntry(
        ProgramIdentity program,
        IReadOnlySet<TrustSwitch> qualifyingSwitches,
        bool isSystemService,
        DateTimeOffset nowUtc) =>
        RecordTrustedEntry(program, qualifyingSwitches, isSystemService, nowUtc, out _);

    public TrustedEntry? RecordTrustedEntry(
        ProgramIdentity program,
        IReadOnlySet<TrustSwitch> qualifyingSwitches,
        bool isSystemService,
        DateTimeOffset nowUtc,
        out bool createdNew)
    {
        ArgumentNullException.ThrowIfNull(program);
        ArgumentNullException.ThrowIfNull(qualifyingSwitches);

        createdNew = false;
        if (_doNotTrustMarks.Contains(program))
        {
            return null;
        }

        if (_entries.TryGetValue(program, out TrustedEntry? existing))
        {
            var mergedSwitches = new HashSet<TrustSwitch>(existing.QualifyingSwitches);
            mergedSwitches.UnionWith(qualifyingSwitches);
            TrustedEntry updated = existing with
            {
                QualifyingSwitches = mergedSwitches,
                IsSystemService = existing.IsSystemService || isSystemService,
            };
            _entries[program] = updated;
            return updated;
        }

        var entry = new TrustedEntry(
            RuleId: Guid.NewGuid(),
            Program: program,
            QualifyingSwitches: new HashSet<TrustSwitch>(qualifyingSwitches),
            IsSystemService: isSystemService,
            DisabledByUser: false,
            UserEnabledException: false,
            CreatedAtUtc: nowUtc);
        _entries[program] = entry;
        createdNew = true;
        return entry;
    }

    /// <summary>
    /// Disables the trusted entry for <paramref name="program"/> and records a "do not trust" mark.
    /// </summary>
    public bool DisableEntry(ProgramIdentity program)
    {
        ArgumentNullException.ThrowIfNull(program);
        _doNotTrustMarks.Add(program);

        if (_entries.TryGetValue(program, out TrustedEntry? existing))
        {
            _entries[program] = existing with
            {
                DisabledByUser = true,
                UserEnabledException = false,
            };
            return true;
        }

        return false;
    }

    /// <summary>
    /// Deletes the trusted entry for <paramref name="program"/> and records a "do not trust" mark
    /// so steps 10 and 12 never re-create it unless the user chooses "Restore built-in trust".
    /// </summary>
    public bool DeleteEntry(ProgramIdentity program)
    {
        ArgumentNullException.ThrowIfNull(program);
        _doNotTrustMarks.Add(program);
        return _entries.Remove(program);
    }

    /// <summary>
    /// Re-enables a single entry by hand: clears the "do not trust" mark and marks the entry
    /// as a user-enabled exception that stays active whatever the switches say until the user disables it again.
    /// </summary>
    public bool EnableEntryByHand(ProgramIdentity program)
    {
        ArgumentNullException.ThrowIfNull(program);
        _doNotTrustMarks.Remove(program);

        if (_entries.TryGetValue(program, out TrustedEntry? existing))
        {
            _entries[program] = existing with
            {
                DisabledByUser = false,
                UserEnabledException = true,
            };
            return true;
        }

        return false;
    }

    /// <summary>
    /// SPEC §8 &amp; §15: Removes the "do not trust" mark for <paramref name="program"/>.
    /// If the entry still exists, it is re-enabled and follows its qualifying switches again;
    /// if the entry was deleted, it will be re-created at the program's next connection.
    /// </summary>
    public void RestoreBuiltInTrust(ProgramIdentity program)
    {
        ArgumentNullException.ThrowIfNull(program);
        _doNotTrustMarks.Remove(program);

        if (_entries.TryGetValue(program, out TrustedEntry? existing))
        {
            _entries[program] = existing with
            {
                DisabledByUser = false,
                UserEnabledException = false,
            };
        }
    }

    /// <summary>
    /// Used by Clean up (§15): removes both the trusted entry and any "do not trust" mark for a missing program.
    /// </summary>
    public bool RemoveProgramCompletely(ProgramIdentity program)
    {
        ArgumentNullException.ThrowIfNull(program);
        bool removedEntry = _entries.Remove(program);
        bool removedMark = _doNotTrustMarks.Remove(program);
        return removedEntry || removedMark;
    }

    public IReadOnlyList<Rule> GetActiveTrustedRules(GateSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var list = new List<Rule>();
        foreach (TrustedEntry entry in _entries.Values)
        {
            if (entry.IsActive(settings))
            {
                list.Add(entry.ToRule(settings));
            }
        }

        return list;
    }

    public IReadOnlyList<Rule> GetAllTrustedRules(GateSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return _entries.Values.Select(e => e.ToRule(settings)).ToList();
    }

    public TrustStoreSnapshot CreateSnapshot()
    {
        var entriesCopy = _entries.Values
            .Select(e => e with { QualifyingSwitches = new HashSet<TrustSwitch>(e.QualifyingSwitches) })
            .ToList();
        var marksCopy = new HashSet<ProgramIdentity>(_doNotTrustMarks);
        return new TrustStoreSnapshot(entriesCopy, marksCopy);
    }

    public void RestoreSnapshot(TrustStoreSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        _entries.Clear();
        foreach (TrustedEntry entry in snapshot.Entries)
        {
            _entries[entry.Program] = entry with
            {
                QualifyingSwitches = new HashSet<TrustSwitch>(entry.QualifyingSwitches),
            };
        }

        _doNotTrustMarks.Clear();
        foreach (ProgramIdentity mark in snapshot.DoNotTrustMarks)
        {
            _doNotTrustMarks.Add(mark);
        }
    }
}
