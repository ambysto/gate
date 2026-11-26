using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Lists;
using Ambysto.Gate.Core.Modes;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Trust;

namespace Ambysto.Gate.Core.Store;

public enum ChangeKind
{
    AddRule,
    EditRule,
    EnableRule,
    DisableRule,
    DeleteRule,
    MakeMyOwnRule,
    DisableTrustedEntry,
    DeleteTrustedEntry,
    EnableTrustedEntry,
    RestoreBuiltInTrust,
    AcceptSuggestion,
    AcceptAllSuggestions,
    DismissSuggestion,
    ChangeMode,
    ConfirmLockdown,
    LeaveWatch,
    ChangeSettings,
    ChangeListSource,
    ImportRules,
    CleanUpMissingPrograms,
    Undo,
    Restore,
}

public sealed record ModeScheduleState(
    GateMode Mode,
    GateMode ModeBeforeLockdown,
    DateTimeOffset? SetupCompletedAtUtc,
    DateTimeOffset? WatchEndsAtUtc,
    int KeepWatchingCount,
    bool EndOfWatchWindowOpen,
    bool EndOfWatchMissedMark);

public enum ChangeItemKind
{
    Rule,
    TrustedEntry,
    Suggestion,
    ModeSchedule,
    Settings,
    ListSource,
    ProgramCleanup,
}

public sealed record TrustedProgramUserState(
    ProgramIdentity Program,
    bool HasDoNotTrustMark,
    TrustedEntry? Entry);

public sealed record ProgramCleanupState(
    ProgramIdentity Program,
    IReadOnlyList<string> RememberedLocations,
    bool WasSignatureInactive,
    TrustedProgramUserState TrustState,
    IReadOnlyList<SuggestionRecord> Suggestions);

public sealed record ChangeItem(
    ChangeItemKind Kind,
    Rule? RuleBefore = null,
    Rule? RuleAfter = null,
    TrustedProgramUserState? TrustBefore = null,
    TrustedProgramUserState? TrustAfter = null,
    SuggestionRecord? SuggestionBefore = null,
    SuggestionRecord? SuggestionAfter = null,
    ModeScheduleState? ModeBefore = null,
    ModeScheduleState? ModeAfter = null,
    GateSettings? SettingsBefore = null,
    GateSettings? SettingsAfter = null,
    bool IsBlockList = false,
    ListSourceConfig? ListSourceBefore = null,
    ListSourceConfig? ListSourceAfter = null,
    ProgramCleanupState? CleanupBefore = null,
    ProgramCleanupState? CleanupAfter = null)
{
    public static ChangeItem ForRule(Rule? before, Rule? after) =>
        new(ChangeItemKind.Rule, RuleBefore: before, RuleAfter: after);

    public static ChangeItem ForTrust(TrustedProgramUserState before, TrustedProgramUserState after) =>
        new(ChangeItemKind.TrustedEntry, TrustBefore: before, TrustAfter: after);

    public static ChangeItem ForSuggestion(SuggestionRecord before, SuggestionRecord after) =>
        new(ChangeItemKind.Suggestion, SuggestionBefore: before, SuggestionAfter: after);

    public static ChangeItem ForMode(ModeScheduleState before, ModeScheduleState after) =>
        new(ChangeItemKind.ModeSchedule, ModeBefore: before, ModeAfter: after);

    public static ChangeItem ForSettings(GateSettings before, GateSettings after) =>
        new(ChangeItemKind.Settings, SettingsBefore: before, SettingsAfter: after);

    public static ChangeItem ForListSource(bool isBlockList, ListSourceConfig? before, ListSourceConfig? after) =>
        new(ChangeItemKind.ListSource, IsBlockList: isBlockList, ListSourceBefore: before, ListSourceAfter: after);

    public static ChangeItem ForProgramCleanup(ProgramCleanupState before, ProgramCleanupState after) =>
        new(ChangeItemKind.ProgramCleanup, CleanupBefore: before, CleanupAfter: after);

    public ChangeItem CreateInverse() => Kind switch
    {
        ChangeItemKind.Rule => ForRule(RuleAfter, RuleBefore),
        ChangeItemKind.TrustedEntry => ForTrust(TrustAfter!, TrustBefore!),
        ChangeItemKind.Suggestion => ForSuggestion(SuggestionAfter!, SuggestionBefore!),
        ChangeItemKind.ModeSchedule => ForMode(ModeAfter!, ModeBefore!),
        ChangeItemKind.Settings => ForSettings(SettingsAfter!, SettingsBefore!),
        ChangeItemKind.ListSource => ForListSource(IsBlockList, ListSourceAfter, ListSourceBefore),
        ChangeItemKind.ProgramCleanup => ForProgramCleanup(CleanupAfter!, CleanupBefore!),
        _ => this,
    };
}

public sealed record JournalEntry(
    Guid Id,
    DateTimeOffset TimestampUtc,
    ChangeKind Kind,
    string Summary,
    IReadOnlyList<ChangeItem> Items,
    bool IsUndoEntry = false,
    bool IsUndone = false,
    Guid? ReversedEntryId = null);

public sealed record RestorePreview(
    Guid TargetEntryId,
    bool BeforeTargetEntry,
    string Summary,
    int RulesToAdd,
    int RulesToUpdate,
    int RulesToRemove,
    GateMode? NewMode,
    bool SettingsWillChange,
    IReadOnlyList<ChangeItem> PlannedItems);

/// <summary>
/// SPEC §7.5, §15 &amp; Rulings 5 &amp; 6:
/// 90-day user change journal supporting stack-based Undo and Restore to any recorded point.
/// </summary>
public sealed class Journal
{
    public static readonly TimeSpan RetentionPeriod = TimeSpan.FromDays(90);

    private readonly List<JournalEntry> _entries = new();
    private bool _freeLastChangeAlreadyUndone;

    public IReadOnlyList<JournalEntry> AllEntries => _entries;

    /// <summary>
    /// SPEC §7.5 &amp; §15: Pro shows all entries up to 90 days; Free keeps the full journal hidden
    /// until it ages out and exposes only the last change for Undo.
    /// </summary>
    public IReadOnlyList<JournalEntry> GetVisibleEntries(GateEdition edition, DateTimeOffset nowUtc)
    {
        PruneExpired(nowUtc);
        if (edition == GateEdition.Pro)
        {
            return _entries.ToList();
        }

        return _entries.Count == 0
            ? Array.Empty<JournalEntry>()
            : [_entries[^1]];
    }

    public bool CanUndo(GateEdition edition)
    {
        if (edition == GateEdition.Free && _freeLastChangeAlreadyUndone)
        {
            return false;
        }

        return _entries.Any(e => !e.IsUndoEntry && !e.IsUndone);
    }

    public JournalEntry RecordChange(
        ChangeKind kind,
        string summary,
        IReadOnlyList<ChangeItem> items,
        DateTimeOffset nowUtc,
        bool isUndoEntry = false,
        Guid? reversedEntryId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(summary);
        ArgumentNullException.ThrowIfNull(items);

        PruneExpired(nowUtc);

        var entry = new JournalEntry(
            Id: Guid.NewGuid(),
            TimestampUtc: nowUtc,
            Kind: kind,
            Summary: summary,
            Items: items,
            IsUndoEntry: isUndoEntry,
            IsUndone: false,
            ReversedEntryId: reversedEntryId);

        _entries.Add(entry);
        if (!isUndoEntry)
        {
            _freeLastChangeAlreadyUndone = false;
        }
        else
        {
            _freeLastChangeAlreadyUndone = true;
        }

        return entry;
    }

    /// <summary>
    /// Returns the most recent un-undone non-Undo entry from the stack, or null if none remain.
    /// </summary>
    public JournalEntry? PeekNextUndoCandidate()
    {
        for (int i = _entries.Count - 1; i >= 0; i--)
        {
            JournalEntry entry = _entries[i];
            if (!entry.IsUndoEntry && !entry.IsUndone)
            {
                return entry;
            }
        }

        return null;
    }

    public void MarkEntryUndone(Guid id)
    {
        for (int i = 0; i < _entries.Count; i++)
        {
            if (_entries[i].Id == id)
            {
                _entries[i] = _entries[i] with { IsUndone = true };
                return;
            }
        }
    }

    public int FindEntryIndex(Guid id)
    {
        for (int i = 0; i < _entries.Count; i++)
        {
            if (_entries[i].Id == id)
            {
                return i;
            }
        }

        return -1;
    }

    public void PruneExpired(DateTimeOffset nowUtc)
    {
        DateTimeOffset cutoff = nowUtc - RetentionPeriod;
        _entries.RemoveAll(e => e.TimestampUtc < cutoff);
    }

    public void LoadEntries(IEnumerable<JournalEntry> entries, bool freeLastChangeAlreadyUndone = false)
    {
        ArgumentNullException.ThrowIfNull(entries);
        _entries.Clear();
        _entries.AddRange(entries);
        _freeLastChangeAlreadyUndone = freeLastChangeAlreadyUndone;
    }

    public bool FreeLastChangeAlreadyUndone => _freeLastChangeAlreadyUndone;
}
