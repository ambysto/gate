using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Lists;
using Ambysto.Gate.Core.Modes;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Trust;

namespace Ambysto.Gate.Core.Store;

public enum EndOfWatchChoice
{
    ReviewSuggestionsAndSwitchToAsk,
    SwitchToAskNow,
    KeepWatching,
}

public sealed record CleanUpPreview(
    IReadOnlyList<Rule> RulesToRemove,
    IReadOnlyList<ProgramIdentity> MissingPrograms);

/// <summary>
/// Single mutation choke-point for all user-changed configuration (rules, trusted entries,
/// suggestions, modes, Lockdown, settings, lists, import/export, cleanup, Undo, and Restore).
/// </summary>
public sealed class RuleStore
{
    public const int MaxKeepWatchingExtensions = 3;

    private readonly HashSet<(int ProcessId, long StartTimeTicks)> _endedProcesses = new();

    public RuleSet Rules { get; } = new();
    public TrustStore Trust { get; } = new();
    public SuggestionBook Suggestions { get; } = new();
    public ProgramRegistry Programs { get; } = new();
    public Journal Journal { get; } = new();
    public ListSourceState BlockListSource { get; } = new();
    public ListSourceState AllowListSource { get; } = new();

    public GateSettings Settings { get; private set; } = new();
    public GateMode Mode { get; private set; } = GateMode.Watch;
    public GateMode ModeBeforeLockdown { get; private set; } = GateMode.Watch;
    public GateEdition Edition { get; set; } = GateEdition.Free;
    public PauseState Pause { get; set; } = PauseState.None;
    public SessionState Session { get; set; } = SessionState.ActiveOwner;
    public bool IsSetupComplete { get; private set; } = true;
    public DateTimeOffset? SetupCompletedAtUtc { get; private set; }
    public DateTimeOffset? WatchEndsAtUtc { get; private set; }
    public int KeepWatchingCount { get; private set; }
    public bool EndOfWatchWindowOpen { get; private set; }
    public bool EndOfWatchMissedMark { get; private set; }
    public bool RulesCouldNotBeReadProblem { get; set; }

    public HashSet<ProgramIdentity> InstalledBeforeGate { get; } = new();

    public bool CanKeepWatching => KeepWatchingCount < MaxKeepWatchingExtensions;

    public event Action? StateChanged;

    public void CompleteInitialSetup(
        GateSettings initialSettings,
        IEnumerable<ProgramIdentity> installedBeforePrograms,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(initialSettings);
        ArgumentNullException.ThrowIfNull(installedBeforePrograms);
        initialSettings.Validate();

        Settings = initialSettings;
        InstalledBeforeGate.Clear();
        foreach (ProgramIdentity id in installedBeforePrograms)
        {
            InstalledBeforeGate.Add(id);
        }

        IsSetupComplete = true;
        SetupCompletedAtUtc = nowUtc;
        KeepWatchingCount = 0;
        EndOfWatchWindowOpen = false;
        EndOfWatchMissedMark = false;

        if (initialSettings.WatchDays == 0)
        {
            Mode = GateMode.Ask;
            ModeBeforeLockdown = GateMode.Ask;
            WatchEndsAtUtc = null;
        }
        else
        {
            Mode = GateMode.Watch;
            ModeBeforeLockdown = GateMode.Watch;
            WatchEndsAtUtc = nowUtc + TimeSpan.FromDays(initialSettings.WatchDays);
        }

        NotifyStateChanged();
    }

    public GateState BuildDecisionState(
        IReadOnlyDictionary<ProgramIdentity, QuietPeriod>? quietPeriods = null,
        IReadOnlySet<ProgramIdentity>? openPromptPrograms = null) =>
        new()
        {
            IsSetupComplete = IsSetupComplete,
            Mode = Mode,
            Edition = Edition,
            Pause = Pause,
            Settings = Settings,
            Session = Session,
            BlockList = BlockListSource.ActiveList,
            AllowList = AllowListSource.ActiveList,
            Rules = Rules.Rules,
            ActiveTrustedRules = Trust.GetActiveTrustedRules(Settings),
            InstalledBeforeGate = InstalledBeforeGate,
            DoNotTrustMarks = Trust.DoNotTrustMarks,
            SignatureInactivePrograms = Programs.SignatureInactivePrograms,
            QuietPeriods = quietPeriods ?? new Dictionary<ProgramIdentity, QuietPeriod>(),
            OpenPromptPrograms = openPromptPrograms ?? new HashSet<ProgramIdentity>(),
        };

    /// <summary>
    /// Applies non-journaled Gate side effects produced by <see cref="DecisionEngine.Decide"/>
    /// (trusted entry creation at steps 10/12, Watch suggestion updates at step 13).
    /// </summary>
    public void ApplyDecisionSideEffects(DecisionResult result, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(result);
        Programs.ObserveProcess(result.AttributedProcess, nowUtc);

        foreach (DecisionEffect effect in result.SideEffects)
        {
            switch (effect.Kind)
            {
                case DecisionEffectKind.CreateTrustedEntry:
                {
                    IReadOnlySet<TrustSwitch> switches = effect.QualifyingSwitches ?? new HashSet<TrustSwitch>();
                    Trust.RecordTrustedEntry(
                        effect.Program,
                        switches,
                        effect.IsSystemService,
                        nowUtc,
                        out bool createdNew);
                    if (createdNew)
                    {
                        Programs.RecordTrustedEntryCreated(effect.Program, nowUtc);
                    }

                    break;
                }

                case DecisionEffectKind.UpdateWatchSuggestion:
                {
                    if (effect.RemoteIp is null || effect.RemotePort is null)
                    {
                        break;
                    }

                    bool hasRuleOrTrust = HasAnyRuleOrTrustedEntryForProgram(effect.Program);
                    bool hasMark = Trust.HasDoNotTrustMark(effect.Program);
                    Suggestions.RecordWatchConnection(
                        effect.Program,
                        effect.IsExcludedTool,
                        effect.ProvidedName,
                        effect.RemoteIp.Value,
                        effect.RemotePort.Value,
                        hasRuleOrTrust,
                        hasMark,
                        nowUtc);
                    break;
                }
            }
        }
    }

    public bool HasAnyRuleOrTrustedEntryForProgram(ProgramIdentity program)
    {
        ArgumentNullException.ThrowIfNull(program);
        if (Trust.GetEntry(program) is not null)
        {
            return true;
        }

        return Rules.Rules.Any(r =>
            r.Program.Kind == ProgramTargetKind.Program &&
            r.Program.Program == program);
    }

    public Rule SaveRule(Rule rule, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(rule);
        Rule? existingMatch = Rules.FindMatchingByKey(rule);
        Rule saved = Rules.Save(rule, out Rule? previous);

        ChangeKind kind = previous is null ? ChangeKind.AddRule : ChangeKind.EditRule;
        string summary = previous is null
            ? $"Added rule for {saved.Program} ({saved.Destination.CanonicalString})"
            : $"Updated rule for {saved.Program} ({saved.Destination.CanonicalString})";

        Journal.RecordChange(
            kind,
            summary,
            [ChangeItem.ForRule( existingMatch, saved)],
            nowUtc);

        NotifyStateChanged();
        return saved;
    }

    public Rule EditRule(Rule updatedRule, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(updatedRule);
        Rule? existingById = Rules.FindById(updatedRule.Id);
        Rule? existingByKey = Rules.FindMatchingByKey(updatedRule);

        var items = new List<ChangeItem>();
        Rule saved;

        if (existingByKey is not null && existingById is not null && existingByKey.Id != existingById.Id)
        {
            // Editing a rule so its key now equals another existing rule updates the matching rule and removes the old one
            Rules.Remove(existingById.Id);
            items.Add(ChangeItem.ForRule(existingById, null));
            saved = Rules.Save(updatedRule, out Rule? prevKeyRule);
            items.Add(ChangeItem.ForRule(prevKeyRule, saved));
        }
        else if (existingById is not null)
        {
            Rules.UpdateById(updatedRule, out Rule? prev);
            saved = updatedRule;
            items.Add(ChangeItem.ForRule(prev, saved));
        }
        else
        {
            saved = Rules.Save(updatedRule, out Rule? prev);
            items.Add(ChangeItem.ForRule(prev, saved));
        }

        Journal.RecordChange(
            ChangeKind.EditRule,
            $"Edited rule for {saved.Program} ({saved.Destination.CanonicalString})",
            items,
            nowUtc);

        NotifyStateChanged();
        return saved;
    }

    public bool SetRuleEnabled(Guid ruleId, bool enabled, DateTimeOffset nowUtc)
    {
        Rule? existing = Rules.FindById(ruleId);
        if (existing is null || existing.Enabled == enabled)
        {
            return false;
        }

        Rule updated = existing with { Enabled = enabled };
        Rules.UpdateById(updated, out _);

        Journal.RecordChange(
            enabled ? ChangeKind.EnableRule : ChangeKind.DisableRule,
            $"{(enabled ? "Enabled" : "Disabled")} rule for {updated.Program}",
            [ChangeItem.ForRule(existing, updated)],
            nowUtc);

        NotifyStateChanged();
        return true;
    }

    public bool DeleteRule(Guid ruleId, DateTimeOffset nowUtc)
    {
        Rule? removed = Rules.Remove(ruleId);
        if (removed is null)
        {
            return false;
        }

        Journal.RecordChange(
            ChangeKind.DeleteRule,
            $"Deleted rule for {removed.Program} ({removed.Destination.CanonicalString})",
            [ChangeItem.ForRule(removed, null)],
            nowUtc);

        NotifyStateChanged();
        return true;
    }

    /// <summary>
    /// SPEC §7.2: "Make my own rule" on a trusted entry creates a user rule with the user's changes
    /// AND disables the trusted entry with a "do not trust" mark, as one journaled change.
    /// </summary>
    public Rule MakeMyOwnRule(ProgramIdentity trustedProgram, Rule userRule, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(trustedProgram);
        ArgumentNullException.ThrowIfNull(userRule);

        TrustedProgramUserState trustBefore = CaptureTrustProgramState(trustedProgram);
        Trust.DisableEntry(trustedProgram);
        TrustedProgramUserState trustAfter = CaptureTrustProgramState(trustedProgram);

        Rule normalizedUserRule = userRule with
        {
            Program = ProgramTarget.ForProgram(trustedProgram),
            Origin = RuleOrigin.User,
            Enabled = true,
        };
        Rule saved = Rules.Save(normalizedUserRule, out Rule? previousRule);

        var items = new List<ChangeItem>
        {
            ChangeItem.ForTrust(trustBefore, trustAfter),
            ChangeItem.ForRule(previousRule, saved),
        };

        Journal.RecordChange(
            ChangeKind.MakeMyOwnRule,
            $"Created custom rule for {trustedProgram} and disabled built-in trust",
            items,
            nowUtc);

        NotifyStateChanged();
        return saved;
    }

    public bool DisableTrustedEntry(ProgramIdentity program, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        TrustedProgramUserState before = CaptureTrustProgramState(program);
        if (!Trust.DisableEntry(program))
        {
            return false;
        }

        TrustedProgramUserState after = CaptureTrustProgramState(program);
        Journal.RecordChange(
            ChangeKind.DisableTrustedEntry,
            $"Disabled trusted entry for {program}",
            [ChangeItem.ForTrust(before, after)],
            nowUtc);

        NotifyStateChanged();
        return true;
    }

    public bool DeleteTrustedEntry(ProgramIdentity program, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        TrustedProgramUserState before = CaptureTrustProgramState(program);
        if (!Trust.DeleteEntry(program))
        {
            return false;
        }

        TrustedProgramUserState after = CaptureTrustProgramState(program);
        Journal.RecordChange(
            ChangeKind.DeleteTrustedEntry,
            $"Deleted trusted entry for {program}",
            [ChangeItem.ForTrust(before, after)],
            nowUtc);

        NotifyStateChanged();
        return true;
    }

    public bool EnableTrustedEntry(ProgramIdentity program, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        TrustedProgramUserState before = CaptureTrustProgramState(program);
        if (!Trust.EnableEntryByHand(program))
        {
            return false;
        }

        TrustedProgramUserState after = CaptureTrustProgramState(program);
        Journal.RecordChange(
            ChangeKind.EnableTrustedEntry,
            $"Enabled trusted entry for {program}",
            [ChangeItem.ForTrust(before, after)],
            nowUtc);

        NotifyStateChanged();
        return true;
    }

    public void RestoreBuiltInTrust(ProgramIdentity program, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        TrustedProgramUserState before = CaptureTrustProgramState(program);
        Trust.RestoreBuiltInTrust(program);
        TrustedProgramUserState after = CaptureTrustProgramState(program);

        Journal.RecordChange(
            ChangeKind.RestoreBuiltInTrust,
            $"Restored built-in trust for {program}",
            [ChangeItem.ForTrust(before, after)],
            nowUtc);

        NotifyStateChanged();
    }

    /// <summary>
    /// SPEC §4 &amp; §15: Accepts a single Watch suggestion. If a rule with the same key already exists,
    /// accepting adds nothing that already exists.
    /// </summary>
    public Rule? AcceptSuggestion(Guid suggestionId, DateTimeOffset nowUtc)
    {
        SuggestionRecord? before = Suggestions.GetById(suggestionId);
        if (before is null || !before.IsPending)
        {
            return null;
        }

        SuggestionRecord after = Suggestions.MarkAccepted(suggestionId)!;
        var items = new List<ChangeItem>
        {
            ChangeItem.ForSuggestion(before, after),
        };

        Rule candidateRule = before.ToSuggestedRule() with { CreatedAtUtc = nowUtc };
        Rule? existingRule = Rules.FindMatchingByKey(candidateRule);
        Rule? resultingRule = existingRule;

        if (existingRule is null)
        {
            resultingRule = Rules.Save(candidateRule, out _);
            items.Add(ChangeItem.ForRule(null, resultingRule));
        }

        Journal.RecordChange(
            ChangeKind.AcceptSuggestion,
            $"Accepted suggestion for {before.Key.Program}",
            items,
            nowUtc);

        NotifyStateChanged();
        return resultingRule;
    }

    /// <summary>
    /// SPEC §15: "Accept all" is one journaled change.
    /// </summary>
    public IReadOnlyList<Rule> AcceptAllSuggestions(DateTimeOffset nowUtc)
    {
        IReadOnlyList<SuggestionRecord> pending = Suggestions.GetPendingSuggestions();
        if (pending.Count == 0)
        {
            return Array.Empty<Rule>();
        }

        var items = new List<ChangeItem>();
        var createdRules = new List<Rule>();

        foreach (SuggestionRecord before in pending)
        {
            SuggestionRecord? after = Suggestions.MarkAccepted(before.Id);
            if (after is null)
            {
                continue;
            }

            items.Add(ChangeItem.ForSuggestion(before, after));

            Rule candidateRule = before.ToSuggestedRule() with { CreatedAtUtc = nowUtc };
            if (Rules.FindMatchingByKey(candidateRule) is null)
            {
                Rule saved = Rules.Save(candidateRule, out _);
                items.Add(ChangeItem.ForRule(null, saved));
                createdRules.Add(saved);
            }
        }

        if (items.Count > 0)
        {
            Journal.RecordChange(
                ChangeKind.AcceptAllSuggestions,
                $"Accepted {pending.Count} suggestion(s)",
                items,
                nowUtc);
            NotifyStateChanged();
        }

        return createdRules;
    }

    public bool DismissSuggestion(Guid suggestionId, DateTimeOffset nowUtc)
    {
        SuggestionRecord? before = Suggestions.GetById(suggestionId);
        if (before is null || !before.IsPending)
        {
            return false;
        }

        SuggestionRecord after = Suggestions.MarkDismissed(suggestionId)!;
        Journal.RecordChange(
            ChangeKind.DismissSuggestion,
            $"Dismissed suggestion for {before.Key.Program}",
            [ChangeItem.ForSuggestion(before, after)],
            nowUtc);

        NotifyStateChanged();
        return true;
    }

    /// <summary>
    /// Manual mode switch from the menu or Modes view.
    /// SPEC §15: Watch chosen by hand after the first Watch period (or after Lockdown) has no end date
    /// and no end-of-Watch window. A manual mode change during Watch cancels the end-of-Watch window.
    /// </summary>
    public void ChooseMode(GateMode newMode, DateTimeOffset nowUtc)
    {
        if (Mode == newMode && !EndOfWatchWindowOpen)
        {
            return;
        }

        ModeScheduleState before = CaptureModeScheduleState();
        bool wasScheduledWatch = Mode == GateMode.Watch && WatchEndsAtUtc.HasValue;

        if (newMode == GateMode.Lockdown)
        {
            ConfirmLockdown(Array.Empty<ProgramIdentity>(), nowUtc);
            return;
        }

        Mode = newMode;
        ModeBeforeLockdown = newMode;
        WatchEndsAtUtc = null;
        EndOfWatchWindowOpen = false;
        EndOfWatchMissedMark = false;

        ModeScheduleState after = CaptureModeScheduleState();
        Journal.RecordChange(
            wasScheduledWatch ? ChangeKind.LeaveWatch : ChangeKind.ChangeMode,
            $"Switched mode to {newMode}",
            [ChangeItem.ForMode(before, after)],
            nowUtc);

        NotifyStateChanged();
    }

    /// <summary>
    /// SPEC §4 &amp; §15: The Lockdown confirmation has one "Turn on Lockdown" button;
    /// the mode change and the rules for ticked apps are one journaled change.
    /// </summary>
    public IReadOnlyList<Rule> ConfirmLockdown(
        IEnumerable<ProgramIdentity> tickedPrograms,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(tickedPrograms);

        ModeScheduleState modeBefore = CaptureModeScheduleState();
        if (Mode != GateMode.Lockdown)
        {
            ModeBeforeLockdown = Mode;
        }

        Mode = GateMode.Lockdown;
        WatchEndsAtUtc = null;
        EndOfWatchWindowOpen = false;
        EndOfWatchMissedMark = false;
        ModeScheduleState modeAfter = CaptureModeScheduleState();

        var items = new List<ChangeItem>
        {
            ChangeItem.ForMode(modeBefore, modeAfter),
        };

        var createdRules = new List<Rule>();
        foreach (ProgramIdentity prog in tickedPrograms.Distinct())
        {
            var allowRule = new Rule(
                id: Guid.NewGuid(),
                program: ProgramTarget.ForProgram(prog),
                destination: DestinationPattern.Any,
                port: null,
                protocol: RuleProtocol.Any,
                action: RuleAction.Allow,
                scope: RuleScope.App,
                duration: RuleDuration.Always,
                origin: RuleOrigin.User,
                enabled: true,
                createdAtUtc: nowUtc,
                note: "Created when turning on Lockdown");

            Rule saved = Rules.Save(allowRule, out Rule? prev);
            items.Add(ChangeItem.ForRule(prev, saved));
            createdRules.Add(saved);
        }

        Journal.RecordChange(
            ChangeKind.ConfirmLockdown,
            $"Turned on Lockdown ({createdRules.Count} allow rule(s) created)",
            items,
            nowUtc);

        NotifyStateChanged();
        return createdRules;
    }

    /// <summary>
    /// SPEC §15: Turning Lockdown off returns to the mode that was active before it.
    /// Watch after Lockdown has no end date and no end-of-Watch window.
    /// </summary>
    public void TurnOffLockdown(DateTimeOffset nowUtc)
    {
        if (Mode != GateMode.Lockdown)
        {
            return;
        }

        ModeScheduleState before = CaptureModeScheduleState();
        Mode = ModeBeforeLockdown == GateMode.Lockdown ? GateMode.Ask : ModeBeforeLockdown;
        WatchEndsAtUtc = null;
        EndOfWatchWindowOpen = false;
        EndOfWatchMissedMark = false;
        ModeScheduleState after = CaptureModeScheduleState();

        Journal.RecordChange(
            ChangeKind.ChangeMode,
            $"Turned off Lockdown (returned to {Mode})",
            [ChangeItem.ForMode(before, after)],
            nowUtc);

        NotifyStateChanged();
    }

    public bool CheckEndOfWatch(DateTimeOffset nowUtc)
    {
        if (Mode != GateMode.Watch || WatchEndsAtUtc is not { } endsAt || nowUtc < endsAt)
        {
            return false;
        }

        if (Session.CanAskOwner)
        {
            EndOfWatchWindowOpen = true;
            EndOfWatchMissedMark = false;
        }
        else
        {
            EndOfWatchMissedMark = true;
        }

        NotifyStateChanged();
        return true;
    }

    public void OpenMissedEndOfWatchIfAny()
    {
        if (Mode == GateMode.Watch && EndOfWatchMissedMark)
        {
            EndOfWatchWindowOpen = true;
            EndOfWatchMissedMark = false;
            NotifyStateChanged();
        }
    }

    /// <summary>
    /// SPEC §4 &amp; §15: Resolves the end-of-Watch summary window:
    /// - ReviewSuggestionsAndSwitchToAsk: switches to Ask immediately and opens Rules › Suggested
    /// - SwitchToAskNow: switches to Ask immediately
    /// - KeepWatching: asks again after another Watch period, at most 3 times after the first window (4 windows total)
    /// </summary>
    public void ResolveEndOfWatch(EndOfWatchChoice choice, DateTimeOffset nowUtc)
    {
        ModeScheduleState before = CaptureModeScheduleState();

        switch (choice)
        {
            case EndOfWatchChoice.ReviewSuggestionsAndSwitchToAsk:
            case EndOfWatchChoice.SwitchToAskNow:
            {
                Mode = GateMode.Ask;
                ModeBeforeLockdown = GateMode.Ask;
                WatchEndsAtUtc = null;
                EndOfWatchWindowOpen = false;
                EndOfWatchMissedMark = false;

                ModeScheduleState after = CaptureModeScheduleState();
                Journal.RecordChange(
                    ChangeKind.LeaveWatch,
                    "Switched from Watch to Ask",
                    [ChangeItem.ForMode(before, after)],
                    nowUtc);
                break;
            }

            case EndOfWatchChoice.KeepWatching:
            {
                if (KeepWatchingCount >= MaxKeepWatchingExtensions)
                {
                    throw new InvalidOperationException("Keep watching can be chosen at most 3 times after the first end-of-Watch window.");
                }

                KeepWatchingCount++;
                EndOfWatchWindowOpen = false;
                EndOfWatchMissedMark = false;
                // After the 3rd extension ends (4th window), or if WatchDays > 0, schedule next window
                WatchEndsAtUtc = Settings.WatchDays > 0
                    ? nowUtc + TimeSpan.FromDays(Settings.WatchDays)
                    : null;

                ModeScheduleState after = CaptureModeScheduleState();
                Journal.RecordChange(
                    ChangeKind.ChangeMode,
                    $"Chose Keep watching ({KeepWatchingCount}/{MaxKeepWatchingExtensions})",
                    [ChangeItem.ForMode(before, after)],
                    nowUtc);
                break;
            }

            default:
                throw new ArgumentOutOfRangeException(nameof(choice));
        }

        NotifyStateChanged();
    }

    public void UpdateSettings(GateSettings newSettings, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(newSettings);
        newSettings.Validate();

        if (Settings == newSettings)
        {
            return;
        }

        GateSettings settingsBefore = Settings;
        ModeScheduleState modeBefore = CaptureModeScheduleState();

        var items = new List<ChangeItem>
        {
            ChangeItem.ForSettings(settingsBefore, newSettings),
        };

        Settings = newSettings;

        // SPEC §15: Changing the Watch length after setup moves the end date from the setup date.
        // If the Watch length is changed so that the end date has already passed, the end-of-Watch window opens at once.
        if (settingsBefore.WatchDays != newSettings.WatchDays &&
            Mode == GateMode.Watch &&
            WatchEndsAtUtc.HasValue &&
            SetupCompletedAtUtc is { } setupAt)
        {
            int periods = KeepWatchingCount + 1;
            DateTimeOffset newEnd = setupAt + TimeSpan.FromDays(newSettings.WatchDays * periods);
            WatchEndsAtUtc = newEnd;
            if (nowUtc >= newEnd)
            {
                if (Session.CanAskOwner)
                {
                    EndOfWatchWindowOpen = true;
                    EndOfWatchMissedMark = false;
                }
                else
                {
                    EndOfWatchMissedMark = true;
                }
            }

            ModeScheduleState modeAfter = CaptureModeScheduleState();
            items.Add(ChangeItem.ForMode(modeBefore, modeAfter));
        }

        Journal.RecordChange(
            ChangeKind.ChangeSettings,
            "Updated settings",
            items,
            nowUtc);

        NotifyStateChanged();
    }

    public void SetListSource(bool isBlockList, ListSourceConfig? newConfig, DateTimeOffset nowUtc)
    {
        ListSourceState target = isBlockList ? BlockListSource : AllowListSource;
        ListSourceConfig? before = target.Config;

        if (Equals(before, newConfig))
        {
            return;
        }

        target.SetSource(newConfig);

        Journal.RecordChange(
            ChangeKind.ChangeListSource,
            $"Updated {(isBlockList ? "block" : "allow")} list source",
            [ChangeItem.ForListSource(isBlockList, before, newConfig)],
            nowUtc);

        NotifyStateChanged();
    }

    public string ExportRules(ExportScope scope, DateTimeOffset nowUtc) =>
        ImportExport.ExportToJson(
            Rules.Rules,
            Trust.GetAllTrustedRules(Settings),
            scope,
            nowUtc);

    public ImportPreview PreviewImport(string json, ImportMode mode, DateTimeOffset nowUtc) =>
        ImportExport.PreviewImport(json, Rules.Rules, mode, nowUtc);

    public ImportPreview ApplyImport(string json, ImportMode mode, DateTimeOffset nowUtc)
    {
        ImportPreview preview = PreviewImport(json, mode, nowUtc);
        var items = new List<ChangeItem>();

        foreach (Rule toRemove in preview.RulesToRemove)
        {
            Rule? removed = Rules.Remove(toRemove.Id);
            if (removed is not null)
            {
                items.Add(ChangeItem.ForRule(removed, null));
            }
        }

        foreach ((Rule existing, Rule updated) in preview.RulesToUpdate)
        {
            Rules.UpdateById(updated, out _);
            items.Add(ChangeItem.ForRule(existing, updated));
        }

        foreach (Rule toAdd in preview.RulesToAdd)
        {
            Rule saved = Rules.Save(toAdd, out Rule? prev);
            items.Add(ChangeItem.ForRule(prev, saved));
        }

        if (items.Count > 0)
        {
            Journal.RecordChange(
                ChangeKind.ImportRules,
                $"Imported rules ({preview.RulesToAdd.Count} added, {preview.RulesToUpdate.Count} updated, {preview.RulesToRemove.Count} removed)",
                items,
                nowUtc);
            NotifyStateChanged();
        }

        return preview;
    }

    /// <summary>
    /// SPEC §7.4 &amp; §15: Previews Clean up of rules and trusted entries/marks for missing programs and folders,
    /// skipping any path on an unmounted volume.
    /// </summary>
    public CleanUpPreview PreviewCleanUp(
        Func<string, bool> fileExists,
        Func<string, bool> directoryExists,
        Func<string, bool> isVolumeMounted,
        Func<string, ProgramIdentity?> inspectIdentityOnDisk)
    {
        ArgumentNullException.ThrowIfNull(fileExists);
        ArgumentNullException.ThrowIfNull(directoryExists);
        ArgumentNullException.ThrowIfNull(isVolumeMounted);
        ArgumentNullException.ThrowIfNull(inspectIdentityOnDisk);

        bool IsProgramGone(ProgramIdentity program)
        {
            if (program.Kind == ProgramIdentityKind.Path)
            {
                if (!isVolumeMounted(program.PrimaryId))
                {
                    return false;
                }

                return !fileExists(program.PrimaryId);
            }

            IReadOnlyList<string> locations = Programs.GetRememberedLocations(program);
            if (locations.Count == 0)
            {
                return false;
            }

            foreach (string loc in locations)
            {
                if (!isVolumeMounted(loc))
                {
                    // Skip programs on unmounted volumes
                    return false;
                }

                if (fileExists(loc) && inspectIdentityOnDisk(loc) == program)
                {
                    return false;
                }
            }

            return true;
        }

        var missingPrograms = new HashSet<ProgramIdentity>();
        var rulesToRemove = new List<Rule>();

        foreach (Rule rule in Rules.Rules)
        {
            if (rule.Duration.Kind == RuleDurationKind.UntilQuit)
            {
                continue;
            }

            if (rule.Program.Kind == ProgramTargetKind.Folder && rule.Program.FolderPath is { } folder)
            {
                if (isVolumeMounted(folder) && !directoryExists(folder))
                {
                    rulesToRemove.Add(rule);
                }
            }
            else if (rule.Program.Kind == ProgramTargetKind.Program && rule.Program.Program is { } prog)
            {
                if (IsProgramGone(prog))
                {
                    rulesToRemove.Add(rule);
                    missingPrograms.Add(prog);
                }
            }
        }

        foreach (TrustedEntry entry in Trust.Entries)
        {
            if (IsProgramGone(entry.Program))
            {
                missingPrograms.Add(entry.Program);
            }
        }

        foreach (ProgramIdentity marked in Trust.DoNotTrustMarks)
        {
            if (IsProgramGone(marked))
            {
                missingPrograms.Add(marked);
            }
        }

        return new CleanUpPreview(rulesToRemove, missingPrograms.ToList());
    }

    public CleanUpPreview CleanUpMissingPrograms(
        Func<string, bool> fileExists,
        Func<string, bool> directoryExists,
        Func<string, bool> isVolumeMounted,
        Func<string, ProgramIdentity?> inspectIdentityOnDisk,
        DateTimeOffset nowUtc)
    {
        CleanUpPreview preview = PreviewCleanUp(fileExists, directoryExists, isVolumeMounted, inspectIdentityOnDisk);
        var items = new List<ChangeItem>();

        foreach (Rule rule in preview.RulesToRemove)
        {
            Rule? removed = Rules.Remove(rule.Id);
            if (removed is not null)
            {
                items.Add(ChangeItem.ForRule(removed, null));
            }
        }

        foreach (ProgramIdentity prog in preview.MissingPrograms)
        {
            ProgramCleanupState before = CaptureProgramCleanupState(prog);
            Trust.RemoveProgramCompletely(prog);
            Suggestions.RemoveProgram(prog);
            Programs.RemoveProgram(prog);
            ProgramCleanupState after = CaptureProgramCleanupState(prog);
            items.Add(ChangeItem.ForProgramCleanup(before, after));
        }

        if (items.Count > 0)
        {
            Journal.RecordChange(
                ChangeKind.CleanUpMissingPrograms,
                $"Cleaned up {preview.RulesToRemove.Count} rule(s) and {preview.MissingPrograms.Count} missing program(s)",
                items,
                nowUtc);
            NotifyStateChanged();
        }

        return preview;
    }

    public IReadOnlyList<Rule> ExpireTimedRules(DateTimeOffset nowUtc)
    {
        IReadOnlyList<Rule> expired = Rules.ExpireTimedRules(nowUtc);
        foreach (Rule rule in expired)
        {
            if (rule.Program.Program is { } prog)
            {
                Programs.RecordTimedRuleExpired(prog, rule.Destination.CanonicalString, nowUtc);
            }
        }

        if (expired.Count > 0)
        {
            NotifyStateChanged();
        }

        return expired;
    }

    public IReadOnlyList<Rule> NotifyProcessQuit(int processId, long startTimeTicks, DateTimeOffset nowUtc)
    {
        _endedProcesses.Add((processId, startTimeTicks));
        IReadOnlyList<Rule> ended = Rules.EndUntilQuitRules(processId, startTimeTicks);
        foreach (Rule rule in ended)
        {
            if (rule.Program.Program is { } prog)
            {
                Programs.RecordUntilQuitRuleEnded(prog, processId, nowUtc);
            }
        }

        if (ended.Count > 0)
        {
            NotifyStateChanged();
        }

        return ended;
    }

    public bool IsProcessAlive(int processId, long startTimeTicks) =>
        !_endedProcesses.Contains((processId, startTimeTicks));

    /// <summary>
    /// SPEC §7.5, §15 &amp; Rulings 5 &amp; 6:
    /// Reverses the most recent un-undone user change on the stack.
    /// Any item within a change that would re-create an expired timed rule or an ended UntilQuit rule
    /// (or remove one that already expired/ended) is skipped; the entry itself is skipped only when
    /// nothing else in that entry is left to reverse.
    /// </summary>
    public JournalEntry? Undo(DateTimeOffset nowUtc)
    {
        ExpireTimedRules(nowUtc);

        if (!Journal.CanUndo(Edition))
        {
            return null;
        }

        while (Journal.PeekNextUndoCandidate() is { } candidate)
        {
            Journal.MarkEntryUndone(candidate.Id);

            List<ChangeItem> appliedReversals = ReverseItems(candidate.Items, nowUtc);
            if (appliedReversals.Count == 0)
            {
                // Nothing left to reverse in this candidate; move to the entry before it
                continue;
            }

            JournalEntry undoEntry = Journal.RecordChange(
                ChangeKind.Undo,
                $"Undid: {candidate.Summary}",
                appliedReversals,
                nowUtc,
                isUndoEntry: true,
                reversedEntryId: candidate.Id);

            NotifyStateChanged();
            return undoEntry;
        }

        return null;
    }

    public IReadOnlyList<JournalEntry> GetRestorePoints(DateTimeOffset nowUtc) =>
        Edition == GateEdition.Pro
            ? Journal.GetVisibleEntries(GateEdition.Pro, nowUtc)
            : Array.Empty<JournalEntry>();

    public RestorePreview PreviewRestore(
        Guid targetEntryId,
        DateTimeOffset nowUtc,
        bool beforeTargetEntry = false)
    {
        if (Edition == GateEdition.Free)
        {
            throw new InvalidOperationException("Restore to an earlier point requires Ambysto Gate Pro.");
        }

        int targetIdx = Journal.FindEntryIndex(targetEntryId);
        if (targetIdx < 0)
        {
            throw new ArgumentException("Target journal entry was not found.", nameof(targetEntryId));
        }

        int stopInclusive = beforeTargetEntry ? targetIdx : targetIdx + 1;
        var plannedInverseItems = new List<ChangeItem>();

        for (int i = Journal.AllEntries.Count - 1; i >= stopInclusive; i--)
        {
            JournalEntry entry = Journal.AllEntries[i];
            for (int j = entry.Items.Count - 1; j >= 0; j--)
            {
                plannedInverseItems.Add(entry.Items[j].CreateInverse());
            }
        }

        int addCount = 0;
        int updateCount = 0;
        int removeCount = 0;
        GateMode? newMode = null;
        bool settingsChanged = false;

        foreach (ChangeItem item in plannedInverseItems)
        {
            switch (item.Kind)
            {
                case ChangeItemKind.Rule:
                    if (item.RuleAfter is not null && !IsRuleValidToRestore(item.RuleAfter, nowUtc))
                    {
                        if (item.RuleBefore is not null && Rules.FindById(item.RuleBefore.Id) is not null)
                        {
                            removeCount++;
                        }

                        break;
                    }

                    if (item.RuleBefore is null && item.RuleAfter is not null)
                    {
                        addCount++;
                    }
                    else if (item.RuleBefore is not null && item.RuleAfter is null)
                    {
                        if (Rules.FindById(item.RuleBefore.Id) is not null)
                        {
                            removeCount++;
                        }
                    }
                    else if (item.RuleBefore is not null && item.RuleAfter is not null)
                    {
                        updateCount++;
                    }

                    break;

                case ChangeItemKind.ModeSchedule:
                    if (item.ModeAfter is not null)
                    {
                        newMode = item.ModeAfter.Mode;
                    }

                    break;

                case ChangeItemKind.Settings:
                    settingsChanged = true;
                    break;
            }
        }

        JournalEntry target = Journal.AllEntries[targetIdx];
        string pointDesc = beforeTargetEntry
            ? $"before '{target.Summary}'"
            : $"to '{target.Summary}'";

        string modeNote = newMode is { } m && m != Mode
            ? $" (mode -> {m})"
            : string.Empty;

        return new RestorePreview(
            TargetEntryId: targetEntryId,
            BeforeTargetEntry: beforeTargetEntry,
            Summary: $"Restore {pointDesc}{modeNote}",
            RulesToAdd: addCount,
            RulesToUpdate: updateCount,
            RulesToRemove: removeCount,
            NewMode: newMode,
            SettingsWillChange: settingsChanged,
            PlannedItems: plannedInverseItems);
    }

    public JournalEntry? RestoreTo(
        Guid targetEntryId,
        DateTimeOffset nowUtc,
        bool beforeTargetEntry = false)
    {
        ExpireTimedRules(nowUtc);
        RestorePreview preview = PreviewRestore(targetEntryId, nowUtc, beforeTargetEntry);

        var appliedItems = new List<ChangeItem>();
        foreach (ChangeItem inverse in preview.PlannedItems)
        {
            ChangeItem? applied = ApplyInverseItem(inverse, nowUtc);
            if (applied is not null)
            {
                appliedItems.Add(applied);
            }
        }

        if (appliedItems.Count == 0)
        {
            return null;
        }

        JournalEntry restoreEntry = Journal.RecordChange(
            ChangeKind.Restore,
            preview.Summary,
            appliedItems,
            nowUtc,
            isUndoEntry: false,
            reversedEntryId: targetEntryId);

        NotifyStateChanged();
        return restoreEntry;
    }

    private List<ChangeItem> ReverseItems(IReadOnlyList<ChangeItem> originalItems, DateTimeOffset nowUtc)
    {
        var applied = new List<ChangeItem>();
        for (int i = originalItems.Count - 1; i >= 0; i--)
        {
            ChangeItem inverse = originalItems[i].CreateInverse();
            ChangeItem? actual = ApplyInverseItem(inverse, nowUtc);
            if (actual is not null)
            {
                applied.Add(actual);
            }
        }

        return applied;
    }

    private ChangeItem? ApplyInverseItem(ChangeItem targetTransition, DateTimeOffset nowUtc)
    {
        switch (targetTransition.Kind)
        {
            case ChangeItemKind.Rule:
            {
                Rule? targetRule = targetTransition.RuleAfter;

                // Ruling 6: Never re-create an expired timed rule or an ended UntilQuit rule
                if (targetRule is not null && !IsRuleValidToRestore(targetRule, nowUtc))
                {
                    targetRule = null;
                }

                Rule? currentRule = null;
                if (targetTransition.RuleBefore is { } expectedCurrent)
                {
                    currentRule = Rules.FindById(expectedCurrent.Id);
                }
                else if (targetRule is not null)
                {
                    currentRule = Rules.FindById(targetRule.Id) ?? Rules.FindMatchingByKey(targetRule);
                }

                if (currentRule is null && targetRule is null)
                {
                    // Both current and target are absent (e.g. rule already expired or process ended) -> nothing to reverse
                    return null;
                }

                if (targetRule is null)
                {
                    Rule? removed = Rules.Remove(currentRule!.Id);
                    return removed is not null
                        ? ChangeItem.ForRule(removed, null)
                        : null;
                }

                if (currentRule is not null)
                {
                    Rules.UpdateById(targetRule, out _);
                    return ChangeItem.ForRule(currentRule, targetRule);
                }

                Rule saved = Rules.Save(targetRule, out Rule? prev);
                return ChangeItem.ForRule(prev, saved);
            }

            case ChangeItemKind.TrustedEntry:
            {
                if (targetTransition.TrustAfter is not { } desired)
                {
                    return null;
                }

                TrustedProgramUserState current = CaptureTrustProgramState(desired.Program);
                ApplyTrustProgramState(desired);
                TrustedProgramUserState after = CaptureTrustProgramState(desired.Program);
                return ChangeItem.ForTrust(current, after);
            }

            case ChangeItemKind.Suggestion:
            {
                if (targetTransition.SuggestionAfter is not { } desired)
                {
                    return null;
                }

                SuggestionRecord? current = Suggestions.GetByKey(desired.Key) ?? desired;
                Suggestions.RestoreRecord(desired);
                return ChangeItem.ForSuggestion(current, desired);
            }

            case ChangeItemKind.ModeSchedule:
            {
                if (targetTransition.ModeAfter is not { } desired)
                {
                    return null;
                }

                ModeScheduleState current = CaptureModeScheduleState();
                ApplyModeScheduleState(desired, nowUtc);
                ModeScheduleState after = CaptureModeScheduleState();
                return ChangeItem.ForMode(current, after);
            }

            case ChangeItemKind.Settings:
            {
                if (targetTransition.SettingsAfter is not { } desired)
                {
                    return null;
                }

                GateSettings current = Settings;
                Settings = desired;
                return ChangeItem.ForSettings(current, desired);
            }

            case ChangeItemKind.ListSource:
            {
                ListSourceState listState = targetTransition.IsBlockList ? BlockListSource : AllowListSource;
                ListSourceConfig? current = listState.Config;
                listState.SetSource(targetTransition.ListSourceAfter);
                return ChangeItem.ForListSource(targetTransition.IsBlockList, current, targetTransition.ListSourceAfter);
            }

            case ChangeItemKind.ProgramCleanup:
            {
                if (targetTransition.CleanupAfter is not { } desired)
                {
                    return null;
                }

                ProgramCleanupState current = CaptureProgramCleanupState(desired.Program);
                ApplyProgramCleanupState(desired);
                ProgramCleanupState after = CaptureProgramCleanupState(desired.Program);
                return ChangeItem.ForProgramCleanup(current, after);
            }

            default:
                return null;
        }
    }

    private bool IsRuleValidToRestore(Rule rule, DateTimeOffset nowUtc)
    {
        if (rule.Duration.IsExpiredAt(nowUtc))
        {
            return false;
        }

        if (rule.Duration.Kind == RuleDurationKind.UntilQuit)
        {
            int pid = rule.Duration.ProcessId ?? 0;
            long ticks = rule.Duration.StartTimeTicks ?? 0;
            if (!IsProcessAlive(pid, ticks))
            {
                return false;
            }
        }

        return true;
    }

    private TrustedProgramUserState CaptureTrustProgramState(ProgramIdentity program) =>
        new(
            Program: program,
            HasDoNotTrustMark: Trust.HasDoNotTrustMark(program),
            Entry: Trust.GetEntry(program));

    private void ApplyTrustProgramState(TrustedProgramUserState state)
    {
        // Note: per SPEC §7.5, if Gate created a trusted entry after the restore point,
        // that entry remains (and its active state is governed by the restored switches and marks).
        TrustedEntry? currentEntry = Trust.GetEntry(state.Program);
        TrustStoreSnapshot snap = Trust.CreateSnapshot();

        var entries = snap.Entries.ToDictionary(e => e.Program);
        var marks = new HashSet<ProgramIdentity>(snap.DoNotTrustMarks);

        if (state.HasDoNotTrustMark)
        {
            marks.Add(state.Program);
        }
        else
        {
            marks.Remove(state.Program);
        }

        if (state.Entry is not null)
        {
            entries[state.Program] = state.Entry;
        }
        else if (currentEntry is not null)
        {
            // Keep Gate-created entry if it wasn't deleted by this user action, updating its DisabledByUser flag to match the restored mark
            entries[state.Program] = currentEntry with
            {
                DisabledByUser = state.HasDoNotTrustMark,
                UserEnabledException = false,
            };
        }

        Trust.RestoreSnapshot(new TrustStoreSnapshot(entries.Values.ToList(), marks));
    }

    private ModeScheduleState CaptureModeScheduleState() =>
        new(
            Mode: Mode,
            ModeBeforeLockdown: ModeBeforeLockdown,
            SetupCompletedAtUtc: SetupCompletedAtUtc,
            WatchEndsAtUtc: WatchEndsAtUtc,
            KeepWatchingCount: KeepWatchingCount,
            EndOfWatchWindowOpen: EndOfWatchWindowOpen,
            EndOfWatchMissedMark: EndOfWatchMissedMark);

    private void ApplyModeScheduleState(ModeScheduleState state, DateTimeOffset nowUtc)
    {
        Mode = state.Mode;
        ModeBeforeLockdown = state.ModeBeforeLockdown;
        SetupCompletedAtUtc = state.SetupCompletedAtUtc;
        WatchEndsAtUtc = state.WatchEndsAtUtc;
        KeepWatchingCount = state.KeepWatchingCount;
        EndOfWatchWindowOpen = state.EndOfWatchWindowOpen;
        EndOfWatchMissedMark = state.EndOfWatchMissedMark;

        // SPEC §15: Undoing "leave Watch" restores the original end date
        // (and opens the end-of-Watch window at once if it has passed).
        if (Mode == GateMode.Watch && WatchEndsAtUtc is { } endsAt && nowUtc >= endsAt)
        {
            if (Session.CanAskOwner)
            {
                EndOfWatchWindowOpen = true;
                EndOfWatchMissedMark = false;
            }
            else
            {
                EndOfWatchMissedMark = true;
            }
        }
    }

    private ProgramCleanupState CaptureProgramCleanupState(ProgramIdentity program) =>
        new(
            Program: program,
            RememberedLocations: Programs.GetRememberedLocations(program),
            WasSignatureInactive: Programs.IsSignatureInactive(program),
            TrustState: CaptureTrustProgramState(program),
            Suggestions: Suggestions.AllRecords.Where(r => r.Key.Program == program).ToList());

    private void ApplyProgramCleanupState(ProgramCleanupState state)
    {
        if (state.RememberedLocations.Count == 0 &&
            state.TrustState.Entry is null &&
            !state.TrustState.HasDoNotTrustMark &&
            state.Suggestions.Count == 0)
        {
            Trust.RemoveProgramCompletely(state.Program);
            Suggestions.RemoveProgram(state.Program);
            Programs.RemoveProgram(state.Program);
            return;
        }

        Programs.RestoreProgramLocations(state.Program, state.RememberedLocations, state.WasSignatureInactive);
        ApplyTrustProgramState(state.TrustState);
        foreach (SuggestionRecord rec in state.Suggestions)
        {
            Suggestions.RestoreRecord(rec);
        }
    }

    internal void LoadPersistedState(
        GateSettings settings,
        GateMode mode,
        GateMode modeBeforeLockdown,
        bool isSetupComplete,
        DateTimeOffset? setupCompletedAtUtc,
        DateTimeOffset? watchEndsAtUtc,
        int keepWatchingCount,
        bool endOfWatchWindowOpen,
        bool endOfWatchMissedMark,
        PauseState pause)
    {
        Settings = settings;
        Mode = mode;
        ModeBeforeLockdown = modeBeforeLockdown;
        IsSetupComplete = isSetupComplete;
        SetupCompletedAtUtc = setupCompletedAtUtc;
        WatchEndsAtUtc = watchEndsAtUtc;
        KeepWatchingCount = keepWatchingCount;
        EndOfWatchWindowOpen = endOfWatchWindowOpen;
        EndOfWatchMissedMark = endOfWatchMissedMark;
        Pause = pause;
    }

    private void NotifyStateChanged() => StateChanged?.Invoke();
}
