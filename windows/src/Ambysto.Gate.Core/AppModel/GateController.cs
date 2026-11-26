using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Filter;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Modes;
using Ambysto.Gate.Core.Network;
using Ambysto.Gate.Core.Prompt;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Store;

namespace Ambysto.Gate.Core.AppModel;

public enum MenuIconState
{
    Watching,
    Asking,
    Lockdown,
    Paused,
    Problem,
}

public enum ProblemKind
{
    None,
    ExtensionNotApproved,
    FilterNotEnabled,
    CannotReachFilter,
    UpdateRequiresRestart,
    MovedOutOfApplications,
    RulesCouldNotBeRead,
}

public sealed record ProblemStateModel(
    ProblemKind Kind,
    string Explanation,
    string FixButtonLabel);

public sealed record MenuStatusModel(
    MenuIconState IconState,
    string StatusLine,
    GateMode CurrentMode,
    bool IsPaused,
    TimeSpan? PauseRemaining,
    int WaitingAppsCount,
    string? WaitingAppsLabel,
    int NeedsReviewAppsCount,
    string? NeedsReviewLabel,
    bool HasMissedEndOfWatchMark,
    ProblemStateModel? ActiveProblem);

public enum RulesFilterTab
{
    All,
    Mine,
    Trusted,
    Suggested,
    Recent24Hours,
    Disabled,
    Journal,
}

/// <summary>
/// Coordinates <see cref="FilterService"/>, <see cref="PromptStack"/>, <see cref="OutsideLookupService"/>,
/// menu-bar status, onboarding/problem states, and Rules/Activity filtering.
/// </summary>
public sealed class GateController
{
    public FilterService Service { get; }
    public FilterEngine Engine => Service.Engine;
    public RuleStore Store => Engine.Store;
    public ActivityStore Activity => Engine.Activity;
    public PromptStack Prompts { get; } = new();
    public OutsideLookupService OutsideLookups { get; }

    public ProblemKind SimulatedProblem { get; set; } = ProblemKind.None;

    public GateController(
        FilterService service,
        IOutsideLookupTransport? lookupTransport = null)
    {
        Service = service ?? throw new ArgumentNullException(nameof(service));
        OutsideLookups = new OutsideLookupService(service.Engine.Store, lookupTransport);
    }

    public MenuStatusModel GetMenuStatus(DateTimeOffset nowUtc)
    {
        Prompts.Refresh(Engine, nowUtc);
        ProblemStateModel? problem = GetActiveProblem();

        bool isPaused = Store.Pause.IsPausedAt(nowUtc);
        TimeSpan? pauseRemaining = null;
        if (isPaused && Store.Pause.Kind == PauseKind.Timed && Store.Pause.ResumeAtUtc is { } resumeAt)
        {
            pauseRemaining = resumeAt > nowUtc ? resumeAt - nowUtc : TimeSpan.Zero;
        }

        MenuIconState iconState;
        string statusLine;

        if (problem is not null)
        {
            iconState = MenuIconState.Problem;
            statusLine = problem.Explanation;
        }
        else if (isPaused)
        {
            iconState = MenuIconState.Paused;
            statusLine = pauseRemaining is { } rem
                ? $"{AppStrings.StatusPaused} ({Math.Max(1, (int)Math.Ceiling(rem.TotalMinutes))} min left)"
                : AppStrings.StatusPaused;
        }
        else
        {
            (iconState, statusLine) = Store.Mode switch
            {
                GateMode.Watch => (MenuIconState.Watching, AppStrings.StatusWatching),
                GateMode.Ask => (MenuIconState.Asking, AppStrings.StatusAsking),
                GateMode.Lockdown => (MenuIconState.Lockdown, AppStrings.StatusLockdown),
                _ => (MenuIconState.Watching, AppStrings.StatusWatching),
            };
        }

        int waitingCount = Prompts.CurrentBoard.WaitingAppsCount;
        string? waitingLabel = waitingCount > 0
            ? (waitingCount == 1 ? "1 app waiting" : $"{waitingCount} apps waiting")
            : null;

        int reviewCount = Engine.NeedsReviewPrograms.Count;
        string? reviewLabel = reviewCount > 0
            ? (reviewCount == 1 ? "1 app needs review" : $"{reviewCount} apps need review")
            : null;

        return new MenuStatusModel(
            IconState: iconState,
            StatusLine: statusLine,
            CurrentMode: Store.Mode,
            IsPaused: isPaused,
            PauseRemaining: pauseRemaining,
            WaitingAppsCount: waitingCount,
            WaitingAppsLabel: waitingLabel,
            NeedsReviewAppsCount: reviewCount,
            NeedsReviewLabel: reviewLabel,
            HasMissedEndOfWatchMark: Store.EndOfWatchMissedMark,
            ActiveProblem: problem);
    }

    public ProblemStateModel? GetActiveProblem()
    {
        if (!Store.IsSetupComplete)
        {
            return new ProblemStateModel(
                ProblemKind.ExtensionNotApproved,
                AppStrings.StatusProblemSetupIncomplete,
                "Complete Setup");
        }

        if (Store.RulesCouldNotBeReadProblem)
        {
            return new ProblemStateModel(
                ProblemKind.RulesCouldNotBeRead,
                AppStrings.StatusProblemRulesCouldNotBeRead,
                "Dismiss Notice");
        }

        return SimulatedProblem switch
        {
            ProblemKind.ExtensionNotApproved => new ProblemStateModel(
                ProblemKind.ExtensionNotApproved,
                "System extension approval is required.",
                "Open System Settings"),
            ProblemKind.FilterNotEnabled => new ProblemStateModel(
                ProblemKind.FilterNotEnabled,
                AppStrings.StatusProblemFilterNotRunning,
                "Enable Filter"),
            ProblemKind.CannotReachFilter => new ProblemStateModel(
                ProblemKind.CannotReachFilter,
                "Gate cannot reach the network filter component.",
                "Restart Gate"),
            ProblemKind.UpdateRequiresRestart => new ProblemStateModel(
                ProblemKind.UpdateRequiresRestart,
                "An update was installed and requires restarting Gate.",
                "Restart Gate"),
            ProblemKind.MovedOutOfApplications => new ProblemStateModel(
                ProblemKind.MovedOutOfApplications,
                AppStrings.StatusProblemMovedOutOfApplications,
                "Move to Applications"),
            _ => null,
        };
    }

    public IReadOnlyList<Rule> GetFilteredRules(
        RulesFilterTab tab,
        string? searchQuery,
        DateTimeOffset nowUtc)
    {
        var combined = new List<Rule>();

        switch (tab)
        {
            case RulesFilterTab.All:
                combined.AddRange(Store.Rules.Rules);
                combined.AddRange(Store.Trust.GetAllTrustedRules(Store.Settings));
                combined.AddRange(Store.Suggestions.GetPendingSuggestions().Select(s => s.ToSuggestedRule()));
                break;

            case RulesFilterTab.Mine:
                combined.AddRange(Store.Rules.Rules.Where(r => r.Origin != RuleOrigin.BuiltInTrust));
                break;

            case RulesFilterTab.Trusted:
                combined.AddRange(Store.Trust.GetAllTrustedRules(Store.Settings));
                break;

            case RulesFilterTab.Suggested:
                combined.AddRange(Store.Suggestions.GetPendingSuggestions().Select(s => s.ToSuggestedRule()));
                break;

            case RulesFilterTab.Recent24Hours:
            {
                DateTimeOffset cutoff = nowUtc - TimeSpan.FromHours(24);
                combined.AddRange(Store.Rules.Rules.Where(r => r.CreatedAtUtc >= cutoff));
                combined.AddRange(Store.Trust.GetAllTrustedRules(Store.Settings).Where(r => r.CreatedAtUtc >= cutoff));
                break;
            }

            case RulesFilterTab.Disabled:
                combined.AddRange(Store.Rules.Rules.Where(r => !r.Enabled));
                combined.AddRange(Store.Trust.GetAllTrustedRules(Store.Settings).Where(r => !r.Enabled));
                break;
        }

        if (!string.IsNullOrWhiteSpace(searchQuery))
        {
            string q = searchQuery.Trim();
            combined = combined.Where(r => MatchesRuleSearch(r, q)).ToList();
        }

        return combined;
    }

    public IReadOnlyList<LockdownCandidate> GetLockdownCandidates(DateTimeOffset nowUtc)
    {
        IReadOnlyList<ObservedActivityProgram> observed =
            Activity.GetObservedProgramsForLockdown(Store.Edition, nowUtc);
        GateState state = Store.BuildDecisionState(Engine.QuietPeriods, Engine.OpenPromptPrograms);
        return LockdownCandidates.Build(observed, state, nowUtc);
    }

    private bool MatchesRuleSearch(Rule rule, string query)
    {
        if (rule.Destination.CanonicalString.Contains(query, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (rule.Port is { } p && p.ToString().Contains(query, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (rule.Action.ToString().Contains(query, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (rule.Program.ToString().Contains(query, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (rule.Program.Program is { } prog)
        {
            foreach (string loc in Store.Programs.GetRememberedLocations(prog))
            {
                if (loc.Contains(query, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
