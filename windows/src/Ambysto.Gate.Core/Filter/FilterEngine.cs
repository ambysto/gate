using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Store;

namespace Ambysto.Gate.Core.Filter;

public enum PromptDestinationChoice
{
    AnyDestination,
    OnlyThisDestinationAndPort,
}

public enum PromptDurationChoice
{
    ThisConnectionOnly,
    UntilThisAppQuits,
    Always,
    UntilChosenTime,
}

public sealed record PromptAnswer(
    RuleAction Action,
    PromptDestinationChoice DestinationChoice = PromptDestinationChoice.AnyDestination,
    bool IncludeChildProcesses = false,
    PromptDurationChoice DurationChoice = PromptDurationChoice.Always,
    DateTimeOffset? ChosenTimeUtc = null);

public sealed record ResolvedWaitingConnection(
    ConnectionAttempt Connection,
    DecisionResult Decision);

public sealed record PromptViewSnapshot(
    ProgramIdentity Program,
    ConnectionAttempt LeadConnection,
    IReadOnlyList<ConnectionAttempt> WaitingConnections,
    int AdditionalDestinationCount,
    DateTimeOffset FirstArrivalUtc,
    DateTimeOffset DeadlineUtc,
    TimeSpan RemainingTime,
    RuleAction TimeoutAction,
    bool IsAnotherCopyOfApp,
    string? AnotherCopyNotice,
    LastHourStats LastHour);

public sealed record PromptBoard(
    int WaitingAppsCount,
    PromptViewSnapshot? TopPrompt,
    IReadOnlyList<PromptViewSnapshot> StackedPrompts,
    string? LastClosedPromptNotice);

/// <summary>
/// SPEC §5, §6, §14 &amp; §15:
/// Manages per-program waiting connection queues, single-deadline prompt countdowns,
/// 10-minute post-timeout quiet periods, "needs review" marks, re-evaluation on state changes,
/// and deliberate Quit vs crash/session-lock transitions.
/// </summary>
public sealed class FilterEngine
{
    public static readonly TimeSpan QuietPeriodDuration = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan MinChosenTimeAhead = TimeSpan.FromMinutes(1);
    public static readonly TimeSpan MaxChosenTimeAhead = new(0, 23, 59, 0);

    private sealed class WaitingProgramQueue
    {
        public ProgramIdentity Program { get; }
        public DateTimeOffset FirstArrivalUtc { get; }
        public DateTimeOffset DeadlineUtc { get; }
        public ConnectionAttempt FirstLeadConnection { get; private set; }
        public int InitialProcessId { get; }
        public long InitialStartTimeTicks { get; }
        public List<ConnectionAttempt> Waiting { get; } = new();
        public bool SwitchedToAnotherCopy { get; set; }

        public WaitingProgramQueue(
            ProgramIdentity program,
            ConnectionAttempt firstConnection,
            DateTimeOffset firstArrivalUtc,
            DateTimeOffset deadlineUtc)
        {
            Program = program;
            FirstLeadConnection = firstConnection;
            InitialProcessId = (firstConnection.OwningService ?? firstConnection.Process).ProcessId;
            InitialStartTimeTicks = (firstConnection.OwningService ?? firstConnection.Process).StartTimeTicks;
            FirstArrivalUtc = firstArrivalUtc;
            DeadlineUtc = deadlineUtc;
            Waiting.Add(firstConnection);
        }

        public ConnectionAttempt CurrentLead =>
            Waiting.Count > 0 ? Waiting[0] : FirstLeadConnection;

        public void UpdateLeadSnapshotIfNeeded()
        {
            if (Waiting.Count > 0)
            {
                FirstLeadConnection = Waiting[0];
            }
        }
    }

    private readonly Dictionary<ProgramIdentity, WaitingProgramQueue> _queues = new();
    private readonly Dictionary<ProgramIdentity, QuietPeriod> _quietPeriods = new();
    private readonly HashSet<ProgramIdentity> _needsReviewPrograms = new();

    public RuleStore Store { get; }
    public ActivityStore Activity { get; }
    public DisplayNameCache DisplayCache { get; }
    public RecentActivity Recent { get; }
    public IReverseResolver ReverseResolver { get; }

    public bool IsChannelOpen { get; private set; } = true;
    public string? LastClosedPromptNotice { get; private set; }

    public PromptDestinationChoice RememberedDestinationChoice { get; private set; } =
        PromptDestinationChoice.AnyDestination;
    public bool RememberedIncludeChildren { get; private set; }
    public PromptDurationChoice RememberedDurationChoice { get; private set; } =
        PromptDurationChoice.Always;
    public DateTimeOffset? RememberedChosenTimeUtc { get; private set; }

    public IReadOnlySet<ProgramIdentity> NeedsReviewPrograms => _needsReviewPrograms;
    public IReadOnlyDictionary<ProgramIdentity, QuietPeriod> QuietPeriods => _quietPeriods;
    public IReadOnlySet<ProgramIdentity> OpenPromptPrograms => _queues.Keys.ToHashSet();

    public FilterEngine(
        RuleStore store,
        ActivityStore? activity = null,
        DisplayNameCache? displayCache = null,
        RecentActivity? recent = null,
        IReverseResolver? reverseResolver = null)
    {
        Store = store ?? throw new ArgumentNullException(nameof(store));
        Activity = activity ?? new ActivityStore();
        DisplayCache = displayCache ?? new DisplayNameCache();
        Recent = recent ?? new RecentActivity();
        ReverseResolver = reverseResolver ?? NullReverseResolver.Instance;

        Store.StateChanged += OnStoreStateChanged;
    }

    public DecisionResult HandleNewConnection(
        ConnectionAttempt connection,
        DateTimeOffset nowUtc,
        long initialBytesIn = 0,
        long initialBytesOut = 0)
    {
        ArgumentNullException.ThrowIfNull(connection);

        // Expire timed rules and quiet periods before deciding
        Store.ExpireTimedRules(nowUtc);
        PruneExpiredQuietPeriods(nowUtc);
        Store.CheckEndOfWatch(nowUtc);

        // Record provided name in the display-only cache (never used for matching!)
        if (!string.IsNullOrWhiteSpace(connection.ProvidedName))
        {
            DisplayCache.RecordObservedName(connection.RemoteIp, connection.ProvidedName, nowUtc);
        }

        // If channel to Gate app is closed, session cannot ask owner (step 14)
        SessionState effectiveSession = IsChannelOpen
            ? Store.Session
            : Store.Session with { IsAppRunning = false };

        GateState state = Store.BuildDecisionState(_quietPeriods, OpenPromptPrograms) with
        {
            Session = effectiveSession,
        };

        DecisionResult decision = DecisionEngine.Decide(connection, state, nowUtc);
        Store.ApplyDecisionSideEffects(decision, nowUtc);

        foreach (DecisionEffect effect in decision.SideEffects)
        {
            if (effect.Kind == DecisionEffectKind.MarkNeedsReview)
            {
                _needsReviewPrograms.Add(effect.Program);
            }
        }

        if (decision.Verdict is DecisionVerdict.Ask or DecisionVerdict.JoinQueue)
        {
            EnqueueWaitingConnection(decision.AttributedProgram, connection, nowUtc);
            return decision;
        }

        RecordResolvedConnection(connection, decision, initialBytesIn, initialBytesOut, nowUtc);
        return decision;
    }

    public IReadOnlyList<ResolvedWaitingConnection> AnswerPrompt(
        ProgramIdentity program,
        PromptAnswer answer,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        ArgumentNullException.ThrowIfNull(answer);

        if (!_queues.TryGetValue(program, out WaitingProgramQueue? queue))
        {
            return Array.Empty<ResolvedWaitingConnection>();
        }

        ConnectionAttempt lead = queue.CurrentLead;
        ProcessSnapshot leadProc = lead.OwningService ?? lead.Process;

        ValidatePromptAnswer(leadProc, answer, nowUtc);

        // Remember user choices globally (§6 line 101)
        RememberedDestinationChoice = answer.DurationChoice == PromptDurationChoice.ThisConnectionOnly
            ? RememberedDestinationChoice
            : answer.DestinationChoice;
        RememberedIncludeChildren = answer.DurationChoice == PromptDurationChoice.ThisConnectionOnly
            ? RememberedIncludeChildren
            : answer.IncludeChildProcesses;
        RememberedDurationChoice = answer.DurationChoice;
        if (answer.DurationChoice == PromptDurationChoice.UntilChosenTime && answer.ChosenTimeUtc.HasValue)
        {
            RememberedChosenTimeUtc = answer.ChosenTimeUtc;
        }

        var resolved = new List<ResolvedWaitingConnection>();

        if (answer.DurationChoice == PromptDurationChoice.ThisConnectionOnly)
        {
            // SPEC §6 line 104 & 121:
            // "This connection only": no rule and no journal entry; applies to all waiting connections
            // to the same destination and port from the same process.
            string? leadName = lead.ProvidedName;
            IpAddressValue leadIp = lead.RemoteIp;
            ushort leadPort = lead.RemotePort;
            int leadPid = leadProc.ProcessId;
            long leadTicks = leadProc.StartTimeTicks;

            var matching = queue.Waiting.Where(c =>
            {
                ProcessSnapshot p = c.OwningService ?? c.Process;
                if (p.ProcessId != leadPid || p.StartTimeTicks != leadTicks || c.RemotePort != leadPort)
                {
                    return false;
                }

                if (!string.IsNullOrWhiteSpace(leadName) || !string.IsNullOrWhiteSpace(c.ProvidedName))
                {
                    return string.Equals(leadName, c.ProvidedName, StringComparison.OrdinalIgnoreCase);
                }

                return c.RemoteIp == leadIp;
            }).ToList();

            foreach (ConnectionAttempt conn in matching)
            {
                queue.Waiting.Remove(conn);
                var singleResult = new DecisionResult(
                    Verdict: answer.Action == RuleAction.Allow ? DecisionVerdict.Allow : DecisionVerdict.Block,
                    Step: DecisionStep.Step16Ask,
                    Reason: "this connection only",
                    AttributedProcess: conn.OwningService ?? conn.Process,
                    AttributedProgram: program,
                    AppliedAction: answer.Action);
                RecordResolvedConnection(conn, singleResult, 0, 0, nowUtc);
                resolved.Add(new ResolvedWaitingConnection(conn, singleResult));
            }

            if (queue.Waiting.Count == 0)
            {
                _queues.Remove(program);
            }
            else
            {
                queue.UpdateLeadSnapshotIfNeeded();
            }

            // Re-evaluate remaining waiting connections across all queues
            resolved.AddRange(ReEvaluateAllWaitingQueues(nowUtc, fromUserRuleChange: false));
            return resolved;
        }

        // Build rule from prompt choice (§6 line 98–106)
        DestinationPattern ruleDest;
        ushort? rulePort;
        if (answer.DestinationChoice == PromptDestinationChoice.OnlyThisDestinationAndPort)
        {
            // SPEC §6 line 98: "This destination" stores the name ONLY if it was provided with the connection;
            // otherwise it stores the IP (never a display-cache or reverse name).
            if (!string.IsNullOrWhiteSpace(lead.ProvidedName) &&
                HostNameValue.TryParse(lead.ProvidedName, out HostNameValue host))
            {
                ruleDest = DestinationPattern.ExactName(host);
            }
            else
            {
                ruleDest = DestinationPattern.SingleIp(lead.RemoteIp);
            }

            rulePort = lead.RemotePort;
        }
        else
        {
            ruleDest = DestinationPattern.Any;
            rulePort = null;
        }

        RuleDuration duration = answer.DurationChoice switch
        {
            PromptDurationChoice.UntilThisAppQuits =>
                RuleDuration.UntilQuit(leadProc.ProcessId, leadProc.StartTimeTicks),
            PromptDurationChoice.UntilChosenTime =>
                RuleDuration.UntilTime(answer.ChosenTimeUtc!.Value),
            _ => RuleDuration.Always,
        };

        var rule = new Rule(
            id: Guid.NewGuid(),
            program: ProgramTarget.ForProgram(program),
            destination: ruleDest,
            port: rulePort,
            protocol: RuleProtocol.Any,
            action: answer.Action,
            scope: answer.IncludeChildProcesses ? RuleScope.AppAndChildren : RuleScope.App,
            duration: duration,
            origin: RuleOrigin.User,
            enabled: true,
            createdAtUtc: nowUtc,
            note: null);

        // Clear any quiet period and "needs review" mark for this program (§5 step 15 & §6 line 108)
        _quietPeriods.Remove(program);
        _needsReviewPrograms.Remove(program);

        // If all waiting connections in this queue had already given up before the user answered (§6 line 125),
        // close the prompt now that the rule is created.
        if (queue.Waiting.Count == 0)
        {
            _queues.Remove(program);
        }

        // Saving the rule triggers StateChanged -> ReEvaluateAllWaitingQueues, so capture resolved items
        _pendingReEvaluationCapture = new List<ResolvedWaitingConnection>();
        try
        {
            Store.SaveRule(rule, nowUtc);
            if (_queues.TryGetValue(program, out WaitingProgramQueue? remainingQueue) &&
                answer.DurationChoice == PromptDurationChoice.UntilThisAppQuits &&
                remainingQueue.Waiting.Count > 0)
            {
                remainingQueue.SwitchedToAnotherCopy = true;
            }

            resolved.AddRange(_pendingReEvaluationCapture);
        }
        finally
        {
            _pendingReEvaluationCapture = null;
        }

        return resolved;
    }

    private List<ResolvedWaitingConnection>? _pendingReEvaluationCapture;

    /// <summary>
    /// SPEC §6 line 125 &amp; §15 line 229:
    /// Discards a waiting connection because the connecting app abandoned it, recording "app gave up".
    /// The prompt stays open for the program's other waiting connections and for creating a rule;
    /// if every waiting connection gave up before the deadline, the prompt stays until the deadline.
    /// </summary>
    public bool ConnectionGaveUp(Guid connectionId, DateTimeOffset nowUtc)
    {
        foreach (WaitingProgramQueue queue in _queues.Values)
        {
            int idx = queue.Waiting.FindIndex(c => c.Id == connectionId);
            if (idx >= 0)
            {
                ConnectionAttempt conn = queue.Waiting[idx];
                queue.Waiting.RemoveAt(idx);
                string display = FormatDisplayDestination(conn, nowUtc);
                Activity.RecordAppGaveUp(conn, display, nowUtc);
                queue.UpdateLeadSnapshotIfNeeded();
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Advances time: expires timed rules, resolves any prompt queues whose deadline has arrived,
    /// starts 10-minute quiet periods and "needs review" marks, and checks end-of-Watch.
    /// </summary>
    public IReadOnlyList<ResolvedWaitingConnection> Tick(DateTimeOffset nowUtc)
    {
        IReadOnlyList<Rule> expiredRules = Store.ExpireTimedRules(nowUtc);
        PruneExpiredQuietPeriods(nowUtc);
        Store.CheckEndOfWatch(nowUtc);

        var resolved = new List<ResolvedWaitingConnection>();

        if (expiredRules.Count > 0)
        {
            resolved.AddRange(ReEvaluateAllWaitingQueues(nowUtc, fromUserRuleChange: false));
        }

        List<WaitingProgramQueue> expiredQueues = _queues.Values
            .Where(q => nowUtc >= q.DeadlineUtc)
            .OrderBy(q => q.DeadlineUtc)
            .ToList();

        foreach (WaitingProgramQueue queue in expiredQueues)
        {
            _queues.Remove(queue.Program);

            RuleAction timeoutAction = Store.Settings.TimeoutAction;
            foreach (ConnectionAttempt conn in queue.Waiting)
            {
                var timeoutResult = new DecisionResult(
                    Verdict: DecisionVerdict.TimedOut,
                    Step: DecisionStep.Step15QuietPeriodTimedOut,
                    Reason: "timed out",
                    AttributedProcess: conn.OwningService ?? conn.Process,
                    AttributedProgram: queue.Program,
                    AppliedAction: timeoutAction,
                    ActivityLabel: "timed out");
                RecordResolvedConnection(conn, timeoutResult, 0, 0, nowUtc);
                resolved.Add(new ResolvedWaitingConnection(conn, timeoutResult));
            }

            // Start 10-minute quiet period and "needs review" mark (also when all connections gave up before deadline, §15 line 229)
            _quietPeriods[queue.Program] = new QuietPeriod(
                Program: queue.Program,
                ExpiresAtUtc: nowUtc + QuietPeriodDuration,
                Action: timeoutAction);
            _needsReviewPrograms.Add(queue.Program);
        }

        return resolved;
    }

    public IReadOnlyList<ResolvedWaitingConnection> Pause(PauseState pauseState, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(pauseState);
        Store.Pause = pauseState;

        // SPEC §6 line 110: Pause resolves every waiting connection as allowed and closes all prompts.
        return ResolveAllWaitingAsPaused(nowUtc);
    }

    public void Resume(DateTimeOffset nowUtc)
    {
        Store.Pause = PauseState.None;
    }

    /// <summary>
    /// SPEC §4, §5 line 90 &amp; §6 line 116:
    /// Deliberate Quit switches filtering off until the owner's next login (or opening Gate by hand)
    /// and resolves any waiting connections as "Gate paused".
    /// </summary>
    public IReadOnlyList<ResolvedWaitingConnection> QuitApp(DateTimeOffset nowUtc)
    {
        Store.Pause = PauseState.QuitUntilNextLogin;
        return ResolveAllWaitingAsPaused(nowUtc);
    }

    /// <summary>
    /// SPEC §15 line 226 &amp; 263:
    /// Opening Gate by hand after Quit, or the owner logging in, turns filtering back on immediately.
    /// ("Pause until re-enabled" survives restarts and is not cleared here.)
    /// </summary>
    public void OwnerLoggedIn(DateTimeOffset nowUtc)
    {
        if (Store.Pause.Kind == PauseKind.QuitUntilNextLogin)
        {
            Store.Pause = PauseState.None;
        }

        Store.Session = Store.Session with
        {
            IsUserLoggedIn = true,
            IsOwnerSessionActive = true,
        };

        Store.CheckEndOfWatch(nowUtc);
        if (Store.EndOfWatchMissedMark && Store.Session.CanAskOwner)
        {
            Store.OpenMissedEndOfWatchIfAny();
        }
    }

    public void OpenGateByHand(DateTimeOffset nowUtc)
    {
        if (Store.Pause.Kind == PauseKind.QuitUntilNextLogin)
        {
            Store.Pause = PauseState.None;
        }

        Store.Session = Store.Session with { IsAppRunning = true };
        IsChannelOpen = true;
    }

    /// <summary>
    /// SPEC §6 line 116 &amp; §15 line 218:
    /// Screen lock, fast user switching, owner logout, or lost channel to Gate app resolves all waiting
    /// connections at once as "allowed while nobody could be asked" (step 14, never the timeout action),
    /// closes prompts, starts no quiet period, and marks programs "needs review".
    /// </summary>
    public IReadOnlyList<ResolvedWaitingConnection> UpdateSessionState(
        SessionState newSession,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(newSession);
        Store.Session = newSession;

        if (!newSession.CanAskOwner)
        {
            return ResolveAllWaitingNobodyCouldBeAsked(nowUtc);
        }

        Store.CheckEndOfWatch(nowUtc);
        if (Store.EndOfWatchMissedMark)
        {
            Store.OpenMissedEndOfWatchIfAny();
        }

        return Array.Empty<ResolvedWaitingConnection>();
    }

    public IReadOnlyList<ResolvedWaitingConnection> SetChannelOpen(bool open, DateTimeOffset nowUtc)
    {
        IsChannelOpen = open;
        if (!open)
        {
            return ResolveAllWaitingNobodyCouldBeAsked(nowUtc);
        }

        return Array.Empty<ResolvedWaitingConnection>();
    }

    /// <summary>
    /// SPEC §15 line 265: Dismissing a "needs review" mark clears the mark without ending the 10-minute quiet period.
    /// </summary>
    public bool DismissNeedsReview(ProgramIdentity program)
    {
        ArgumentNullException.ThrowIfNull(program);
        return _needsReviewPrograms.Remove(program);
    }

    public void RestoreCrashInFlightNeedsReview(IEnumerable<ProgramIdentity> programs)
    {
        ArgumentNullException.ThrowIfNull(programs);
        foreach (ProgramIdentity prog in programs)
        {
            _needsReviewPrograms.Add(prog);
        }
    }

    public PromptDurationChoice GetPreselectedDuration(ProcessSnapshot process, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(process);

        // SPEC §6 line 101: If the connecting app's file was deleted while it runs,
        // only "this connection only" and "until this app quits" are available and the latter is preselected.
        if (process.ExecutableDeletedWhileRunning)
        {
            return PromptDurationChoice.UntilThisAppQuits;
        }

        if (RememberedDurationChoice == PromptDurationChoice.UntilChosenTime)
        {
            // SPEC §15 line 228 & 250: preselected again only if Pro and still 1 min to 23 h 59 min ahead, else "always".
            if (Store.Edition == GateEdition.Pro &&
                RememberedChosenTimeUtc is { } chosen &&
                IsChosenTimeWithinWindow(chosen, nowUtc))
            {
                return PromptDurationChoice.UntilChosenTime;
            }

            return PromptDurationChoice.Always;
        }

        return RememberedDurationChoice;
    }

    public static bool IsChosenTimeWithinWindow(DateTimeOffset chosenTimeUtc, DateTimeOffset nowUtc)
    {
        TimeSpan delta = chosenTimeUtc - nowUtc;
        return delta >= MinChosenTimeAhead && delta <= MaxChosenTimeAhead;
    }

    public PromptBoard GetPromptBoard(DateTimeOffset nowUtc)
    {
        List<PromptViewSnapshot> snapshots = _queues.Values
            .OrderBy(q => q.DeadlineUtc)
            .ThenBy(q => q.FirstArrivalUtc)
            .Select(q =>
            {
                ConnectionAttempt lead = q.CurrentLead;
                ProcessSnapshot leadProc = lead.OwningService ?? lead.Process;
                int distinctDestinations = q.Waiting
                    .Select(c => $"{c.ProvidedName ?? c.RemoteIp.CanonicalString}:{c.RemotePort}")
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Count();
                int extraDestinations = Math.Max(0, distinctDestinations - 1);

                bool anotherCopy = q.SwitchedToAnotherCopy ||
                                   leadProc.ProcessId != q.InitialProcessId ||
                                   leadProc.StartTimeTicks != q.InitialStartTimeTicks;
                string? copyNotice = anotherCopy
                    ? $"another copy of {leadProc.ExecutableName} (process id {leadProc.ProcessId})"
                    : null;

                TimeSpan remaining = q.DeadlineUtc > nowUtc
                    ? q.DeadlineUtc - nowUtc
                    : TimeSpan.Zero;

                return new PromptViewSnapshot(
                    Program: q.Program,
                    LeadConnection: lead,
                    WaitingConnections: q.Waiting.ToList(),
                    AdditionalDestinationCount: extraDestinations,
                    FirstArrivalUtc: q.FirstArrivalUtc,
                    DeadlineUtc: q.DeadlineUtc,
                    RemainingTime: remaining,
                    TimeoutAction: Store.Settings.TimeoutAction,
                    IsAnotherCopyOfApp: anotherCopy,
                    AnotherCopyNotice: copyNotice,
                    LastHour: Recent.GetLastHourStats(q.Program, nowUtc));
            })
            .ToList();

        return new PromptBoard(
            WaitingAppsCount: snapshots.Count,
            TopPrompt: snapshots.FirstOrDefault(),
            StackedPrompts: snapshots,
            LastClosedPromptNotice: LastClosedPromptNotice);
    }

    private void OnStoreStateChanged()
    {
        // Sync quiet periods and needs-review marks if a rule was added for a program (§5 step 15 & §6 line 108)
        foreach (Rule rule in Store.Rules.Rules)
        {
            if (rule.Enabled && rule.Program.Kind == ProgramTargetKind.Program && rule.Program.Program is { } prog)
            {
                _quietPeriods.Remove(prog);
                _needsReviewPrograms.Remove(prog);
            }
        }

        IReadOnlyList<ResolvedWaitingConnection> resolved =
            ReEvaluateAllWaitingQueues(DateTimeOffset.UtcNow, fromUserRuleChange: true);
        _pendingReEvaluationCapture?.AddRange(resolved);
    }

    public IReadOnlyList<ResolvedWaitingConnection> ReEvaluateAllWaitingQueues(
        DateTimeOffset nowUtc,
        bool fromUserRuleChange = true)
    {
        if (_queues.Count == 0)
        {
            return Array.Empty<ResolvedWaitingConnection>();
        }

        var resolved = new List<ResolvedWaitingConnection>();
        List<ProgramIdentity> programs = _queues.Keys.ToList();

        foreach (ProgramIdentity prog in programs)
        {
            if (!_queues.TryGetValue(prog, out WaitingProgramQueue? queue))
            {
                continue;
            }

            var remaining = new List<ConnectionAttempt>();
            foreach (ConnectionAttempt conn in queue.Waiting)
            {
                // Evaluate without this program in OpenPromptPrograms so step 16 returns Ask if still undecided
                GateState state = Store.BuildDecisionState(_quietPeriods, new HashSet<ProgramIdentity>());
                DecisionResult reEval = DecisionEngine.Decide(conn, state, nowUtc);
                Store.ApplyDecisionSideEffects(reEval, nowUtc);

                if (reEval.Verdict is DecisionVerdict.Allow or DecisionVerdict.Block or DecisionVerdict.TimedOut)
                {
                    RecordResolvedConnection(conn, reEval, 0, 0, nowUtc);
                    resolved.Add(new ResolvedWaitingConnection(conn, reEval));
                }
                else
                {
                    remaining.Add(conn);
                }
            }

            if (remaining.Count == 0)
            {
                if (queue.Waiting.Count > 0)
                {
                    _queues.Remove(prog);
                    if (fromUserRuleChange)
                    {
                        LastClosedPromptNotice = "Decided by your rule";
                    }
                }
            }
            else
            {
                queue.Waiting.Clear();
                queue.Waiting.AddRange(remaining);
                queue.UpdateLeadSnapshotIfNeeded();
            }
        }

        return resolved;
    }

    private void EnqueueWaitingConnection(
        ProgramIdentity program,
        ConnectionAttempt connection,
        DateTimeOffset nowUtc)
    {
        if (!_queues.TryGetValue(program, out WaitingProgramQueue? queue))
        {
            DateTimeOffset deadline = nowUtc + Store.Settings.PromptTimeout;
            queue = new WaitingProgramQueue(program, connection, nowUtc, deadline);
            _queues[program] = queue;
        }
        else
        {
            queue.Waiting.Add(connection);
        }
    }

    private IReadOnlyList<ResolvedWaitingConnection> ResolveAllWaitingAsPaused(DateTimeOffset nowUtc)
    {
        var resolved = new List<ResolvedWaitingConnection>();
        List<WaitingProgramQueue> all = _queues.Values.ToList();
        _queues.Clear();

        foreach (WaitingProgramQueue queue in all)
        {
            foreach (ConnectionAttempt conn in queue.Waiting)
            {
                var res = new DecisionResult(
                    Verdict: DecisionVerdict.Allow,
                    Step: DecisionStep.Step1PausedOrSetupIncomplete,
                    Reason: "Gate paused",
                    AttributedProcess: conn.OwningService ?? conn.Process,
                    AttributedProgram: queue.Program,
                    AppliedAction: RuleAction.Allow,
                    ActivityLabel: "Gate paused");
                RecordResolvedConnection(conn, res, 0, 0, nowUtc);
                resolved.Add(new ResolvedWaitingConnection(conn, res));
            }
        }

        return resolved;
    }

    private IReadOnlyList<ResolvedWaitingConnection> ResolveAllWaitingNobodyCouldBeAsked(DateTimeOffset nowUtc)
    {
        var resolved = new List<ResolvedWaitingConnection>();
        List<WaitingProgramQueue> all = _queues.Values.ToList();
        _queues.Clear();

        foreach (WaitingProgramQueue queue in all)
        {
            _needsReviewPrograms.Add(queue.Program);
            foreach (ConnectionAttempt conn in queue.Waiting)
            {
                var res = new DecisionResult(
                    Verdict: DecisionVerdict.Allow,
                    Step: DecisionStep.Step14AllowedWhileNobodyCouldBeAsked,
                    Reason: "allowed while nobody could be asked",
                    AttributedProcess: conn.OwningService ?? conn.Process,
                    AttributedProgram: queue.Program,
                    AppliedAction: RuleAction.Allow,
                    ActivityLabel: "allowed while nobody could be asked",
                    Effects: [new DecisionEffect(DecisionEffectKind.MarkNeedsReview, queue.Program)]);
                RecordResolvedConnection(conn, res, 0, 0, nowUtc);
                resolved.Add(new ResolvedWaitingConnection(conn, res));
            }
        }

        return resolved;
    }

    private void ValidatePromptAnswer(
        ProcessSnapshot leadProcess,
        PromptAnswer answer,
        DateTimeOffset nowUtc)
    {
        if (leadProcess.ExecutableDeletedWhileRunning &&
            answer.DurationChoice is PromptDurationChoice.Always or PromptDurationChoice.UntilChosenTime)
        {
            throw new InvalidOperationException(
                "Only 'this connection only' and 'until this app quits' are available when the executable file was deleted while running.");
        }

        if (answer.DurationChoice == PromptDurationChoice.UntilChosenTime)
        {
            if (Store.Edition == GateEdition.Free)
            {
                throw new InvalidOperationException("'Until a chosen time' is a Pro option.");
            }

            if (answer.ChosenTimeUtc is not { } chosen || !IsChosenTimeWithinWindow(chosen, nowUtc))
            {
                throw new ArgumentOutOfRangeException(
                    nameof(answer),
                    "Chosen time must be between 1 minute and 23 hours 59 minutes ahead.");
            }
        }
    }

    private void RecordResolvedConnection(
        ConnectionAttempt connection,
        DecisionResult decision,
        long bytesIn,
        long bytesOut,
        DateTimeOffset nowUtc)
    {
        string display = FormatDisplayDestination(connection, nowUtc);
        Recent.Record(decision.AttributedProgram, bytesIn + bytesOut, nowUtc);
        Activity.RecordConnection(connection, decision, display, bytesIn, bytesOut, nowUtc);
    }

    public string FormatDisplayDestination(ConnectionAttempt connection, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (!string.IsNullOrWhiteSpace(connection.ProvidedName))
        {
            return connection.ProvidedName.Trim();
        }

        if (DisplayCache.GetMostRecentName(connection.RemoteIp, nowUtc) is { } cached)
        {
            return $"{cached} (seen earlier)";
        }

        if (ReverseResolver.TryResolveReverseName(connection.RemoteIp) is { } rev)
        {
            return rev;
        }

        return connection.RemoteIp.CanonicalString;
    }

    private void PruneExpiredQuietPeriods(DateTimeOffset nowUtc)
    {
        List<ProgramIdentity> expired = _quietPeriods
            .Where(kv => !kv.Value.IsActiveAt(nowUtc))
            .Select(kv => kv.Key)
            .ToList();

        foreach (ProgramIdentity prog in expired)
        {
            _quietPeriods.Remove(prog);
        }
    }
}
