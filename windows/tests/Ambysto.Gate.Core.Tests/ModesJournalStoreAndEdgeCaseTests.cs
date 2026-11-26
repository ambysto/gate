using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Ambysto.Gate.Core.AppModel;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Filter;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Licensing;
using Ambysto.Gate.Core.Modes;
using Ambysto.Gate.Core.Network;
using Ambysto.Gate.Core.Prompt;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Simulation;
using Ambysto.Gate.Core.Store;
using Ambysto.Gate.Core.Trust;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Ambysto.Gate.Core.Tests;

[TestClass]
public sealed class ModesJournalStoreAndEdgeCaseTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 25, 14, 0, 0, TimeSpan.Zero);

    private static ProcessSnapshot MakeApp(
        string name,
        string signingId,
        int pid = 100,
        long ticks = 10,
        ProcessAccountKind account = ProcessAccountKind.Owner) =>
        new(
            processId: pid,
            startTimeTicks: ticks,
            path: $@"C:\Apps\{name}\{name}.exe",
            signature: ProgramSignature.DeveloperId(signingId, "TEAM1", "Acme"),
            accountKind: account,
            executableName: $"{name}.exe");

    [TestMethod]
    public void WatchSuggestions_OnePerNormalApp_Top10ForExcludedToolWith11thPromoted_DismissedNeverReturns_AcceptAllJournaled_AndEndOfWatchLimits()
    {
        var sim = new FlowSimulator(new FakeClock(Now));
        sim.Store.CompleteInitialSetup(new GateSettings { WatchDays = 7 }, Array.Empty<ProgramIdentity>(), Now);

        ProcessSnapshot normalApp = MakeApp("Notes", "com.acme.notes");
        var curlTool = new ProcessSnapshot(
            processId: 200,
            startTimeTicks: 20,
            path: @"C:\Windows\System32\curl.exe",
            signature: ProgramSignature.DeveloperId("com.haxx.curl", "CURL_TEAM", "cURL"),
            isAppBundle: false,
            executableName: "curl.exe");

        // 1. Normal app connecting to 3 different destinations produces only 1 pending suggestion (Any destination, Any port, Allow, Always)
        sim.Connect(normalApp, "93.184.216.34", 443, providedName: "one.example.com");
        sim.Connect(normalApp, "93.184.216.35", 443, providedName: "two.example.com");
        sim.Connect(normalApp, "93.184.216.36", 8443, providedName: "three.example.com");

        List<SuggestionRecord> normalPending = sim.Store.Suggestions.GetPendingSuggestions()
            .Where(s => s.Key.Program == normalApp.Identity)
            .ToList();
        Assert.AreEqual(1, normalPending.Count);
        Assert.AreEqual(DestinationPatternKind.Any, normalPending[0].Key.Destination.Kind);
        Assert.IsNull(normalPending[0].Key.Port);
        Assert.AreEqual(3, normalPending[0].ConnectionCount);

        // 2. Excluded tool connecting to 11 destinations with decreasing frequency (dest1 = 11 times .. dest11 = 1 time)
        for (int i = 1; i <= 11; i++)
        {
            int count = 12 - i;
            string host = $"dest{i}.example.com";
            for (int c = 0; c < count; c++)
            {
                sim.Connect(curlTool, $"198.51.100.{i}", 443, providedName: host);
            }
        }

        List<SuggestionRecord> curlPending = sim.Store.Suggestions.GetPendingSuggestions()
            .Where(s => s.Key.Program == curlTool.Identity)
            .ToList();
        Assert.AreEqual(10, curlPending.Count);
        Assert.IsFalse(curlPending.Any(s => s.Key.Destination.ToString() == "dest11.example.com"));

        // Dismissing one of the top 10 promotes the 11th destination into the visible top 10, and dismissed never returns
        SuggestionRecord dest1Rec = curlPending.First(s => s.Key.Destination.ToString() == "dest1.example.com");
        Assert.IsTrue(sim.Store.DismissSuggestion(dest1Rec.Id, sim.Clock.UtcNow));

        // Connect again to dest1 -> must not come back
        sim.Connect(curlTool, "198.51.100.1", 443, providedName: "dest1.example.com");

        List<SuggestionRecord> curlAfterDismiss = sim.Store.Suggestions.GetPendingSuggestions()
            .Where(s => s.Key.Program == curlTool.Identity)
            .ToList();
        Assert.AreEqual(10, curlAfterDismiss.Count);
        Assert.IsFalse(curlAfterDismiss.Any(s => s.Key.Destination.ToString() == "dest1.example.com"));
        Assert.IsTrue(curlAfterDismiss.Any(s => s.Key.Destination.ToString() == "dest11.example.com"));

        // 3. AcceptAllSuggestions is a single journaled change
        int journalBeforeAcceptAll = sim.Store.Journal.AllEntries.Count;
        IReadOnlyList<Rule> acceptedRules = sim.Store.AcceptAllSuggestions(sim.Clock.UtcNow);
        Assert.AreEqual(11, acceptedRules.Count); // 1 normal + 10 curl
        Assert.AreEqual(journalBeforeAcceptAll + 1, sim.Store.Journal.AllEntries.Count);
        Assert.AreEqual(ChangeKind.AcceptAllSuggestions, sim.Store.Journal.AllEntries[^1].Kind);
        Assert.AreEqual(0, sim.Store.Suggestions.GetPendingSuggestions().Count);

        // 4. EndOfWatch: max 3 KeepWatching extensions (4 windows total)
        for (int ext = 1; ext <= 3; ext++)
        {
            sim.AdvanceTime(TimeSpan.FromDays(7));
            Assert.IsTrue(sim.Store.EndOfWatchWindowOpen);
            Assert.IsTrue(sim.Store.CanKeepWatching);
            sim.Store.ResolveEndOfWatch(EndOfWatchChoice.KeepWatching, sim.Clock.UtcNow);
            Assert.AreEqual(ext, sim.Store.KeepWatchingCount);
            Assert.IsFalse(sim.Store.EndOfWatchWindowOpen);
        }

        // 4th end-of-Watch window opens, but KeepWatching is no longer allowed
        sim.AdvanceTime(TimeSpan.FromDays(7));
        Assert.IsTrue(sim.Store.EndOfWatchWindowOpen);
        Assert.IsFalse(sim.Store.CanKeepWatching);
        Assert.ThrowsExactly<InvalidOperationException>(() =>
            sim.Store.ResolveEndOfWatch(EndOfWatchChoice.KeepWatching, sim.Clock.UtcNow));

        // Changing WatchDays after setup moves end date from setup date and opens window immediately if passed
        var store2 = new RuleStore();
        store2.CompleteInitialSetup(new GateSettings { WatchDays = 10 }, Array.Empty<ProgramIdentity>(), Now);
        DateTimeOffset day5 = Now.AddDays(5);
        store2.UpdateSettings(store2.Settings with { WatchDays = 3 }, day5);
        Assert.AreEqual(Now.AddDays(3), store2.WatchEndsAtUtc);
        Assert.IsTrue(store2.EndOfWatchWindowOpen);
    }

    [TestMethod]
    public void LockdownCandidates_RespectsEditionWindow_ExcludesActiveAllowOwnBlockAnySystemServicesAndOtherHuman_PreTicksNormalOnly_AndConfirmAndTurnOffWork()
    {
        ProcessSnapshot normalApp = MakeApp("Browser", "com.acme.browser");
        ProcessSnapshot appWithActiveAllow = MakeApp("AllowedApp", "com.acme.allowed");
        ProcessSnapshot appWithUntilQuitOnly = MakeApp("QuitOnlyApp", "com.acme.quitonly");
        ProcessSnapshot appWithDisabledAllow = MakeApp("DisabledAllowApp", "com.acme.disabled");
        ProcessSnapshot appWithProTimedInFree = MakeApp("TimedAllowApp", "com.acme.timed");
        ProcessSnapshot appWithSigInactiveAllow = MakeApp("SigBrokenApp", "com.acme.sigbroken");
        ProcessSnapshot appWithOwnBlockAny = MakeApp("BlockedApp", "com.acme.blocked");
        ProcessSnapshot otherHumanApp = MakeApp("OtherUserApp", "com.acme.other", account: ProcessAccountKind.OtherHuman);
        ProcessSnapshot old3DaysAgoApp = MakeApp("ThreeDaysAgo", "com.acme.old3d");

        var store = new RuleStore();
        store.SaveRule(new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(appWithActiveAllow.Identity),
            DestinationPattern.ExactName("api.example.com"),
            443,
            RuleProtocol.Tcp,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            Now), Now);

        store.SaveRule(new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(appWithUntilQuitOnly.Identity),
            DestinationPattern.Any,
            null,
            RuleProtocol.Any,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.UntilQuit(100, 10),
            RuleOrigin.User,
            true,
            Now), Now);

        store.SaveRule(new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(appWithDisabledAllow.Identity),
            DestinationPattern.Any,
            null,
            RuleProtocol.Any,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            false,
            Now), Now);

        store.SaveRule(new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(appWithProTimedInFree.Identity),
            DestinationPattern.Any,
            null,
            RuleProtocol.Any,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.UntilTime(Now.AddHours(4)),
            RuleOrigin.User,
            true,
            Now), Now);

        store.SaveRule(new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(appWithSigInactiveAllow.Identity),
            DestinationPattern.Any,
            null,
            RuleProtocol.Any,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            Now), Now);
        store.Programs.MarkSignatureInactive(appWithSigInactiveAllow.Identity, true);

        store.SaveRule(new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(appWithOwnBlockAny.Identity),
            DestinationPattern.Any,
            null,
            RuleProtocol.Any,
            RuleAction.Block,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            Now), Now);

        ProgramIdentity pythonToolId = ProgramIdentity.Team("org.python.python", "PY_TEAM");
        ProgramIdentity sysServiceId = ProgramIdentity.SigningId("com.microsoft.windows.svchost");

        var history = new List<ObservedActivityProgram>
        {
            new(normalApp.Identity, "Browser.exe", normalApp.Path, Now.AddHours(-2)),
            new(pythonToolId, "python3.11.exe", @"C:\Python\python3.11.exe", Now.AddHours(-2)),
            new(appWithActiveAllow.Identity, "AllowedApp.exe", appWithActiveAllow.Path, Now.AddHours(-2)),
            new(appWithUntilQuitOnly.Identity, "QuitOnlyApp.exe", appWithUntilQuitOnly.Path, Now.AddHours(-2)),
            new(appWithDisabledAllow.Identity, "DisabledAllowApp.exe", appWithDisabledAllow.Path, Now.AddHours(-2)),
            new(appWithProTimedInFree.Identity, "TimedAllowApp.exe", appWithProTimedInFree.Path, Now.AddHours(-2)),
            new(appWithSigInactiveAllow.Identity, "SigBrokenApp.exe", appWithSigInactiveAllow.Path, Now.AddHours(-2)),
            new(appWithOwnBlockAny.Identity, "BlockedApp.exe", appWithOwnBlockAny.Path, Now.AddHours(-2)),
            new(otherHumanApp.Identity, "OtherUserApp.exe", otherHumanApp.Path, Now.AddHours(-2), AccountKind: ProcessAccountKind.OtherHuman),
            new(sysServiceId, "svchost.exe", @"C:\Windows\System32\svchost.exe", Now.AddHours(-2), IsSystemService: true),
            new(old3DaysAgoApp.Identity, "ThreeDaysAgo.exe", old3DaysAgoApp.Path, Now.AddDays(-3)),
        };

        // In Free edition (24 h window): old3DaysAgoApp is outside window; appWithProTimedInFree IS listed because Pro timed rule doesn't count in Free
        store.Edition = GateEdition.Free;
        IReadOnlyList<LockdownCandidate> freeCandidates = LockdownCandidates.Build(history, store.BuildDecisionState(), Now);

        var freeIds = freeCandidates.Select(c => c.Program).ToHashSet();
        Assert.IsTrue(freeIds.Contains(normalApp.Identity));
        Assert.IsTrue(freeIds.Contains(pythonToolId));
        Assert.IsTrue(freeIds.Contains(appWithUntilQuitOnly.Identity));
        Assert.IsTrue(freeIds.Contains(appWithDisabledAllow.Identity));
        Assert.IsTrue(freeIds.Contains(appWithProTimedInFree.Identity));
        Assert.IsTrue(freeIds.Contains(appWithSigInactiveAllow.Identity));

        Assert.IsFalse(freeIds.Contains(appWithActiveAllow.Identity));
        Assert.IsFalse(freeIds.Contains(appWithOwnBlockAny.Identity));
        Assert.IsFalse(freeIds.Contains(otherHumanApp.Identity));
        Assert.IsFalse(freeIds.Contains(sysServiceId));
        Assert.IsFalse(freeIds.Contains(old3DaysAgoApp.Identity));

        // Normal app is pre-ticked; excluded tool (python3.11) is unticked
        Assert.IsTrue(freeCandidates.Single(c => c.Program == normalApp.Identity).IsPreTicked);
        Assert.IsFalse(freeCandidates.Single(c => c.Program == pythonToolId).IsPreTicked);

        // In Pro edition (7 d window): old3DaysAgoApp IS included, while appWithProTimedInFree has an active timed allow rule so it is excluded!
        store.Edition = GateEdition.Pro;
        IReadOnlyList<LockdownCandidate> proCandidates = LockdownCandidates.Build(history, store.BuildDecisionState(), Now);
        var proIds = proCandidates.Select(c => c.Program).ToHashSet();
        Assert.IsTrue(proIds.Contains(old3DaysAgoApp.Identity));
        Assert.IsFalse(proIds.Contains(appWithProTimedInFree.Identity));

        // ConfirmLockdown is one journaled change; TurnOffLockdown returns to prior mode
        store.ChooseMode(GateMode.Ask, Now);
        int entriesBeforeLockdown = store.Journal.AllEntries.Count;
        IReadOnlyList<Rule> lockdownRules = store.ConfirmLockdown([normalApp.Identity, old3DaysAgoApp.Identity], Now);
        Assert.AreEqual(GateMode.Lockdown, store.Mode);
        Assert.AreEqual(2, lockdownRules.Count);
        Assert.AreEqual(entriesBeforeLockdown + 1, store.Journal.AllEntries.Count);
        Assert.AreEqual(ChangeKind.ConfirmLockdown, store.Journal.AllEntries[^1].Kind);

        store.TurnOffLockdown(Now.AddMinutes(5));
        Assert.AreEqual(GateMode.Ask, store.Mode);
    }

    [TestMethod]
    public void PromptQueues_SingleDeadline_AppGaveUp_ParentWithChildrenReEval_ThisConnectionOnly_AnotherCopy_SessionLoss_Focus_Review_AndBannedWords()
    {
        var sim = new FlowSimulator(new FakeClock(Now));
        sim.Store.ChooseMode(GateMode.Ask, Now);
        sim.Store.UpdateSettings(sim.Store.Settings with { PromptTimeout = TimeSpan.FromSeconds(60) }, Now);

        ProcessSnapshot copy1 = MakeApp("SyncApp", "com.acme.sync", pid: 100, ticks: 1000);
        ProcessSnapshot copy2 = MakeApp("SyncApp", "com.acme.sync", pid: 200, ticks: 2000);

        // 1. Single deadline never restarts when a second connection joins
        DecisionResult r1 = sim.Connect(copy1, "93.184.216.34", 443, providedName: "api1.example.com");
        Assert.AreEqual(DecisionVerdict.Ask, r1.Verdict);
        DateTimeOffset initialDeadline = sim.Engine.GetPromptBoard(sim.Clock.UtcNow).TopPrompt!.DeadlineUtc;
        Assert.AreEqual(Now.AddSeconds(60), initialDeadline);

        sim.AdvanceTime(TimeSpan.FromSeconds(20));
        DecisionResult r2 = sim.Connect(copy2, "93.184.216.35", 443, providedName: "api2.example.com");
        Assert.AreEqual(DecisionVerdict.JoinQueue, r2.Verdict);

        PromptViewSnapshot top = sim.Engine.GetPromptBoard(sim.Clock.UtcNow).TopPrompt!;
        Assert.AreEqual(initialDeadline, top.DeadlineUtc);
        Assert.AreEqual(TimeSpan.FromSeconds(40), top.RemainingTime);
        Assert.AreEqual(1, top.AdditionalDestinationCount);

        // 2. Answering UntilThisAppQuits for copy 1 (pid 100) resolves copy 1 and leaves copy 2 (pid 200) waiting with "another copy of ..."
        IReadOnlyList<ResolvedWaitingConnection> resolvedCopy1 = sim.AnswerPrompt(
            copy1.Identity,
            new PromptAnswer(RuleAction.Allow, PromptDestinationChoice.AnyDestination, false, PromptDurationChoice.UntilThisAppQuits));
        Assert.AreEqual(1, resolvedCopy1.Count);
        Assert.AreEqual(100, resolvedCopy1[0].Connection.Process.ProcessId);

        PromptViewSnapshot remainingCopy2Prompt = sim.Engine.GetPromptBoard(sim.Clock.UtcNow).TopPrompt!;
        Assert.IsNotNull(remainingCopy2Prompt);
        Assert.IsTrue(remainingCopy2Prompt.IsAnotherCopyOfApp);
        Assert.AreEqual("another copy of SyncApp.exe (process id 200)", remainingCopy2Prompt.AnotherCopyNotice);

        // 3. ThisConnectionOnly resolves copy 2 without creating any rule or journal entry
        int rulesBeforeOnce = sim.Store.Rules.Rules.Count;
        int journalBeforeOnce = sim.Store.Journal.AllEntries.Count;
        IReadOnlyList<ResolvedWaitingConnection> resolvedOnce = sim.AnswerPrompt(
            copy2.Identity,
            new PromptAnswer(RuleAction.Allow, PromptDestinationChoice.AnyDestination, false, PromptDurationChoice.ThisConnectionOnly));
        Assert.AreEqual(1, resolvedOnce.Count);
        Assert.AreEqual(rulesBeforeOnce, sim.Store.Rules.Rules.Count);
        Assert.AreEqual(journalBeforeOnce, sim.Store.Journal.AllEntries.Count);
        Assert.AreEqual(0, sim.Engine.GetPromptBoard(sim.Clock.UtcNow).WaitingAppsCount);

        // 4. ConnectionGaveUp: records AppGaveUp, and if all waiting connections give up before deadline, prompt stays until deadline then starts quiet period & needs review
        ProcessSnapshot giveUpApp = MakeApp("FlakyApp", "com.acme.flaky", pid: 300, ticks: 3000);
        var giveUpAttempt = new ConnectionAttempt(
            Guid.NewGuid(),
            giveUpApp,
            IpAddressValue.Parse("93.184.216.40"),
            443,
            RuleProtocol.Tcp,
            "flaky.example.com");
        sim.Connect(giveUpAttempt);
        Assert.IsTrue(sim.ConnectionGaveUp(giveUpAttempt.Id));
        Assert.IsTrue(sim.Activity.AllRawEvents.Any(e => e.ConnectionId == giveUpAttempt.Id && e.Verdict == ActivityVerdict.AppGaveUp));

        // Prompt is still open before deadline even though queue has 0 waiting connections
        Assert.AreEqual(1, sim.Engine.GetPromptBoard(sim.Clock.UtcNow).WaitingAppsCount);
        Assert.IsFalse(sim.Engine.QuietPeriods.ContainsKey(giveUpApp.Identity));

        // At deadline, prompt closes and quiet period + needs review start
        sim.AdvanceTime(TimeSpan.FromSeconds(60));
        Assert.AreEqual(0, sim.Engine.GetPromptBoard(sim.Clock.UtcNow).WaitingAppsCount);
        Assert.IsTrue(sim.Engine.QuietPeriods.ContainsKey(giveUpApp.Identity));
        Assert.IsTrue(sim.Engine.NeedsReviewPrograms.Contains(giveUpApp.Identity));

        // 5. Answering parent prompt with IncludeChildProcesses resolves child's open prompt with "Decided by your rule"
        ProcessSnapshot parentProc = MakeApp("IdeApp", "com.acme.ide", pid: 400, ticks: 4000);
        var childProc = new ProcessSnapshot(
            processId: 401,
            startTimeTicks: 4001,
            path: @"C:\Apps\IdeApp\git-helper.exe",
            signature: ProgramSignature.DeveloperId("com.acme.githelper", "TEAM1", "Acme"),
            ancestors: [new ProcessAncestor(parentProc.Identity, "IdeApp.exe", parentProc.Path, 400, 4000)],
            executableName: "git-helper.exe");

        sim.Connect(parentProc, "93.184.216.50", 443, providedName: "ide.example.com");
        sim.Connect(childProc, "93.184.216.51", 443, providedName: "helper.example.com");
        Assert.AreEqual(2, sim.Engine.GetPromptBoard(sim.Clock.UtcNow).WaitingAppsCount);

        IReadOnlyList<ResolvedWaitingConnection> parentAndChildResolved = sim.AnswerPrompt(
            parentProc.Identity,
            new PromptAnswer(RuleAction.Allow, PromptDestinationChoice.AnyDestination, IncludeChildProcesses: true, PromptDurationChoice.Always));
        Assert.AreEqual(2, parentAndChildResolved.Count);
        Assert.AreEqual(0, sim.Engine.GetPromptBoard(sim.Clock.UtcNow).WaitingAppsCount);
        Assert.AreEqual("Decided by your rule", sim.Engine.LastClosedPromptNotice);

        // 6. Screen lock / channel loss while waiting resolves as "allowed while nobody could be asked" even when TimeoutAction == Block, starts NO quiet period, and marks needs review
        sim.Store.UpdateSettings(sim.Store.Settings with { TimeoutAction = RuleAction.Block }, sim.Clock.UtcNow);
        ProcessSnapshot lockedApp = MakeApp("LockedApp", "com.acme.locked", pid: 600, ticks: 6000);
        sim.Connect(lockedApp, "93.184.216.60", 443, providedName: "locked.example.com");
        Assert.AreEqual(1, sim.Engine.GetPromptBoard(sim.Clock.UtcNow).WaitingAppsCount);

        IReadOnlyList<ResolvedWaitingConnection> lockResolved = sim.Engine.UpdateSessionState(
            new SessionState(IsAppRunning: true, IsUserLoggedIn: true, IsOwnerSessionActive: true, IsScreenLocked: true),
            sim.Clock.UtcNow);
        Assert.AreEqual(1, lockResolved.Count);
        Assert.AreEqual(DecisionVerdict.Allow, lockResolved[0].Decision.Verdict);
        Assert.AreEqual(DecisionStep.Step14AllowedWhileNobodyCouldBeAsked, lockResolved[0].Decision.Step);
        Assert.AreEqual("allowed while nobody could be asked", lockResolved[0].Decision.Reason);
        Assert.IsFalse(sim.Engine.QuietPeriods.ContainsKey(lockedApp.Identity));
        Assert.IsTrue(sim.Engine.NeedsReviewPrograms.Contains(lockedApp.Identity));

        // 7. ReviewSheetModel creates rule with RuleOrigin.FromReview and clears needs review mark
        var reviewSheet = new ReviewSheetModel(
            lockedApp.Identity,
            IpAddressValue.Parse("93.184.216.60"),
            443,
            GateEdition.Free,
            providedName: "locked.example.com")
        {
            DestinationChoice = PromptDestinationChoice.OnlyThisDestinationAndPort,
        };
        Rule reviewRule = reviewSheet.SaveFromReview(sim.Engine, RuleAction.Block, sim.Clock.UtcNow);
        Assert.AreEqual(RuleOrigin.FromReview, reviewRule.Origin);
        Assert.AreEqual("locked.example.com", reviewRule.Destination.ToString());
        Assert.IsFalse(sim.Engine.NeedsReviewPrograms.Contains(lockedApp.Identity));

        // 8. PromptFocus never steals focus, Enter/Escape do nothing, A/B work only after click or Ctrl+Alt+G
        var focus = new PromptFocus();
        focus.OnPromptShownNonActivating();
        Assert.IsFalse(focus.IsFocusedByUser);
        Assert.IsFalse(focus.HasDefaultButton);
        Assert.IsFalse(focus.TryHandleKey(PromptKeyInput.KeyA, out _));
        Assert.IsFalse(focus.TryHandleKey(PromptKeyInput.KeyB, out _));
        Assert.IsFalse(focus.TryHandleKey(PromptKeyInput.Enter, out _));
        Assert.IsFalse(focus.TryHandleKey(PromptKeyInput.Escape, out _));

        focus.FocusByGlobalShortcut();
        Assert.IsTrue(focus.IsFocusedByUser);
        Assert.IsFalse(focus.TryHandleKey(PromptKeyInput.Enter, out _));
        Assert.IsFalse(focus.TryHandleKey(PromptKeyInput.Escape, out _));
        Assert.IsTrue(focus.TryHandleKey(PromptKeyInput.KeyA, out RuleAction? allowAct));
        Assert.AreEqual(RuleAction.Allow, allowAct);
        Assert.IsTrue(focus.TryHandleKey(PromptKeyInput.KeyB, out RuleAction? blockAct));
        Assert.AreEqual(RuleAction.Block, blockAct);

        // 9. AppStrings has zero banned words, and ContainsBannedWord detects every banned word
        foreach (string copy in AppStrings.AllUserStrings)
        {
            Assert.IsFalse(
                AppStrings.ContainsBannedWord(copy, out string? matched),
                $"User-facing string '{copy}' contained banned word '{matched}'.");
        }

        foreach (string word in AppStrings.BannedWords)
        {
            Assert.IsTrue(AppStrings.ContainsBannedWord($"Please check this {word} right now", out string? found));
            Assert.AreEqual(word, found);
        }
    }

    [TestMethod]
    public void Rulings5And6_UndoStack_GuardedReversal_FreeEditionLimit_AndMakeMyOwnRule()
    {
        var store = new RuleStore { Edition = GateEdition.Pro };
        ProgramIdentity appA = ProgramIdentity.Team("com.acme.a", "TEAM1");
        ProgramIdentity appB = ProgramIdentity.Team("com.acme.b", "TEAM1");

        var ruleA = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(appA),
            DestinationPattern.Any,
            null,
            RuleProtocol.Any,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            Now);

        var ruleB = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(appB),
            DestinationPattern.Any,
            null,
            RuleProtocol.Any,
            RuleAction.Block,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            Now.AddMinutes(1));

        // Ruling 5: change A, change B, Restore to before A, then Undo gives back A and B; Undo again reverses B!
        store.SaveRule(ruleA, Now);
        Guid entryAId = store.Journal.AllEntries[^1].Id;
        store.SaveRule(ruleB, Now.AddMinutes(1));
        Assert.AreEqual(2, store.Rules.Rules.Count);

        store.RestoreTo(entryAId, Now.AddMinutes(2), beforeTargetEntry: true);
        Assert.AreEqual(0, store.Rules.Rules.Count);

        // First Undo reverses the Restore -> gives back both A and B
        Assert.IsNotNull(store.Undo(Now.AddMinutes(3)));
        Assert.AreEqual(2, store.Rules.Rules.Count);
        Assert.IsNotNull(store.Rules.FindById(ruleA.Id));
        Assert.IsNotNull(store.Rules.FindById(ruleB.Id));

        // Second Undo reverses change B -> leaves only A
        Assert.IsNotNull(store.Undo(Now.AddMinutes(4)));
        Assert.AreEqual(1, store.Rules.Rules.Count);
        Assert.IsNotNull(store.Rules.FindById(ruleA.Id));
        Assert.IsNull(store.Rules.FindById(ruleB.Id));

        // Ruling 6: Guarded reversal skips expired UntilTime and ended UntilQuit rules, and reverses remaining items in a multi-item change
        var storeGuarded = new RuleStore { Edition = GateEdition.Pro };
        storeGuarded.SaveRule(ruleA, Now);

        var quitRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(appB),
            DestinationPattern.Any,
            null,
            RuleProtocol.Any,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.UntilQuit(777, 7770),
            RuleOrigin.User,
            true,
            Now.AddMinutes(1));
        storeGuarded.SaveRule(quitRule, Now.AddMinutes(1));

        // Process 777 quits -> quitRule ends; now Undo skips the ended UntilQuit change and reverses ruleA!
        storeGuarded.NotifyProcessQuit(777, 7770, Now.AddMinutes(2));
        Assert.AreEqual(1, storeGuarded.Rules.Rules.Count);
        storeGuarded.Undo(Now.AddMinutes(3));
        Assert.AreEqual(0, storeGuarded.Rules.Rules.Count);

        // Multi-item guarded reversal: delete both anAlwaysRule and a soon-to-expire timedRule in one import/batch, let timedRule expire, then Undo -> restores only anAlwaysRule
        DateTimeOffset t0 = Now.AddHours(1);
        var timedRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(appB),
            DestinationPattern.ExactName("timed.example.com"),
            443,
            RuleProtocol.Tcp,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.UntilTime(t0.AddMinutes(5)),
            RuleOrigin.User,
            true,
            t0);
        storeGuarded.SaveRule(ruleA, t0);
        storeGuarded.SaveRule(timedRule, t0);

        // ReplaceMine import with empty rules removes both ruleA and timedRule in one journal entry
        string emptyExport = ImportExport.ExportToJson(Array.Empty<Rule>(), Array.Empty<Rule>(), ExportScope.Mine, t0);
        storeGuarded.ApplyImport(emptyExport, ImportMode.ReplaceMine, t0.AddMinutes(1));
        Assert.AreEqual(0, storeGuarded.Rules.Rules.Count);

        // Advance past timedRule's expiry (t0 + 10 min) and Undo the ReplaceMine import -> ruleA is restored, expired timedRule is NOT re-created!
        storeGuarded.Undo(t0.AddMinutes(10));
        Assert.AreEqual(1, storeGuarded.Rules.Rules.Count);
        Assert.AreEqual(ruleA.Id, storeGuarded.Rules.Rules[0].Id);

        // Free edition Undo limit: can undo only the last change until the next change
        var freeStore = new RuleStore { Edition = GateEdition.Free };
        freeStore.SaveRule(ruleA, Now);
        freeStore.SaveRule(ruleB, Now.AddMinutes(1));
        Assert.IsTrue(freeStore.Journal.CanUndo(GateEdition.Free));
        Assert.IsNotNull(freeStore.Undo(Now.AddMinutes(2)));
        Assert.IsFalse(freeStore.Journal.CanUndo(GateEdition.Free));
        Assert.IsNull(freeStore.Undo(Now.AddMinutes(3)));
        Assert.AreEqual(1, freeStore.Rules.Rules.Count);

        // MakeMyOwnRule: creates custom User rule AND disables trusted entry with mark in one journaled change, and Undo reverses both
        ProgramIdentity safariId = ProgramIdentity.SigningId("com.apple.Safari");
        freeStore.Trust.RecordTrustedEntry(safariId, new HashSet<TrustSwitch> { TrustSwitch.PlatformSignedApps }, false, Now);
        Assert.IsTrue(freeStore.Trust.GetEntry(safariId)!.IsActive(freeStore.Settings));

        var customSafariRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(safariId),
            DestinationPattern.ExactName("example.com"),
            443,
            RuleProtocol.Tcp,
            RuleAction.Block,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            Now.AddMinutes(4));
        Rule savedCustom = freeStore.MakeMyOwnRule(safariId, customSafariRule, Now.AddMinutes(4));
        Assert.AreEqual(RuleOrigin.User, savedCustom.Origin);
        Assert.IsTrue(freeStore.Trust.HasDoNotTrustMark(safariId));
        Assert.IsFalse(freeStore.Trust.GetEntry(safariId)!.IsActive(freeStore.Settings));

        // Undo reverses both the custom rule and the "do not trust" mark
        Assert.IsNotNull(freeStore.Undo(Now.AddMinutes(5)));
        Assert.IsNull(freeStore.Rules.FindById(savedCustom.Id));
        Assert.IsFalse(freeStore.Trust.HasDoNotTrustMark(safariId));
        Assert.IsTrue(freeStore.Trust.GetEntry(safariId)!.IsActive(freeStore.Settings));
    }

    [TestMethod]
    public void Ruling7_StoreFile_AtomicRoundTrip_RecoversFromPreviousWhenMainCorrupt_AndMovesBothAsideUntouchedWhenBothCorrupt()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "ambysto-gate-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string storePath = Path.Combine(tempDir, "gate-store.json");
            var storeFile = new StoreFile(storePath);

            var store = new RuleStore();
            store.CompleteInitialSetup(new GateSettings { WatchDays = 7 }, Array.Empty<ProgramIdentity>(), Now);
            ProgramIdentity appId = ProgramIdentity.Team("com.acme.app", "TEAM1");

            var persistentRule = new Rule(
                Guid.NewGuid(),
                ProgramTarget.ForProgram(appId),
                DestinationPattern.ExactName("api.example.com"),
                443,
                RuleProtocol.Tcp,
                RuleAction.Allow,
                RuleScope.App,
                RuleDuration.Always,
                RuleOrigin.User,
                true,
                Now,
                note: "v1");
            var untilQuitRule = new Rule(
                Guid.NewGuid(),
                ProgramTarget.ForProgram(appId),
                DestinationPattern.Any,
                null,
                RuleProtocol.Any,
                RuleAction.Allow,
                RuleScope.App,
                RuleDuration.UntilQuit(123, 456),
                RuleOrigin.User,
                true,
                Now);

            store.SaveRule(persistentRule, Now);
            store.SaveRule(untilQuitRule, Now);

            // First save writes gate-store.json (UntilQuit is never saved to disk)
            storeFile.Save(store, Now);
            StoreLoadResult firstLoad = storeFile.Load(Now);
            Assert.IsFalse(firstLoad.IsFreshStore);
            Assert.IsFalse(firstLoad.RecoveredFromPrevious);
            Assert.IsFalse(firstLoad.RulesCouldNotBeRead);
            Assert.AreEqual(1, firstLoad.Store.Rules.Rules.Count);
            Assert.AreEqual(persistentRule.Id, firstLoad.Store.Rules.Rules[0].Id);

            // Second save rotates gate-store.json -> gate-store.json.previous
            store.EditRule(persistentRule with { Note = "v2" }, Now.AddMinutes(1));
            storeFile.Save(store, Now.AddMinutes(1));
            Assert.IsTrue(File.Exists(storeFile.FilePath));
            Assert.IsTrue(File.Exists(storeFile.PreviousFilePath));

            // Corrupt main file -> Load recovers from .previous (which had note "v1")
            File.WriteAllText(storeFile.FilePath, "{corrupt-main-json");
            StoreLoadResult recoveredLoad = storeFile.Load(Now.AddMinutes(2));
            Assert.IsTrue(recoveredLoad.RecoveredFromPrevious);
            Assert.IsFalse(recoveredLoad.RulesCouldNotBeRead);
            Assert.AreEqual(1, recoveredLoad.Store.Rules.Rules.Count);
            Assert.AreEqual("v1", recoveredLoad.Store.Rules.Rules[0].Note);

            // Ruling 7: Corrupt BOTH main and .previous -> both moved aside untouched to .corrupt-<ticks>, starts empty in Watch mode with no end date, RulesCouldNotBeRead == true
            const string badMainContent = "CORRUPT_MAIN_BYTES";
            const string badPrevContent = "CORRUPT_PREV_BYTES";
            File.WriteAllText(storeFile.FilePath, badMainContent);
            File.WriteAllText(storeFile.PreviousFilePath, badPrevContent);

            DateTimeOffset bothCorruptTime = Now.AddMinutes(5);
            StoreLoadResult bothCorruptLoad = storeFile.Load(bothCorruptTime);
            Assert.IsTrue(bothCorruptLoad.RulesCouldNotBeRead);
            Assert.IsFalse(bothCorruptLoad.RecoveredFromPrevious);
            Assert.AreEqual(2, bothCorruptLoad.MovedAsideCorruptPaths.Count);
            Assert.IsFalse(File.Exists(storeFile.FilePath));
            Assert.IsFalse(File.Exists(storeFile.PreviousFilePath));

            // Verify moved-aside files exist and hold the exact untouched bytes
            Assert.AreEqual(badMainContent, File.ReadAllText(bothCorruptLoad.MovedAsideCorruptPaths[0]));
            Assert.AreEqual(badPrevContent, File.ReadAllText(bothCorruptLoad.MovedAsideCorruptPaths[1]));

            // Fallback store starts empty in Watch mode with no end date and problem state set
            Assert.AreEqual(0, bothCorruptLoad.Store.Rules.Rules.Count);
            Assert.AreEqual(GateMode.Watch, bothCorruptLoad.Store.Mode);
            Assert.IsNull(bothCorruptLoad.Store.WatchEndsAtUtc);
            Assert.IsTrue(bothCorruptLoad.Store.RulesCouldNotBeReadProblem);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [TestMethod]
    public void Ruling8_ImportExport_ExportMineVsAll_AndImportSkipsAndCountsTrustedSuggestedTemporaryAndExpired()
    {
        var store = new RuleStore { Edition = GateEdition.Pro };
        ProgramIdentity app1 = ProgramIdentity.Team("com.acme.one", "TEAM1");
        ProgramIdentity app2 = ProgramIdentity.Team("com.acme.two", "TEAM1");
        ProgramIdentity trustedProg = ProgramIdentity.SigningId("com.apple.Safari");

        store.Trust.RecordTrustedEntry(trustedProg, new HashSet<TrustSwitch> { TrustSwitch.PlatformSignedApps }, false, Now);

        var userRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(app1),
            DestinationPattern.ExactName("one.example.com"),
            443,
            RuleProtocol.Tcp,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            Now,
            note: "original");

        var acceptedSuggestionRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(app2),
            DestinationPattern.Any,
            null,
            RuleProtocol.Any,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.SuggestedFromWatch,
            true,
            Now);

        var untilQuitRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(app1),
            DestinationPattern.Any,
            null,
            RuleProtocol.Any,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.UntilQuit(100, 10),
            RuleOrigin.User,
            true,
            Now);

        store.SaveRule(userRule, Now);
        store.SaveRule(acceptedSuggestionRule, Now);
        store.SaveRule(untilQuitRule, Now);

        // Unaccepted suggestion in SuggestionBook
        store.Suggestions.RecordWatchConnection(
            ProgramIdentity.Team("com.acme.three", "TEAM1"),
            false,
            "three.example.com",
            IpAddressValue.Parse("93.184.216.34"),
            443,
            false,
            false,
            Now);

        // Export Mine: includes userRule and acceptedSuggestionRule, excludes trusted entry, unaccepted suggestion, and UntilQuit
        string mineJson = store.ExportRules(ExportScope.Mine, Now);
        Assert.IsTrue(mineJson.Contains("one.example.com", StringComparison.Ordinal));
        Assert.IsTrue(mineJson.Contains("SuggestedFromWatch", StringComparison.Ordinal));
        Assert.IsFalse(mineJson.Contains("BuiltInTrust", StringComparison.Ordinal));
        Assert.IsFalse(mineJson.Contains("UntilQuit", StringComparison.Ordinal));

        // Export All: includes trusted entry as well
        string allJson = store.ExportRules(ExportScope.All, Now);
        Assert.IsTrue(allJson.Contains("BuiltInTrust", StringComparison.Ordinal));

        // Build an import payload containing:
        // - 1 updated userRule (Block + new note)
        // - 1 new FromReview rule
        // - 1 BuiltInTrust rule (must be skipped & counted)
        // - 1 SuggestedFromWatch rule (must be skipped & counted per Ruling 8)
        // - 1 expired UntilTime rule (must be skipped & counted)
        var updatedUserRule = userRule with { Action = RuleAction.Block, Note = "imported-update" };
        var newReviewRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(ProgramIdentity.Team("com.acme.four", "TEAM1")),
            DestinationPattern.ExactName("four.example.com"),
            443,
            RuleProtocol.Tcp,
            RuleAction.Block,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.FromReview,
            true,
            Now);
        var expiredRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(app1),
            DestinationPattern.ExactName("expired.example.com"),
            443,
            RuleProtocol.Tcp,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.UntilTime(Now.AddMinutes(5)),
            RuleOrigin.User,
            true,
            Now);

        string importBundleJson = ImportExport.ExportToJson(
            [updatedUserRule, newReviewRule, acceptedSuggestionRule, expiredRule],
            store.Trust.GetAllTrustedRules(store.Settings),
            ExportScope.All,
            Now);

        // Import at Now + 10 minutes so expiredRule is expired
        DateTimeOffset importTime = Now.AddMinutes(10);
        ImportPreview mergePreview = store.PreviewImport(importBundleJson, ImportMode.Merge, importTime);
        Assert.AreEqual(1, mergePreview.SkippedTrustedCount);
        Assert.AreEqual(1, mergePreview.SkippedSuggestionsCount);
        Assert.AreEqual(1, mergePreview.SkippedExpiredCount);
        Assert.AreEqual(1, mergePreview.RulesToAdd.Count);
        Assert.AreEqual(1, mergePreview.RulesToUpdate.Count);
        Assert.AreEqual(0, mergePreview.RulesToRemove.Count);

        store.ApplyImport(importBundleJson, ImportMode.Merge, importTime);
        Assert.AreEqual(RuleAction.Block, store.Rules.FindById(userRule.Id)?.Action);
        Assert.AreEqual("imported-update", store.Rules.FindById(userRule.Id)?.Note);
        Assert.IsNotNull(store.Rules.FindById(newReviewRule.Id));

        // ReplaceMine replaces existing "mine" rules while never touching trusted entries
        ImportPreview replacePreview = store.ApplyImport(
            ImportExport.ExportToJson([newReviewRule], Array.Empty<Rule>(), ExportScope.Mine, importTime),
            ImportMode.ReplaceMine,
            importTime.AddMinutes(1));
        Assert.IsTrue(replacePreview.RulesToRemove.Count >= 2);
        Assert.IsNull(store.Rules.FindById(userRule.Id));
        Assert.IsNotNull(store.Rules.FindById(newReviewRule.Id));
        Assert.IsNotNull(store.Trust.GetEntry(trustedProg));
    }

    [TestMethod]
    public void ActivityStore_ChannelAuthorizer_EntitlementService_AndOutsideLookupService_FullContract()
    {
        // 1. ActivityStore: Top Talkers Pro-only + fallback to connections when bytes disabled, 500 MB cap eviction, CreateRuleFromRow
        var activity = new ActivityStore();
        ProcessSnapshot appSmallBytesManyConns = MakeApp("ChatApp", "com.acme.chat");
        ProcessSnapshot appBigBytesOneConn = MakeApp("VideoApp", "com.acme.video");
        ProcessSnapshot kernelProc = new(4, 1, @"C:\Windows\System32\ntoskrnl.exe", ProgramSignature.Platform("kernel"), isKernel: true);

        for (int i = 0; i < 5; i++)
        {
            activity.RecordEvent(
                Guid.NewGuid(),
                appSmallBytesManyConns,
                providedName: null,
                remoteIp: IpAddressValue.Parse("93.184.216.34"),
                displayDestination: "cached.example.com (seen earlier)",
                remotePort: 443,
                protocol: RuleProtocol.Tcp,
                verdict: ActivityVerdict.Allowed,
                step: DecisionStep.Step9MatchingRule,
                bytesIn: 100,
                bytesOut: 100,
                nowUtc: Now.AddMinutes(i));
        }

        activity.RecordEvent(
            Guid.NewGuid(),
            appBigBytesOneConn,
            providedName: "video.example.com",
            remoteIp: IpAddressValue.Parse("93.184.216.99"),
            displayDestination: "video.example.com",
            remotePort: 443,
            protocol: RuleProtocol.Tcp,
            verdict: ActivityVerdict.Allowed,
            step: DecisionStep.Step9MatchingRule,
            bytesIn: 50_000,
            bytesOut: 50_000,
            nowUtc: Now.AddMinutes(6));

        activity.RecordEvent(
            Guid.NewGuid(),
            kernelProc,
            providedName: null,
            remoteIp: IpAddressValue.Parse("93.184.216.1"),
            displayDestination: "93.184.216.1",
            remotePort: 443,
            protocol: RuleProtocol.Tcp,
            verdict: ActivityVerdict.Allowed,
            step: DecisionStep.Step2KernelOrGateItself,
            bytesIn: 100,
            bytesOut: 100,
            nowUtc: Now.AddMinutes(7));

        DateTimeOffset queryTime = Now.AddMinutes(10);

        // Top Talkers is empty in Free
        Assert.AreEqual(0, activity.GetTopTalkers(GateEdition.Free, TopTalkersWindow.LastHour, TopTalkersRankBy.Bytes, queryTime).Count);

        // In Pro with bytes enabled -> VideoApp ranks #1 by Bytes
        IReadOnlyList<TopTalkerEntry> byBytes = activity.GetTopTalkers(GateEdition.Pro, TopTalkersWindow.LastHour, TopTalkersRankBy.Bytes, queryTime);
        Assert.AreEqual(appBigBytesOneConn.Identity, byBytes[0].Program);

        // When BytesCountingEnabled = false -> ranking by Bytes falls back to Connections (ChatApp #1 with 5 connections)
        activity.BytesCountingEnabled = false;
        IReadOnlyList<TopTalkerEntry> fallbackConns = activity.GetTopTalkers(GateEdition.Pro, TopTalkersWindow.LastHour, TopTalkersRankBy.Bytes, queryTime);
        Assert.AreEqual(appSmallBytesManyConns.Identity, fallbackConns[0].Program);
        activity.BytesCountingEnabled = true;

        // CreateRuleFromRow: uses IP when ProvidedName is null (never display cache!), and refuses kernel rows
        IReadOnlyList<ActivityHistoryRow> rows = activity.GetHistoryRows(GateEdition.Pro, queryTime);
        ActivityHistoryRow chatIpOnlyRow = rows.Single(r => r.Key.Program == appSmallBytesManyConns.Identity);
        Rule ruleFromIpRow = chatIpOnlyRow.CreateRuleFromRow(blockThisDestination: true, queryTime);
        Assert.AreEqual(DestinationPatternKind.SingleIp, ruleFromIpRow.Destination.Kind);
        Assert.AreEqual("93.184.216.34", ruleFromIpRow.Destination.ToString());

        ActivityHistoryRow kernelRow = rows.Single(r => r.Key.IsKernel);
        Assert.IsFalse(kernelRow.CanCreateRule);
        Assert.ThrowsExactly<InvalidOperationException>(() => kernelRow.CreateRuleFromRow(true, queryTime));

        // Size cap evicts oldest first
        long currentFootprint = activity.EstimatedTotalBytes;
        int evicted = activity.EnforceSizeCap(currentFootprint / 2);
        Assert.IsTrue(evicted > 0);
        Assert.IsTrue(activity.EstimatedTotalBytes <= currentFootprint / 2);

        // 2. ChannelAuthorizer: owner vs non-owner status-only vs deleted-owner admin uninstall
        var owner = new OwnerAccount("S-1-5-21-1000-1", "Alice");
        var unsignedPeer = new PeerIdentity("S-1-5-21-1000-1", "Alice", IsSignedGateApp: false);
        var ownerPeer = new PeerIdentity("S-1-5-21-1000-1", "Alice", IsSignedGateApp: true);
        var otherAdminPeer = new PeerIdentity("S-1-5-21-1000-2", "BobAdmin", IsSignedGateApp: true, IsAdministrator: true, IsAdminAuthenticated: true);

        Assert.AreEqual(
            AuthorizationVerdict.RejectedInvalidSignature,
            ChannelAuthorizer.Authorize(unsignedPeer, owner, true, ChannelAuthorizer.CommandStatus).Verdict);
        Assert.AreEqual(
            AuthorizationVerdict.OwnerFullAccess,
            ChannelAuthorizer.Authorize(ownerPeer, owner, true, "SaveRule").Verdict);

        // While owner exists, another admin gets status-only for Status and is rejected for Uninstall or SaveRule
        AuthorizationResult nonOwnerStatus = ChannelAuthorizer.Authorize(otherAdminPeer, owner, ownerAccountExistsOnSystem: true, ChannelAuthorizer.CommandStatus);
        Assert.AreEqual(AuthorizationVerdict.StatusOnlyNonOwner, nonOwnerStatus.Verdict);
        Assert.AreEqual("Gate is managed by Alice", nonOwnerStatus.StatusMessage);
        Assert.IsFalse(ChannelAuthorizer.Authorize(otherAdminPeer, owner, ownerAccountExistsOnSystem: true, ChannelAuthorizer.CommandUninstall).IsAllowed);

        // When owner account is deleted, authenticated admin can run Uninstall, but still cannot change rules
        Assert.AreEqual(
            AuthorizationVerdict.DeletedOwnerAdminUninstallAllowed,
            ChannelAuthorizer.Authorize(otherAdminPeer, owner, ownerAccountExistsOnSystem: false, ChannelAuthorizer.CommandUninstall).Verdict);
        Assert.IsFalse(
            ChannelAuthorizer.Authorize(otherAdminPeer, owner, ownerAccountExistsOnSystem: false, "SaveRule").IsAllowed);

        // 3. EntitlementService: activates valid "gate" key, refuses other product keys, preserves Pro state on DeactivateToFree
        var storeForLicense = new RuleStore();
        var fakeVerifier = new FakeLicenseCheck();
        var entitlement = new EntitlementService(storeForLicense, fakeVerifier);
        Assert.AreEqual(GateEdition.Free, entitlement.CurrentEdition);

        Assert.IsFalse(entitlement.TryActivateKey("OPTIMR-ONLY-KEY"));
        Assert.AreEqual(GateEdition.Free, entitlement.CurrentEdition);
        Assert.IsNotNull(entitlement.LastRefusalReason);

        Assert.IsTrue(entitlement.TryActivateKey("VALID-GATE-KEY"));
        Assert.AreEqual(GateEdition.Pro, entitlement.CurrentEdition);

        entitlement.DeactivateToFree();
        Assert.AreEqual(GateEdition.Free, entitlement.CurrentEdition);

        // 4. OutsideLookupService (§17)
        RunOutsideLookupAssertionsAsync().GetAwaiter().GetResult();
    }

    private static async Task RunOutsideLookupAssertionsAsync()
    {
        var store = new RuleStore();
        var transport = new ScriptedLookupTransport();
        var service = new OutsideLookupService(store, transport);

        // Off by default: pressing lookup opens responsibility note first and does not query transport until confirmed
        Assert.IsFalse(store.Settings.OutsideLookupsEnabled);
        PublicAddressLookupResult? initialPress = await service.PressLookupPublicAddressAsync(Now);
        Assert.IsNull(initialPress);
        Assert.IsTrue(service.IsResponsibilityNoteOpen);
        Assert.AreEqual(0, transport.AddressQueryCount);

        ResponsibilityNoteModel note = OutsideLookupService.BuildResponsibilityNote();
        Assert.AreEqual(5, note.Paragraphs.Count);
        Assert.IsFalse(note.HasDefaultButton);

        // Confirming turns setting on (journaled) and runs the pending lookup
        await service.ConfirmTurnOnLookupsAsync(Now);
        Assert.IsTrue(store.Settings.OutsideLookupsEnabled);
        Assert.AreEqual(ChangeKind.ChangeSettings, store.Journal.AllEntries[^1].Kind);
        Assert.AreEqual(1, transport.AddressQueryCount);

        // Pressing again within 1 hour returns cached result without hitting transport
        PublicAddressLookupResult? cachedAddr = await service.PressLookupPublicAddressAsync(Now.AddMinutes(15));
        Assert.IsNotNull(cachedAddr);
        Assert.IsTrue(cachedAddr.ReturnedFromCache);
        Assert.AreEqual("Check again", cachedAddr.ActionButtonLabel);
        Assert.AreEqual(1, transport.AddressQueryCount);

        // Local/private/loopback and .local are refused with "Local address: nothing to check"
        Assert.IsFalse(OutsideLookupService.CanCheckAddress(IpAddressValue.Parse("127.0.0.1"), out string? reason1));
        Assert.AreEqual("Local address: nothing to check", reason1);
        Assert.IsFalse(OutsideLookupService.CanCheckAddress(IpAddressValue.Parse("192.168.1.5"), out string? reason2));
        Assert.AreEqual("Local address: nothing to check", reason2);
        Assert.IsFalse(OutsideLookupService.CanCheckName("printer.local", out string? reason3));
        Assert.AreEqual("Local address: nothing to check", reason3);

        // Public DNS (8.8.8.8) skips services with DisallowsPublicDnsResolvers ("not used with your current DNS servers")
        // and a timed-out/cancelled service is shown as "did not answer" and not counted in CheckedCount (m)
        transport.CancelServiceId = "sorbs-dnsbl";
        transport.ListedServiceId = "blocklist-de";

        DestinationCheckBundleResult destCheck = await service.PressCheckDestinationAsync(
            destinationIp: IpAddressValue.Parse("93.184.216.34"),
            providedNameWithConnection: "example.com",
            displayCacheOrReverseNameIgnored: "cached-only.example.com",
            currentDnsServers: [IpAddressValue.Parse("8.8.8.8")],
            nowUtc: Now.AddMinutes(2));

        // Only 1 service (blocklist-de) actually answered; spamhaus-zen was skipped for public DNS, sorbs-dnsbl did not answer -> CheckedCount (m) == 1, ListedCount (n) == 1
        Assert.AreEqual(1, destCheck.IpResult.CheckedCount);
        Assert.AreEqual(1, destCheck.IpResult.ListedCount);
        Assert.AreEqual("On 1 of 1 lists checked", destCheck.IpResult.SummaryText);
        Assert.IsTrue(destCheck.IpResult.Outcomes.Any(o =>
            o.ServiceId == "spamhaus-zen" &&
            o.Status == ListCheckServiceStatus.NotUsedWithCurrentDnsServers &&
            o.StatusText == "not used with your current DNS servers"));
        Assert.IsTrue(destCheck.IpResult.Outcomes.Any(o =>
            o.ServiceId == "sorbs-dnsbl" &&
            o.Status == ListCheckServiceStatus.DidNotAnswer &&
            o.StatusText == "did not answer"));

        // Provided name was checked, while displayCacheOrReverseNameIgnored was NEVER checked!
        Assert.IsNotNull(destCheck.ProvidedNameResult);
        Assert.AreEqual("example.com", destCheck.ProvidedNameResult.TargetChecked);
        CollectionAssert.Contains(transport.QueriedTargets, "93.184.216.34");
        CollectionAssert.Contains(transport.QueriedTargets, "example.com");
        CollectionAssert.DoesNotContain(transport.QueriedTargets, "cached-only.example.com");
    }

    private sealed class FakeLicenseCheck : ILicenseCheck
    {
        public LicenseCheckResult Verify(string keyText)
        {
            if (keyText == "VALID-GATE-KEY")
            {
                return new LicenseCheckResult(
                    new LicenseFacts("Alice", new HashSet<string> { GateLicenseConfig.ProductId }),
                    null);
            }

            return new LicenseCheckResult(null, "This license key does not include Ambysto Gate.");
        }
    }

    private sealed class ScriptedLookupTransport : IOutsideLookupTransport
    {
        public int AddressQueryCount { get; private set; }
        public string? CancelServiceId { get; set; }
        public string? ListedServiceId { get; set; }
        public List<string> QueriedTargets { get; } = new();

        public bool IsInternetConnected() => true;

        public Task<(IpAddressValue? IPv4, IpAddressValue? IPv6)> QueryPublicAddressAsync(
            OutsideServiceDescriptor service,
            CancellationToken cancellationToken)
        {
            AddressQueryCount++;
            return Task.FromResult<(IpAddressValue?, IpAddressValue?)>(
                (IpAddressValue.Parse("198.51.100.42"), IpAddressValue.Parse("2001:db8::42")));
        }

        public Task<(bool Listed, string? ReasonText)> QueryPublicListAsync(
            OutsideServiceDescriptor service,
            string targetAddressOrName,
            CancellationToken cancellationToken)
        {
            QueriedTargets.Add(targetAddressOrName);
            if (service.Id == CancelServiceId)
            {
                throw new OperationCanceledException(cancellationToken);
            }

            if (service.Id == ListedServiceId)
            {
                return Task.FromResult<(bool, string?)>((true, "127.0.0.2: Reported source"));
            }

            return Task.FromResult<(bool, string?)>((false, null));
        }
    }
}
