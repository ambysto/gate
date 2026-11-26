using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Store;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Ambysto.Gate.Core.Tests;

[TestClass]
public sealed class RuleSelectionAndRuleSetTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 25, 11, 0, 0, TimeSpan.Zero);

    private static Rule MakeRule(
        ProgramTarget program,
        DestinationPattern destination,
        RuleAction action,
        ushort? port = null,
        RuleProtocol protocol = RuleProtocol.Any,
        RuleScope scope = RuleScope.App,
        RuleDuration? duration = null,
        RuleOrigin origin = RuleOrigin.User,
        bool enabled = true,
        string? note = null) =>
        new(
            id: Guid.NewGuid(),
            program: program,
            destination: destination,
            port: port,
            protocol: protocol,
            action: action,
            scope: scope,
            duration: duration ?? RuleDuration.Always,
            origin: origin,
            enabled: enabled,
            createdAtUtc: Now,
            note: note);

    [TestMethod]
    public void Tier1_ProgramSpecificity_OwnBeatsNearerAncestorBeatsFartherAncestorBeatsDeeperFolderBeatsShallowerFolderBeatsAny()
    {
        ProgramIdentity childId = ProgramIdentity.Team("com.acme.child", "TEAM1");
        ProgramIdentity parentId = ProgramIdentity.Team("com.acme.parent", "TEAM1");
        ProgramIdentity grandParentId = ProgramIdentity.Team("com.acme.grandparent", "TEAM1");
        ProgramIdentity launchServiceId = ProgramIdentity.SigningId("com.microsoft.services");
        ProgramIdentity aboveLaunchId = ProgramIdentity.SigningId("com.microsoft.wininit");

        var ancestors = new List<ProcessAncestor>
        {
            new(parentId, "parent.exe", "C:/Suite/Apps/Parent/parent.exe", 200, 20),
            new(grandParentId, "grandparent.exe", "C:/Suite/grandparent.exe", 100, 10),
            new(launchServiceId, "services.exe", "C:/Windows/System32/services.exe", 50, 5),
            new(aboveLaunchId, "wininit.exe", "C:/Windows/System32/wininit.exe", 10, 1),
        };

        var childProcess = new ProcessSnapshot(
            processId: 300,
            startTimeTicks: 30,
            path: @"C:\Suite\Apps\Tools\Sub\child.exe",
            signature: ProgramSignature.DeveloperId("com.acme.child", "TEAM1", "Acme"),
            ancestors: ancestors);

        var connection = new ConnectionAttempt(
            Guid.NewGuid(),
            childProcess,
            IpAddressValue.Parse("93.184.216.34"),
            443,
            RuleProtocol.Tcp,
            "api.example.com");

        Rule anyRule = MakeRule(ProgramTarget.Any, DestinationPattern.Any, RuleAction.Block);
        Rule shallowFolderRule = MakeRule(ProgramTarget.ForFolder("C:/Suite"), DestinationPattern.Any, RuleAction.Allow);
        Rule deepFolderRule = MakeRule(ProgramTarget.ForFolder("C:/Suite/Apps/Tools"), DestinationPattern.Any, RuleAction.Block);
        Rule grandParentChildrenRule = MakeRule(
            ProgramTarget.ForProgram(grandParentId),
            DestinationPattern.Any,
            RuleAction.Allow,
            scope: RuleScope.AppAndChildren);
        Rule parentNoChildrenRule = MakeRule(
            ProgramTarget.ForProgram(parentId),
            DestinationPattern.Any,
            RuleAction.Block,
            scope: RuleScope.App);
        Rule parentChildrenRule = MakeRule(
            ProgramTarget.ForProgram(parentId),
            DestinationPattern.Any,
            RuleAction.Block,
            scope: RuleScope.AppAndChildren);
        Rule ownRule = MakeRule(ProgramTarget.ForProgram(childId), DestinationPattern.Any, RuleAction.Allow);

        // 1. All present -> ownRule wins
        var stateAll = new GateState
        {
            Rules = [anyRule, shallowFolderRule, deepFolderRule, grandParentChildrenRule, parentNoChildrenRule, parentChildrenRule, ownRule],
        };
        Assert.AreEqual(ownRule.Id, RuleSelection.SelectWinner(connection, stateAll, Now)?.Id);

        // 2. Without ownRule -> nearer ancestor with +children (parentChildrenRule) beats farther ancestor (grandParentChildrenRule)
        var stateNoOwn = new GateState
        {
            Rules = [anyRule, shallowFolderRule, deepFolderRule, grandParentChildrenRule, parentChildrenRule],
        };
        Assert.AreEqual(parentChildrenRule.Id, RuleSelection.SelectWinner(connection, stateNoOwn, Now)?.Id);

        // Also verify when nearer ancestor is Allow and farther ancestor is Block (so Tier 1, not Tier 5, decides)
        Rule parentAllowChildren = MakeRule(ProgramTarget.ForProgram(parentId), DestinationPattern.Any, RuleAction.Allow, scope: RuleScope.AppAndChildren);
        Rule grandParentBlockChildren = MakeRule(ProgramTarget.ForProgram(grandParentId), DestinationPattern.Any, RuleAction.Block, scope: RuleScope.AppAndChildren);
        Assert.AreEqual(
            parentAllowChildren.Id,
            RuleSelection.SelectWinner(connection, new GateState { Rules = [grandParentBlockChildren, parentAllowChildren] }, Now)?.Id);

        // 3. Parent rule without +children never matches child; farther ancestor with +children beats folder rules
        var stateParentWithoutChildren = new GateState
        {
            Rules = [anyRule, shallowFolderRule, deepFolderRule, grandParentChildrenRule, parentNoChildrenRule],
        };
        Assert.AreEqual(grandParentChildrenRule.Id, RuleSelection.SelectWinner(connection, stateParentWithoutChildren, Now)?.Id);

        // 4. Without ancestor rules -> deeper folder beats shallower folder (even when deeper folder is Allow and shallower is Block)
        var stateFolders = new GateState
        {
            Rules = [anyRule, shallowFolderRule, deepFolderRule],
        };
        Assert.AreEqual(deepFolderRule.Id, RuleSelection.SelectWinner(connection, stateFolders, Now)?.Id);
        Rule shallowFolderBlock = MakeRule(ProgramTarget.ForFolder("C:/Suite"), DestinationPattern.Any, RuleAction.Block);
        Rule deepFolderAllow = MakeRule(ProgramTarget.ForFolder("C:/Suite/Apps/Tools"), DestinationPattern.Any, RuleAction.Allow);
        Assert.AreEqual(
            deepFolderAllow.Id,
            RuleSelection.SelectWinner(connection, new GateState { Rules = [shallowFolderBlock, deepFolderAllow] }, Now)?.Id);

        // 5. Shallower folder beats AnyProgram, while unrelated folder prefix "C:/SuiteExtra" never matches "C:/Suite/..."
        Rule unrelatedFolderRule = MakeRule(ProgramTarget.ForFolder("C:/SuiteExtra"), DestinationPattern.Any, RuleAction.Block);
        var stateShallow = new GateState
        {
            Rules = [anyRule, shallowFolderRule, unrelatedFolderRule],
        };
        Assert.AreEqual(shallowFolderRule.Id, RuleSelection.SelectWinner(connection, stateShallow, Now)?.Id);

        // 6. Ancestor chain stops before launchd / services.exe: rules on services.exe or above never match child
        Rule launchServiceRule = MakeRule(
            ProgramTarget.ForProgram(launchServiceId),
            DestinationPattern.Any,
            RuleAction.Block,
            scope: RuleScope.AppAndChildren);
        Rule aboveLaunchRule = MakeRule(
            ProgramTarget.ForProgram(aboveLaunchId),
            DestinationPattern.Any,
            RuleAction.Block,
            scope: RuleScope.AppAndChildren);
        var stateLaunchOnly = new GateState
        {
            Rules = [launchServiceRule, aboveLaunchRule],
        };
        Assert.IsNull(RuleSelection.SelectWinner(connection, stateLaunchOnly, Now));
    }

    [TestMethod]
    public void Tier2_DestinationSpecificity_ExactAndSingleIpBeatDomainAndRangeBeatAny_AndLongerDomainAndNarrowerRangeWin()
    {
        var proc = new ProcessSnapshot(
            100,
            10,
            @"C:\Apps\Client\Client.exe",
            ProgramSignature.DeveloperId("com.acme.client", "TEAM1", "Acme"));

        var conn = new ConnectionAttempt(
            Guid.NewGuid(),
            proc,
            IpAddressValue.Parse("10.0.0.42"),
            443,
            RuleProtocol.Tcp,
            "api.sub.example.com");

        ProgramTarget target = ProgramTarget.ForProgram(proc.Identity);

        Rule anyDest = MakeRule(target, DestinationPattern.Any, RuleAction.Block);
        Rule shortDomain = MakeRule(target, DestinationPattern.Parse("*.example.com"), RuleAction.Allow);
        Rule longDomain = MakeRule(target, DestinationPattern.Parse("*.sub.example.com"), RuleAction.Block);
        Rule wideRange = MakeRule(target, DestinationPattern.Parse("10.0.0.0/16"), RuleAction.Allow);
        Rule narrowRange = MakeRule(target, DestinationPattern.Parse("10.0.0.32/28"), RuleAction.Block);
        Rule exactName = MakeRule(target, DestinationPattern.Parse("api.sub.example.com"), RuleAction.Allow);
        Rule singleIp = MakeRule(target, DestinationPattern.Parse("10.0.0.42"), RuleAction.Block);

        // Longer domain beats shorter domain
        var domainState = new GateState { Rules = [anyDest, shortDomain, longDomain] };
        Assert.AreEqual(longDomain.Id, RuleSelection.SelectWinner(conn, domainState, Now)?.Id);

        // Narrower range beats wider range (both when narrow is Block and when narrow is Allow vs wide Block)
        var rangeState = new GateState { Rules = [anyDest, wideRange, narrowRange] };
        Assert.AreEqual(narrowRange.Id, RuleSelection.SelectWinner(conn, rangeState, Now)?.Id);
        Rule wideRangeBlock = MakeRule(target, DestinationPattern.Parse("10.0.0.0/16"), RuleAction.Block);
        Rule narrowRangeAllow = MakeRule(target, DestinationPattern.Parse("10.0.0.32/28"), RuleAction.Allow);
        Assert.AreEqual(
            narrowRangeAllow.Id,
            RuleSelection.SelectWinner(conn, new GateState { Rules = [wideRangeBlock, narrowRangeAllow] }, Now)?.Id);

        // Exact name beats domain and range
        var exactVsTier2 = new GateState { Rules = [anyDest, shortDomain, longDomain, wideRange, narrowRange, exactName] };
        Assert.AreEqual(exactName.Id, RuleSelection.SelectWinner(conn, exactVsTier2, Now)?.Id);

        // Single IP and Exact name share top destination tier; at Tier 5 Block (singleIp) beats Allow (exactName)
        var exactVsSingleIp = new GateState { Rules = [exactName, singleIp] };
        Assert.AreEqual(singleIp.Id, RuleSelection.SelectWinner(conn, exactVsSingleIp, Now)?.Id);
    }

    [TestMethod]
    public void Ruling2_CirclePermutationTest_LongestDomainAndNarrowestIpRangeSurviveTier2SideBySideAcrossAll6Orders()
    {
        var proc = new ProcessSnapshot(
            100,
            10,
            @"C:\Apps\Client\Client.exe",
            ProgramSignature.DeveloperId("com.acme.client", "TEAM1", "Acme"));

        var conn = new ConnectionAttempt(
            Guid.NewGuid(),
            proc,
            IpAddressValue.Parse("10.0.0.42"),
            443,
            RuleProtocol.Tcp,
            "api.sub.example.com");

        ProgramTarget target = ProgramTarget.ForProgram(proc.Identity);

        // Rule A: *.sub.example.com (3 labels), Port Any, Allow
        Rule ruleA = MakeRule(target, DestinationPattern.Parse("*.sub.example.com"), RuleAction.Allow, port: null);
        // Rule B: *.example.com (2 labels), Port 443, Block (eliminated at Tier 2 by Rule A)
        Rule ruleB = MakeRule(target, DestinationPattern.Parse("*.example.com"), RuleAction.Block, port: 443);
        // Rule C: 10.0.0.0/24 (IP range), Port 443, Allow (survives Tier 2 alongside Rule A, then beats Rule A at Tier 3 on Port 443)
        Rule ruleC = MakeRule(target, DestinationPattern.Parse("10.0.0.0/24"), RuleAction.Allow, port: 443);

        Rule[][] permutations =
        [
            [ruleA, ruleB, ruleC],
            [ruleA, ruleC, ruleB],
            [ruleB, ruleA, ruleC],
            [ruleB, ruleC, ruleA],
            [ruleC, ruleA, ruleB],
            [ruleC, ruleB, ruleA],
        ];

        foreach (Rule[] order in permutations)
        {
            var state = new GateState { Rules = order };
            Rule? winner = RuleSelection.SelectWinner(conn, state, Now);
            Assert.IsNotNull(winner);
            Assert.AreEqual(ruleC.Id, winner.Id, "10.0.0.0/24:443 must win in every rule ordering.");
            Assert.AreEqual(RuleAction.Allow, winner.Action);
        }
    }

    [TestMethod]
    public void Tiers3To5_SpecificPortBeatsAnyPort_SpecificProtocolBeatsAnyProtocol_BlockBeatsAllow()
    {
        var proc = new ProcessSnapshot(
            100,
            10,
            @"C:\Apps\Client\Client.exe",
            ProgramSignature.DeveloperId("com.acme.client", "TEAM1", "Acme"));

        var conn = new ConnectionAttempt(
            Guid.NewGuid(),
            proc,
            IpAddressValue.Parse("93.184.216.34"),
            443,
            RuleProtocol.Tcp,
            "api.example.com");

        ProgramTarget target = ProgramTarget.ForProgram(proc.Identity);
        DestinationPattern dest = DestinationPattern.Parse("api.example.com");

        // Tier 3: Port 443 Allow beats Any Port Block
        Rule anyPortBlock = MakeRule(target, dest, RuleAction.Block, port: null, protocol: RuleProtocol.Any);
        Rule specificPortAllow = MakeRule(target, dest, RuleAction.Allow, port: 443, protocol: RuleProtocol.Any);
        Assert.AreEqual(
            specificPortAllow.Id,
            RuleSelection.SelectWinner(conn, new GateState { Rules = [anyPortBlock, specificPortAllow] }, Now)?.Id);

        // Tier 4: TCP Block beats Any Protocol Allow (both on port 443)
        Rule specificPortTcpBlock = MakeRule(target, dest, RuleAction.Block, port: 443, protocol: RuleProtocol.Tcp);
        Assert.AreEqual(
            specificPortTcpBlock.Id,
            RuleSelection.SelectWinner(conn, new GateState { Rules = [specificPortAllow, specificPortTcpBlock] }, Now)?.Id);

        // Tier 5: Block beats Allow when all earlier tiers are equal
        Rule specificPortTcpAllow = MakeRule(target, dest, RuleAction.Allow, port: 443, protocol: RuleProtocol.Tcp);
        Assert.AreEqual(
            specificPortTcpBlock.Id,
            RuleSelection.SelectWinner(conn, new GateState { Rules = [specificPortTcpAllow, specificPortTcpBlock] }, Now)?.Id);
    }

    [TestMethod]
    public void Ruling3_UntilQuitRules_AreBoundToSpecificProcessInstanceAndRemovedOnlyWhenThatInstanceQuits()
    {
        var store = new RuleStore();
        ProgramSignature sig = ProgramSignature.DeveloperId("com.acme.worker", "TEAM1", "Acme");

        var copy1 = new ProcessSnapshot(100, 1000L, @"C:\Apps\Worker\Worker.exe", sig);
        var copy2 = new ProcessSnapshot(200, 2000L, @"C:\Apps\Worker\Worker.exe", sig);
        var reusedPid100 = new ProcessSnapshot(100, 9999L, @"C:\Apps\Worker\Worker.exe", sig);
        ProgramTarget target = ProgramTarget.ForProgram(copy1.Identity);

        Rule alwaysRule = MakeRule(target, DestinationPattern.Any, RuleAction.Allow, duration: RuleDuration.Always);
        Rule quitCopy1 = MakeRule(target, DestinationPattern.Any, RuleAction.Block, duration: RuleDuration.UntilQuit(100, 1000L));
        Rule quitCopy2 = MakeRule(target, DestinationPattern.Any, RuleAction.Block, duration: RuleDuration.UntilQuit(200, 2000L));
        Rule quitReusedPid100 = MakeRule(target, DestinationPattern.Any, RuleAction.Block, duration: RuleDuration.UntilQuit(100, 9999L));

        store.SaveRule(alwaysRule, Now);
        store.SaveRule(quitCopy1, Now);
        store.SaveRule(quitCopy2, Now);
        store.SaveRule(quitReusedPid100, Now);

        // None of the four rules overwrote one another
        Assert.AreEqual(4, store.Rules.Rules.Count);

        // Updating copy 1's UntilQuit rule with same (pid 100, ticks 1000) merges in place
        Rule quitCopy1Updated = MakeRule(
            target,
            DestinationPattern.Any,
            RuleAction.Block,
            duration: RuleDuration.UntilQuit(100, 1000L),
            note: "updated copy 1");
        store.SaveRule(quitCopy1Updated, Now);
        Assert.AreEqual(4, store.Rules.Rules.Count);
        Assert.AreEqual("updated copy 1", store.Rules.FindById(quitCopy1.Id)?.Note);

        // Copy 1 matches quitCopy1 (Block), while an unrelated copy 3 (pid 300) only matches alwaysRule (Allow)
        var copy3 = new ProcessSnapshot(300, 3000L, @"C:\Apps\Worker\Worker.exe", sig);
        var conn1 = new ConnectionAttempt(Guid.NewGuid(), copy1, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp);
        var conn3 = new ConnectionAttempt(Guid.NewGuid(), copy3, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp);

        Assert.AreEqual(quitCopy1.Id, RuleSelection.SelectWinner(conn1, store.BuildDecisionState(), Now)?.Id);
        Assert.AreEqual(alwaysRule.Id, RuleSelection.SelectWinner(conn3, store.BuildDecisionState(), Now)?.Id);

        // NotifyProcessQuit(100, 1000L) removes only copy 1's rule, leaving copy 2, reusedPid100, and alwaysRule intact
        IReadOnlyList<Rule> ended = store.NotifyProcessQuit(100, 1000L, Now.AddMinutes(1));
        Assert.AreEqual(1, ended.Count);
        Assert.AreEqual(quitCopy1.Id, ended[0].Id);
        Assert.AreEqual(3, store.Rules.Rules.Count);
        Assert.IsNull(store.Rules.FindById(quitCopy1.Id));
        Assert.IsNotNull(store.Rules.FindById(quitCopy2.Id));
        Assert.IsNotNull(store.Rules.FindById(quitReusedPid100.Id));
        Assert.IsNotNull(store.Rules.FindById(alwaysRule.Id));
    }

    [TestMethod]
    public void Ruling4_RuleSetSave_EqualKeyUpdatesAndEnablesInPlacePreservingIdAndOriginExceptBuiltInTrust()
    {
        var ruleSet = new RuleSet();
        ProgramTarget target = ProgramTarget.ForProgram(ProgramIdentity.Team("com.acme.app", "TEAM1"));
        DestinationPattern dest = DestinationPattern.Parse("api.example.com");

        // 1. Existing disabled FromReview rule -> updated and enabled in place, keeping Id and FromReview origin
        Rule reviewRule = MakeRule(
            target,
            dest,
            RuleAction.Allow,
            port: 443,
            protocol: RuleProtocol.Tcp,
            scope: RuleScope.App,
            origin: RuleOrigin.FromReview,
            enabled: false,
            note: "initial");
        ruleSet.Save(reviewRule);

        Rule replacement = MakeRule(
            target,
            dest,
            RuleAction.Block,
            port: 443,
            protocol: RuleProtocol.Tcp,
            scope: RuleScope.App,
            origin: RuleOrigin.User,
            enabled: false,
            note: "updated note");
        ruleSet.Save(replacement);

        Assert.AreEqual(1, ruleSet.Rules.Count);
        Rule updated = ruleSet.Rules[0];
        Assert.AreEqual(reviewRule.Id, updated.Id);
        Assert.AreEqual(RuleOrigin.FromReview, updated.Origin);
        Assert.AreEqual(RuleAction.Block, updated.Action);
        Assert.IsTrue(updated.Enabled);
        Assert.AreEqual("updated note", updated.Note);

        // 2. Existing BuiltInTrust rule in RuleSet -> origin becomes User when saved with equal key
        var trustRuleSet = new RuleSet();
        Rule builtInRule = MakeRule(
            target,
            DestinationPattern.Any,
            RuleAction.Allow,
            origin: RuleOrigin.BuiltInTrust,
            enabled: false);
        trustRuleSet.Save(builtInRule);

        Rule userOverride = MakeRule(
            target,
            DestinationPattern.Any,
            RuleAction.Block,
            origin: RuleOrigin.User,
            enabled: true,
            note: "user override");
        trustRuleSet.Save(userOverride);

        Assert.AreEqual(1, trustRuleSet.Rules.Count);
        Assert.AreEqual(builtInRule.Id, trustRuleSet.Rules[0].Id);
        Assert.AreEqual(RuleOrigin.User, trustRuleSet.Rules[0].Origin);
        Assert.AreEqual(RuleAction.Block, trustRuleSet.Rules[0].Action);
        Assert.IsTrue(trustRuleSet.Rules[0].Enabled);
    }

    [TestMethod]
    public void TimedRules_AreProOnly_SkippedInFreeEdition_AndRemovedAtExpiry()
    {
        var store = new RuleStore();
        var proc = new ProcessSnapshot(
            100,
            10,
            @"C:\Apps\Client\Client.exe",
            ProgramSignature.DeveloperId("com.acme.client", "TEAM1", "Acme"));

        DateTimeOffset expiresAt = Now.AddMinutes(30);
        Rule timedRule = MakeRule(
            ProgramTarget.ForProgram(proc.Identity),
            DestinationPattern.Any,
            RuleAction.Allow,
            duration: RuleDuration.UntilTime(expiresAt));

        Assert.IsTrue(timedRule.IsProOnly);
        store.SaveRule(timedRule, Now);

        var conn = new ConnectionAttempt(
            Guid.NewGuid(),
            proc,
            IpAddressValue.Parse("93.184.216.34"),
            443,
            RuleProtocol.Tcp);

        // In Free edition, UntilTime rule is skipped
        store.Edition = GateEdition.Free;
        Assert.IsNull(RuleSelection.SelectWinner(conn, store.BuildDecisionState(), Now.AddMinutes(5)));

        // In Pro edition before expiry, UntilTime rule matches
        store.Edition = GateEdition.Pro;
        Assert.AreEqual(timedRule.Id, RuleSelection.SelectWinner(conn, store.BuildDecisionState(), Now.AddMinutes(5))?.Id);

        // At exact expiry timestamp (now == ExpiresAtUtc), rule is expired and no longer matches
        Assert.IsNull(RuleSelection.SelectWinner(conn, store.BuildDecisionState(), expiresAt));

        // ExpireTimedRules removes it from storage and records a TimedRuleExpired Gate event
        IReadOnlyList<Rule> expired = store.ExpireTimedRules(expiresAt);
        Assert.AreEqual(1, expired.Count);
        Assert.AreEqual(0, store.Rules.Rules.Count);
        Assert.IsTrue(store.Programs.GateEvents.Any(e => e.Kind == GateEventKind.TimedRuleExpired && e.Program == proc.Identity));
    }
}
