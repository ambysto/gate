using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Lists;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Simulation;
using Ambysto.Gate.Core.Trust;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Ambysto.Gate.Core.Tests;

[TestClass]
public sealed class DecisionEngineAndFlowTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 25, 13, 0, 0, TimeSpan.Zero);

    private static ProcessSnapshot MakeDeveloperApp(
        string signingId = "com.acme.app",
        string teamId = "TEAM1",
        string path = @"C:\Apps\Acme\Acme.exe",
        ProcessAccountKind accountKind = ProcessAccountKind.Owner,
        bool isRunning = true) =>
        new(
            processId: 500,
            startTimeTicks: 50,
            path: path,
            signature: ProgramSignature.DeveloperId(signingId, teamId, "Acme"),
            accountKind: accountKind,
            isAppBundle: true,
            isOnSystemVolume: false,
            isRunning: isRunning);

    private static ProcessSnapshot MakeSystemService(
        string signingId = "com.microsoft.windows.dnscache",
        string path = @"C:\Windows\System32\svchost.exe",
        bool isRunning = true) =>
        new(
            processId: 800,
            startTimeTicks: 80,
            path: path,
            signature: ProgramSignature.Platform(signingId),
            accountKind: ProcessAccountKind.SystemDaemon,
            isAppBundle: false,
            isOnSystemVolume: true,
            isRunning: isRunning);

    [TestMethod]
    public void Step1_PausedOrSetupIncomplete_AllowsAndLabelsCorrectly()
    {
        ProcessSnapshot app = MakeDeveloperApp();
        var conn = new ConnectionAttempt(
            Guid.NewGuid(),
            app,
            IpAddressValue.Parse("93.184.216.34"),
            443,
            RuleProtocol.Tcp,
            "api.example.com");

        // Setup incomplete
        DecisionResult setupRes = DecisionEngine.Decide(conn, new GateState { IsSetupComplete = false, Mode = GateMode.Lockdown }, Now);
        Assert.AreEqual(DecisionVerdict.Allow, setupRes.Verdict);
        Assert.AreEqual(DecisionStep.Step1PausedOrSetupIncomplete, setupRes.Step);
        Assert.AreEqual("setup not complete", setupRes.Reason);
        Assert.AreEqual(app.Identity, setupRes.AttributedProgram);

        // Timed pause (active)
        DecisionResult timedPauseRes = DecisionEngine.Decide(
            conn,
            new GateState { Pause = PauseState.Until(Now.AddMinutes(15)), Mode = GateMode.Lockdown },
            Now);
        Assert.AreEqual(DecisionVerdict.Allow, timedPauseRes.Verdict);
        Assert.AreEqual(DecisionStep.Step1PausedOrSetupIncomplete, timedPauseRes.Step);
        Assert.AreEqual("Gate paused", timedPauseRes.Reason);

        // UntilReEnabled pause
        DecisionResult untilReEnabledRes = DecisionEngine.Decide(
            conn,
            new GateState { Pause = PauseState.UntilReEnabled, Mode = GateMode.Lockdown },
            Now);
        Assert.AreEqual(DecisionVerdict.Allow, untilReEnabledRes.Verdict);
        Assert.AreEqual(DecisionStep.Step1PausedOrSetupIncomplete, untilReEnabledRes.Step);
        Assert.AreEqual("Gate paused", untilReEnabledRes.Reason);

        // QuitUntilNextLogin pause
        DecisionResult quitRes = DecisionEngine.Decide(
            conn,
            new GateState { Pause = PauseState.QuitUntilNextLogin, Mode = GateMode.Lockdown },
            Now);
        Assert.AreEqual(DecisionVerdict.Allow, quitRes.Verdict);
        Assert.AreEqual(DecisionStep.Step1PausedOrSetupIncomplete, quitRes.Step);
        Assert.AreEqual("Gate paused", quitRes.Reason);

        // Expired timed pause does NOT stop at step 1
        DecisionResult expiredPauseRes = DecisionEngine.Decide(
            conn,
            new GateState { Pause = PauseState.Until(Now.AddSeconds(-1)), Mode = GateMode.Lockdown },
            Now);
        Assert.AreEqual(DecisionStep.Step11LockdownBlock, expiredPauseRes.Step);
        Assert.AreEqual(DecisionVerdict.Block, expiredPauseRes.Verdict);
    }

    [TestMethod]
    public void Step2_KernelOrGateItself_AlwaysAllowedInEveryMode()
    {
        var kernelProc = new ProcessSnapshot(
            4,
            1,
            @"C:\Windows\System32\ntoskrnl.exe",
            ProgramSignature.Platform("com.microsoft.windows.kernel"),
            isKernel: true);

        var gateProc = new ProcessSnapshot(
            900,
            90,
            @"C:\Users\Alice\AppData\Local\Programs\Ambysto Gate\AmbystoGate.exe",
            ProgramSignature.DeveloperId("com.ambysto.gate", "AMBYSTO", "Ambysto"),
            isGateItself: true);

        var lockdownState = new GateState { Mode = GateMode.Lockdown };

        DecisionResult kernelRes = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), kernelProc, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp),
            lockdownState,
            Now);
        Assert.AreEqual(DecisionVerdict.Allow, kernelRes.Verdict);
        Assert.AreEqual(DecisionStep.Step2KernelOrGateItself, kernelRes.Step);
        Assert.AreEqual("macOS kernel", kernelRes.Reason);
        Assert.AreEqual("macOS kernel", kernelRes.ActivityLabel);

        DecisionResult gateRes = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), gateProc, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp),
            lockdownState,
            Now);
        Assert.AreEqual(DecisionVerdict.Allow, gateRes.Verdict);
        Assert.AreEqual(DecisionStep.Step2KernelOrGateItself, gateRes.Step);
        Assert.AreEqual("Gate", gateRes.Reason);
        Assert.AreEqual("Gate", gateRes.ActivityLabel);
    }

    [TestMethod]
    public void Step3_ConnectingAppQuit_WithOrWithoutOwningService_AndRunningAppWithService()
    {
        ProcessSnapshot quitApp = MakeDeveloperApp(isRunning: false);
        ProcessSnapshot runningApp = MakeDeveloperApp(isRunning: true);
        ProcessSnapshot runningService = MakeSystemService(isRunning: true);
        ProcessSnapshot quitService = MakeSystemService(isRunning: false);

        var askState = new GateState
        {
            Mode = GateMode.Ask,
            Settings = new GateSettings { TrustPlatformSignedApps = false, TrustInstalledBeforeGate = false },
        };

        // 1. Connecting app has quit and no running owning service -> Block at step 3
        DecisionResult noServiceRes = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), quitApp, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp, owningService: null),
            askState,
            Now);
        Assert.AreEqual(DecisionVerdict.Block, noServiceRes.Verdict);
        Assert.AreEqual(DecisionStep.Step3QuitAppOrOwningService, noServiceRes.Step);
        Assert.AreEqual("connecting app has quit", noServiceRes.Reason);
        Assert.AreEqual(quitApp.Identity, noServiceRes.AttributedProgram);

        // Owning service has also quit -> Block at step 3
        DecisionResult deadServiceRes = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), quitApp, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp, owningService: quitService),
            askState,
            Now);
        Assert.AreEqual(DecisionVerdict.Block, deadServiceRes.Verdict);
        Assert.AreEqual(DecisionStep.Step3QuitAppOrOwningService, deadServiceRes.Step);

        // 2. Connecting app has quit, but running owning system service exists -> evaluated as that service from step 4 onwards (step 10 allows)
        DecisionResult handoffRes = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), quitApp, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp, owningService: runningService),
            askState,
            Now);
        Assert.AreEqual(DecisionVerdict.Allow, handoffRes.Verdict);
        Assert.AreEqual(DecisionStep.Step10SystemServiceTrusted, handoffRes.Step);
        Assert.AreEqual(runningService.Identity, handoffRes.AttributedProgram);

        // 3. Connecting app is STILL running when a service makes a connection for it -> belongs to the app
        DecisionResult stillRunningRes = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), runningApp, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp, owningService: runningService),
            askState,
            Now);
        Assert.AreEqual(DecisionVerdict.Ask, stillRunningRes.Verdict);
        Assert.AreEqual(DecisionStep.Step16Ask, stillRunningRes.Step);
        Assert.AreEqual(runningApp.Identity, stillRunningRes.AttributedProgram);
    }

    [TestMethod]
    public void Step4_OtherHumanAccountAllowed_WhileRootDaemonsServiceAccountsAndOwnerContinue()
    {
        var lockdownState = new GateState { Mode = GateMode.Lockdown };

        ProcessSnapshot otherHuman = MakeDeveloperApp(accountKind: ProcessAccountKind.OtherHuman);
        DecisionResult otherRes = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), otherHuman, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp),
            lockdownState,
            Now);
        Assert.AreEqual(DecisionVerdict.Allow, otherRes.Verdict);
        Assert.AreEqual(DecisionStep.Step4OtherHumanAccount, otherRes.Step);
        Assert.AreEqual("other account", otherRes.Reason);
        Assert.AreEqual("other account", otherRes.ActivityLabel);

        ProcessAccountKind[] continuingKinds =
        [
            ProcessAccountKind.Owner,
            ProcessAccountKind.SystemRoot,
            ProcessAccountKind.SystemDaemon,
            ProcessAccountKind.ServiceAccount,
        ];

        foreach (ProcessAccountKind kind in continuingKinds)
        {
            ProcessSnapshot proc = MakeDeveloperApp(accountKind: kind);
            DecisionResult res = DecisionEngine.Decide(
                new ConnectionAttempt(Guid.NewGuid(), proc, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp),
                lockdownState,
                Now);
            Assert.AreEqual(DecisionStep.Step11LockdownBlock, res.Step, $"Account kind {kind} must not stop at step 4.");
            Assert.AreEqual(DecisionVerdict.Block, res.Verdict);
        }
    }

    [TestMethod]
    public void Step5_Loopback_ChecksIpOnlyPerRuling4_AndRespectsAllowLoopbackSwitch()
    {
        ProcessSnapshot app = MakeDeveloperApp();
        var blockLoopbackRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(app.Identity),
            DestinationPattern.SingleIp("127.0.0.1"),
            null,
            RuleProtocol.Any,
            RuleAction.Block,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            Now);

        // AllowLoopback = true -> allows 127.0.0.1 and ::1 at step 5 BEFORE rules (step 9)
        var stateOn = new GateState
        {
            Mode = GateMode.Lockdown,
            Settings = new GateSettings { AllowLoopback = true },
            Rules = [blockLoopbackRule],
        };

        DecisionResult v4Res = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), app, IpAddressValue.Parse("127.0.0.1"), 8080, RuleProtocol.Tcp),
            stateOn,
            Now);
        Assert.AreEqual(DecisionVerdict.Allow, v4Res.Verdict);
        Assert.AreEqual(DecisionStep.Step5AllowLoopback, v4Res.Step);

        DecisionResult v6Res = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), app, IpAddressValue.Parse("::1"), 8080, RuleProtocol.Tcp),
            stateOn,
            Now);
        Assert.AreEqual(DecisionVerdict.Allow, v6Res.Verdict);
        Assert.AreEqual(DecisionStep.Step5AllowLoopback, v6Res.Step);

        // Ruling 4: hostname "localhost" with a non-loopback IP (93.184.216.34) does NOT match step 5!
        DecisionResult fakeLocalhostRes = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), app, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp, providedName: "localhost"),
            stateOn,
            Now);
        Assert.AreEqual(DecisionStep.Step11LockdownBlock, fakeLocalhostRes.Step);
        Assert.AreEqual(DecisionVerdict.Block, fakeLocalhostRes.Verdict);

        // AllowLoopback = false -> continues past step 5 and hits blockLoopbackRule at step 9
        var stateOff = stateOn with { Settings = new GateSettings { AllowLoopback = false } };
        DecisionResult offRes = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), app, IpAddressValue.Parse("127.0.0.1"), 8080, RuleProtocol.Tcp),
            stateOff,
            Now);
        Assert.AreEqual(DecisionStep.Step9MatchingRule, offRes.Step);
        Assert.AreEqual(DecisionVerdict.Block, offRes.Verdict);
    }

    [TestMethod]
    public void Step6_AllowDns_AllowsTcpAndUdpPort53WhenOn_AndContinuesForPort853OrWhenOff()
    {
        ProcessSnapshot app = MakeDeveloperApp();
        var stateOn = new GateState
        {
            Mode = GateMode.Lockdown,
            Settings = new GateSettings { AllowDns = true },
        };

        // UDP 53 and TCP 53 allowed at step 6
        DecisionResult udp53 = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), app, IpAddressValue.Parse("9.9.9.9"), 53, RuleProtocol.Udp),
            stateOn,
            Now);
        Assert.AreEqual(DecisionVerdict.Allow, udp53.Verdict);
        Assert.AreEqual(DecisionStep.Step6AllowDns, udp53.Step);

        DecisionResult tcp53 = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), app, IpAddressValue.Parse("9.9.9.9"), 53, RuleProtocol.Tcp),
            stateOn,
            Now);
        Assert.AreEqual(DecisionVerdict.Allow, tcp53.Verdict);
        Assert.AreEqual(DecisionStep.Step6AllowDns, tcp53.Step);

        // Port 853 (DNS over TLS) is ordinary traffic -> continues to step 11 Lockdown block
        DecisionResult tcp853 = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), app, IpAddressValue.Parse("9.9.9.9"), 853, RuleProtocol.Tcp),
            stateOn,
            Now);
        Assert.AreEqual(DecisionStep.Step11LockdownBlock, tcp853.Step);
        Assert.AreEqual(DecisionVerdict.Block, tcp853.Verdict);

        // AllowDns = false -> port 53 continues past step 6
        var stateOff = stateOn with { Settings = new GateSettings { AllowDns = false } };
        DecisionResult off53 = DecisionEngine.Decide(
            new ConnectionAttempt(Guid.NewGuid(), app, IpAddressValue.Parse("9.9.9.9"), 53, RuleProtocol.Udp),
            stateOff,
            Now);
        Assert.AreEqual(DecisionStep.Step11LockdownBlock, off53.Step);
    }

    [TestMethod]
    public void Steps7And8_BlockListBeatsAllowListAndAllRulesInPro_AndBothSkippedInFree()
    {
        ProcessSnapshot app = MakeDeveloperApp();
        EndpointList blockList = EndpointList.Parse("overlap.example.com\nblocked.example.com");
        EndpointList allowList = EndpointList.Parse("overlap.example.com\nallowed.example.com");

        var userAllowBlockedRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(app.Identity),
            DestinationPattern.ExactName("overlap.example.com"),
            443,
            RuleProtocol.Tcp,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            Now);

        var userBlockAllowedRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(app.Identity),
            DestinationPattern.ExactName("allowed.example.com"),
            443,
            RuleProtocol.Tcp,
            RuleAction.Block,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            Now);

        var proState = new GateState
        {
            Edition = GateEdition.Pro,
            Mode = GateMode.Lockdown,
            BlockList = blockList,
            AllowList = allowList,
            Rules = [userAllowBlockedRule, userBlockAllowedRule],
        };

        // Step 7: Block list wins over Allow list (step 8) and over user Allow rule (step 9)
        var overlapConn = new ConnectionAttempt(
            Guid.NewGuid(),
            app,
            IpAddressValue.Parse("93.184.216.34"),
            443,
            RuleProtocol.Tcp,
            "overlap.example.com");
        DecisionResult step7Res = DecisionEngine.Decide(overlapConn, proState, Now);
        Assert.AreEqual(DecisionVerdict.Block, step7Res.Verdict);
        Assert.AreEqual(DecisionStep.Step7BlockList, step7Res.Step);
        Assert.AreEqual("block list", step7Res.Reason);

        // Step 8: Allow list wins over user Block rule (step 9) and Lockdown (step 11)
        var allowedConn = new ConnectionAttempt(
            Guid.NewGuid(),
            app,
            IpAddressValue.Parse("93.184.216.34"),
            443,
            RuleProtocol.Tcp,
            "allowed.example.com");
        DecisionResult step8Res = DecisionEngine.Decide(allowedConn, proState, Now);
        Assert.AreEqual(DecisionVerdict.Allow, step8Res.Verdict);
        Assert.AreEqual(DecisionStep.Step8AllowList, step8Res.Step);
        Assert.AreEqual("allow list", step8Res.Reason);

        // In Free edition, steps 7 and 8 are skipped -> hits step 9 rules instead!
        var freeState = proState with { Edition = GateEdition.Free };
        DecisionResult freeOverlapRes = DecisionEngine.Decide(overlapConn, freeState, Now);
        Assert.AreEqual(DecisionVerdict.Allow, freeOverlapRes.Verdict);
        Assert.AreEqual(DecisionStep.Step9MatchingRule, freeOverlapRes.Step);

        DecisionResult freeAllowedRes = DecisionEngine.Decide(allowedConn, freeState, Now);
        Assert.AreEqual(DecisionVerdict.Block, freeAllowedRes.Verdict);
        Assert.AreEqual(DecisionStep.Step9MatchingRule, freeAllowedRes.Step);
    }

    [TestMethod]
    public void Steps9And10_MatchingRuleAndSystemService_FolderBlockAtStep9BlocksUntrustedSystemServicePerSpecSection15()
    {
        ProcessSnapshot sysService = MakeSystemService();
        var conn = new ConnectionAttempt(
            Guid.NewGuid(),
            sysService,
            IpAddressValue.Parse("20.190.159.2"),
            443,
            RuleProtocol.Tcp);

        // SPEC §15 line 236: A folder or "any program" block rule at step 9 blocks a system service that has no trusted entry yet (step 9 comes before step 10)
        var folderBlockRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForFolder(@"C:\Windows\System32"),
            DestinationPattern.Any,
            null,
            RuleProtocol.Any,
            RuleAction.Block,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            Now);

        var stateWithFolderBlock = new GateState
        {
            Mode = GateMode.Lockdown,
            Rules = [folderBlockRule],
        };
        DecisionResult blockedServiceRes = DecisionEngine.Decide(conn, stateWithFolderBlock, Now);
        Assert.AreEqual(DecisionVerdict.Block, blockedServiceRes.Verdict);
        Assert.AreEqual(DecisionStep.Step9MatchingRule, blockedServiceRes.Step);
        Assert.AreEqual(folderBlockRule.Id, blockedServiceRes.WinningRuleId);

        // Step 10: Without a blocking rule at step 9, system service is allowed even in Lockdown and emits CreateTrustedEntry
        var lockdownNoRuleState = new GateState { Mode = GateMode.Lockdown };
        DecisionResult step10Res = DecisionEngine.Decide(conn, lockdownNoRuleState, Now);
        Assert.AreEqual(DecisionVerdict.Allow, step10Res.Verdict);
        Assert.AreEqual(DecisionStep.Step10SystemServiceTrusted, step10Res.Step);
        Assert.AreEqual("system service", step10Res.Reason);
        Assert.AreEqual(1, step10Res.SideEffects.Count);
        Assert.AreEqual(DecisionEffectKind.CreateTrustedEntry, step10Res.SideEffects[0].Kind);
        Assert.IsTrue(step10Res.SideEffects[0].IsSystemService);

        // Once the system service has its own trusted entry, Tier 1 (own program > folder) means it matches at step 9 even if folderBlockRule exists!
        var sim = new FlowSimulator();
        sim.Store.ConfirmLockdown(Array.Empty<ProgramIdentity>(), Now);
        DecisionResult firstSim = sim.Connect(sysService, "20.190.159.2", 443);
        Assert.AreEqual(DecisionStep.Step10SystemServiceTrusted, firstSim.Step);
        sim.Store.SaveRule(folderBlockRule, Now);

        DecisionResult secondSim = sim.Connect(sysService, "20.190.159.2", 443);
        Assert.AreEqual(DecisionVerdict.Allow, secondSim.Verdict);
        Assert.AreEqual(DecisionStep.Step9MatchingRule, secondSim.Step);
        Assert.AreEqual("trusted entry", secondSim.Reason);
    }

    [TestMethod]
    public void Steps11And12_LockdownBlocksBeforeStep12BuiltInTrust_WhileBuiltInTrustCreatesEntryInWatchAndAsk()
    {
        var platformApp = new ProcessSnapshot(
            300,
            30,
            @"C:\Windows\explorer.exe",
            ProgramSignature.Platform("com.microsoft.windows.explorer"),
            isAppBundle: true,
            isOnSystemVolume: true);

        var conn = new ConnectionAttempt(
            Guid.NewGuid(),
            platformApp,
            IpAddressValue.Parse("93.184.216.34"),
            443,
            RuleProtocol.Tcp,
            "www.microsoft.com");

        // Step 11: In Lockdown mode, a platform-signed app with no existing trusted entry is blocked at step 11 (before step 12)
        var lockdownState = new GateState
        {
            Mode = GateMode.Lockdown,
            Settings = new GateSettings { TrustPlatformSignedApps = true },
        };
        DecisionResult step11Res = DecisionEngine.Decide(conn, lockdownState, Now);
        Assert.AreEqual(DecisionVerdict.Block, step11Res.Verdict);
        Assert.AreEqual(DecisionStep.Step11LockdownBlock, step11Res.Step);
        Assert.AreEqual("Lockdown mode", step11Res.Reason);

        // Step 12: In Watch or Ask mode, built-in trust applies at step 12 and creates a trusted entry so the 2nd connection matches at step 9
        var sim = new FlowSimulator();
        sim.Store.ChooseMode(GateMode.Ask, Now);

        DecisionResult firstConn = sim.Connect(platformApp, "93.184.216.34", 443, providedName: "www.microsoft.com");
        Assert.AreEqual(DecisionVerdict.Allow, firstConn.Verdict);
        Assert.AreEqual(DecisionStep.Step12BuiltInTrust, firstConn.Step);
        Assert.AreEqual("built-in trust", firstConn.Reason);
        Assert.IsNotNull(sim.Store.Trust.GetEntry(platformApp.Identity));

        DecisionResult secondConn = sim.Connect(platformApp, "93.184.216.34", 443, providedName: "www.microsoft.com");
        Assert.AreEqual(DecisionVerdict.Allow, secondConn.Verdict);
        Assert.AreEqual(DecisionStep.Step9MatchingRule, secondConn.Step);
        Assert.AreEqual("trusted entry", secondConn.Reason);
    }

    [TestMethod]
    public void Step13_WatchMode_AllowsAndUpdatesSuggestionsUnlessProgramHasDoNotTrustMark()
    {
        ProcessSnapshot app = MakeDeveloperApp();
        var conn = new ConnectionAttempt(
            Guid.NewGuid(),
            app,
            IpAddressValue.Parse("93.184.216.34"),
            443,
            RuleProtocol.Tcp,
            "api.example.com");

        // Normal Watch connection -> Allow at step 13 with UpdateWatchSuggestion effect
        var watchState = new GateState { Mode = GateMode.Watch };
        DecisionResult watchRes = DecisionEngine.Decide(conn, watchState, Now);
        Assert.AreEqual(DecisionVerdict.Allow, watchRes.Verdict);
        Assert.AreEqual(DecisionStep.Step13WatchMode, watchRes.Step);
        Assert.AreEqual("Watch mode", watchRes.Reason);
        Assert.AreEqual(1, watchRes.SideEffects.Count);
        Assert.AreEqual(DecisionEffectKind.UpdateWatchSuggestion, watchRes.SideEffects[0].Kind);

        // With "do not trust" mark -> still Allowed in Watch mode at step 13, but NO suggestion effect (§15 line 222)
        var markedState = watchState with
        {
            DoNotTrustMarks = new HashSet<ProgramIdentity> { app.Identity }.ToFrozenSet(),
        };
        DecisionResult markedRes = DecisionEngine.Decide(conn, markedState, Now);
        Assert.AreEqual(DecisionVerdict.Allow, markedRes.Verdict);
        Assert.AreEqual(DecisionStep.Step13WatchMode, markedRes.Step);
        Assert.AreEqual(0, markedRes.SideEffects.Count);
    }

    [TestMethod]
    public void Step14_AllowedWhileNobodyCouldBeAsked_CoversAllFourUnavailableSessionStates()
    {
        ProcessSnapshot app = MakeDeveloperApp();
        var conn = new ConnectionAttempt(
            Guid.NewGuid(),
            app,
            IpAddressValue.Parse("93.184.216.34"),
            443,
            RuleProtocol.Tcp,
            "api.example.com");

        SessionState[] unavailableSessions =
        [
            new SessionState(IsAppRunning: false, IsUserLoggedIn: true, IsOwnerSessionActive: true, IsScreenLocked: false),
            new SessionState(IsAppRunning: true, IsUserLoggedIn: false, IsOwnerSessionActive: true, IsScreenLocked: false),
            new SessionState(IsAppRunning: true, IsUserLoggedIn: true, IsOwnerSessionActive: false, IsScreenLocked: false),
            new SessionState(IsAppRunning: true, IsUserLoggedIn: true, IsOwnerSessionActive: true, IsScreenLocked: true),
        ];

        foreach (SessionState session in unavailableSessions)
        {
            var state = new GateState
            {
                Mode = GateMode.Ask,
                Session = session,
                Settings = new GateSettings { TimeoutAction = RuleAction.Block },
            };

            DecisionResult res = DecisionEngine.Decide(conn, state, Now);
            Assert.AreEqual(DecisionVerdict.Allow, res.Verdict);
            Assert.AreEqual(DecisionStep.Step14AllowedWhileNobodyCouldBeAsked, res.Step);
            Assert.AreEqual("allowed while nobody could be asked", res.Reason);
            Assert.AreEqual("allowed while nobody could be asked", res.ActivityLabel);
            Assert.AreEqual(1, res.SideEffects.Count);
            Assert.AreEqual(DecisionEffectKind.MarkNeedsReview, res.SideEffects[0].Kind);
            Assert.AreEqual(app.Identity, res.SideEffects[0].Program);
        }
    }

    [TestMethod]
    public void Steps15And16_QuietPeriodTimedOut_CreatingRuleEndsQuietPeriod_AndAskVsJoinQueue()
    {
        var sim = new FlowSimulator(new FakeClock(Now));
        sim.Store.ChooseMode(GateMode.Ask, Now);
        sim.Store.UpdateSettings(sim.Store.Settings with { TimeoutAction = RuleAction.Block }, Now);

        ProcessSnapshot app = MakeDeveloperApp();

        // Step 16: First connection in Ask mode opens prompt (Ask); second connection for same program joins queue (JoinQueue)
        DecisionResult firstAsk = sim.Connect(app, "93.184.216.34", 443, providedName: "one.example.com");
        Assert.AreEqual(DecisionVerdict.Ask, firstAsk.Verdict);
        Assert.AreEqual(DecisionStep.Step16Ask, firstAsk.Step);
        Assert.AreEqual("Ask mode", firstAsk.Reason);

        DecisionResult secondJoin = sim.Connect(app, "93.184.216.35", 443, providedName: "two.example.com");
        Assert.AreEqual(DecisionVerdict.JoinQueue, secondJoin.Verdict);
        Assert.AreEqual(DecisionStep.Step16Ask, secondJoin.Step);
        Assert.AreEqual("joined waiting queue", secondJoin.Reason);

        // Advance 60s to trigger prompt timeout -> starts 10-minute quiet period and marks "needs review"
        var timedOutResolved = sim.AdvanceTime(TimeSpan.FromSeconds(60));
        Assert.AreEqual(2, timedOutResolved.Count);
        Assert.IsTrue(sim.Engine.NeedsReviewPrograms.Contains(app.Identity));
        Assert.IsTrue(sim.Engine.QuietPeriods.ContainsKey(app.Identity));

        // Step 15: During the 10-minute quiet period, new connection receives TimeoutAction (Block) at Step 15
        DecisionResult duringQuiet = sim.Connect(app, "93.184.216.36", 443, providedName: "three.example.com");
        Assert.AreEqual(DecisionVerdict.TimedOut, duringQuiet.Verdict);
        Assert.AreEqual(DecisionStep.Step15QuietPeriodTimedOut, duringQuiet.Step);
        Assert.AreEqual("timed out", duringQuiet.Reason);
        Assert.AreEqual(RuleAction.Block, duringQuiet.AppliedAction);

        // Creating a rule for that program immediately ends its quiet period and clears its "needs review" mark (§5 step 15)
        var specificRule = new Rule(
            Guid.NewGuid(),
            ProgramTarget.ForProgram(app.Identity),
            DestinationPattern.ExactName("allowed-endpoint.example.com"),
            443,
            RuleProtocol.Tcp,
            RuleAction.Allow,
            RuleScope.App,
            RuleDuration.Always,
            RuleOrigin.User,
            true,
            sim.Clock.UtcNow);
        sim.Store.SaveRule(specificRule, sim.Clock.UtcNow);

        Assert.IsFalse(sim.Engine.QuietPeriods.ContainsKey(app.Identity));
        Assert.IsFalse(sim.Engine.NeedsReviewPrograms.Contains(app.Identity));

        // Next connection to a different destination now prompts at Step 16 instead of hitting Step 15!
        DecisionResult afterRuleCreated = sim.Connect(app, "93.184.216.37", 443, providedName: "four.example.com");
        Assert.AreEqual(DecisionVerdict.Ask, afterRuleCreated.Verdict);
        Assert.AreEqual(DecisionStep.Step16Ask, afterRuleCreated.Step);
    }
}
