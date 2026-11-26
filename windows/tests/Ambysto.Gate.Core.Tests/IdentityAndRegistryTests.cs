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
public sealed class IdentityAndRegistryTests
{
    [TestMethod]
    public void ProgramIdentityFrom_MapsSignaturesPerSpecSection3()
    {
        string samplePath = @"C:\Program Files\SampleApp\Sample.exe";

        // Platform and App Store -> SigningId only
        ProgramIdentity platformId = ProgramIdentity.From(
            ProgramSignature.Platform("com.microsoft.windows.explorer"),
            samplePath);
        Assert.AreEqual(ProgramIdentityKind.SigningId, platformId.Kind);
        Assert.AreEqual("com.microsoft.windows.explorer", platformId.PrimaryId);
        Assert.IsNull(platformId.TeamId);
        Assert.IsTrue(platformId.IsSignedIdentity);

        ProgramIdentity storeId = ProgramIdentity.From(
            ProgramSignature.Store("com.ambysto.storeapp"),
            samplePath);
        Assert.AreEqual(ProgramIdentityKind.SigningId, storeId.Kind);
        Assert.AreEqual("com.ambysto.storeapp", storeId.PrimaryId);
        Assert.IsNull(storeId.TeamId);
        Assert.IsTrue(storeId.IsSignedIdentity);

        // Developer ID and development team -> Team(signingId, teamId)
        ProgramIdentity devIdTeamA = ProgramIdentity.From(
            ProgramSignature.DeveloperId("com.acme.client", "TEAM_A", "Acme Corp"),
            samplePath);
        ProgramIdentity xcodeTeamA = ProgramIdentity.From(
            ProgramSignature.DevelopmentTeam("com.acme.client", "TEAM_A", "Acme Dev"),
            @"D:\Builds\Debug\Sample.exe");
        ProgramIdentity devIdTeamB = ProgramIdentity.From(
            ProgramSignature.DeveloperId("com.acme.client", "TEAM_B", "Other Corp"),
            samplePath);

        Assert.AreEqual(ProgramIdentityKind.Team, devIdTeamA.Kind);
        Assert.AreEqual("com.acme.client", devIdTeamA.PrimaryId);
        Assert.AreEqual("TEAM_A", devIdTeamA.TeamId);
        Assert.IsTrue(devIdTeamA.IsSignedIdentity);

        // Same signingId + same teamId across rebuilds/moves -> equal identity
        Assert.AreEqual(devIdTeamA, xcodeTeamA);

        // Another team with the same signingId -> NEVER matches
        Assert.AreNotEqual(devIdTeamA, devIdTeamB);
        Assert.AreNotEqual(platformId, ProgramIdentity.Team("com.microsoft.windows.explorer", "TEAM_A"));

        // AdHoc, Unsigned, and Invalid -> normalized file path
        ProgramIdentity adHocId = ProgramIdentity.From(
            ProgramSignature.AdHocSigned("com.acme.client"),
            samplePath);
        ProgramIdentity unsignedId = ProgramIdentity.From(
            ProgramSignature.UnsignedBinary(),
            samplePath);
        ProgramIdentity brokenId = ProgramIdentity.From(
            ProgramSignature.Broken("com.acme.client", "TEAM_A"),
            samplePath);

        Assert.AreEqual(ProgramIdentityKind.Path, adHocId.Kind);
        Assert.AreEqual("C:/Program Files/SampleApp/Sample.exe", adHocId.PrimaryId);
        Assert.IsFalse(adHocId.IsSignedIdentity);
        Assert.AreEqual(adHocId, unsignedId);
        Assert.AreEqual(adHocId, brokenId);
    }

    [TestMethod]
    public void MovingOrUpdatingSignedApp_KeepsIdentityAndRemembersAllLocations()
    {
        var registry = new ProgramRegistry();
        var now = new DateTimeOffset(2026, 10, 25, 10, 0, 0, TimeSpan.Zero);
        ProgramSignature sig = ProgramSignature.DeveloperId("com.ambysto.editor", "AMBYSTO_TEAM", "Ambysto");

        var firstInstall = new ProcessSnapshot(
            processId: 1010,
            startTimeTicks: 100,
            path: @"C:\Program Files\Ambysto Editor\Editor.exe",
            signature: sig);

        var movedInstall = new ProcessSnapshot(
            processId: 2020,
            startTimeTicks: 200,
            path: @"C:\Users\Alice\AppData\Local\Programs\Ambysto Editor\Editor.exe",
            signature: sig);

        Assert.AreEqual(firstInstall.Identity, movedInstall.Identity);

        registry.ObserveProcess(firstInstall, now);
        registry.ObserveProcess(movedInstall, now.AddMinutes(5));

        IReadOnlyList<string> locations = registry.GetRememberedLocations(firstInstall.Identity);
        Assert.AreEqual(2, locations.Count);
        CollectionAssert.Contains(locations.ToList(), "C:/Program Files/Ambysto Editor/Editor.exe");
        CollectionAssert.Contains(locations.ToList(), "C:/Users/Alice/AppData/Local/Programs/Ambysto Editor/Editor.exe");
    }

    [TestMethod]
    public void Ruling1_InvalidSignatureAtRememberedPath_DeactivatesWholeSignedProgramUntilValidAgain()
    {
        var store = new RuleStore();
        var now = new DateTimeOffset(2026, 10, 25, 10, 0, 0, TimeSpan.Zero);
        ProgramSignature validSig = ProgramSignature.DeveloperId("com.acme.sync", "TEAM_SYNC", "Acme Sync");

        string path1 = @"C:\Apps\AcmeSync\AcmeSync.exe";
        string path2 = @"C:\Apps\AcmeSyncBackup\AcmeSync.exe";

        var validCopy1 = new ProcessSnapshot(100, 10, path1, validSig);
        var validCopy2 = new ProcessSnapshot(200, 20, path2, validSig);
        ProgramIdentity signedIdentity = validCopy1.Identity;

        // Observe valid signed program at both paths and create an allow rule for it
        Assert.AreEqual(0, store.Programs.ObserveProcess(validCopy1, now).Count);
        Assert.AreEqual(0, store.Programs.ObserveProcess(validCopy2, now).Count);

        var allowRule = new Rule(
            id: Guid.NewGuid(),
            program: ProgramTarget.ForProgram(signedIdentity),
            destination: DestinationPattern.Any,
            port: null,
            protocol: RuleProtocol.Any,
            action: RuleAction.Allow,
            scope: RuleScope.App,
            duration: RuleDuration.Always,
            origin: RuleOrigin.User,
            enabled: true,
            createdAtUtc: now);
        store.SaveRule(allowRule, now);

        var attemptCopy2 = new ConnectionAttempt(
            Guid.NewGuid(),
            validCopy2,
            IpAddressValue.Parse("93.184.216.34"),
            443,
            RuleProtocol.Tcp,
            "sync.acme.com");

        // While signature is valid, copy 2 matches the signed program's rule
        Rule? winnerBefore = RuleSelection.SelectWinner(attemptCopy2, store.BuildDecisionState(), now);
        Assert.IsNotNull(winnerBefore);
        Assert.AreEqual(allowRule.Id, winnerBefore.Id);

        // Now path1 runs with a broken/unsigned binary (Ruling 1)
        var brokenAtPath1 = new ProcessSnapshot(
            processId: 300,
            startTimeTicks: 30,
            path: path1,
            signature: ProgramSignature.Broken());

        Assert.AreEqual(ProgramIdentityKind.Path, brokenAtPath1.Identity.Kind);
        Assert.AreNotEqual(signedIdentity, brokenAtPath1.Identity);

        IReadOnlyList<RecordedGateEvent> invalidEvents = store.Programs.ObserveProcess(brokenAtPath1, now.AddMinutes(1));
        Assert.AreEqual(1, invalidEvents.Count);
        Assert.AreEqual(GateEventKind.SignatureBecameInvalid, invalidEvents[0].Kind);
        Assert.AreEqual(signedIdentity, invalidEvents[0].Program);
        Assert.IsTrue(store.Programs.IsSignatureInactive(signedIdentity));

        // 1) Broken binary at path1 does not match the signed rule
        var attemptBroken = new ConnectionAttempt(
            Guid.NewGuid(),
            brokenAtPath1,
            IpAddressValue.Parse("93.184.216.34"),
            443,
            RuleProtocol.Tcp,
            "sync.acme.com");
        Assert.IsNull(RuleSelection.SelectWinner(attemptBroken, store.BuildDecisionState(), now.AddMinutes(1)));

        // 2) Even validCopy2 at path2 no longer matches because the whole signed ProgramIdentity is signature-inactive!
        Assert.IsNull(RuleSelection.SelectWinner(attemptCopy2, store.BuildDecisionState(), now.AddMinutes(1)));

        // 3) The rule is still stored (inactive, not deleted)
        Assert.AreEqual(1, store.Rules.Rules.Count);

        // 4) Observing a valid signature with the same identity again restores the program automatically
        IReadOnlyList<RecordedGateEvent> restoredEvents = store.Programs.ObserveProcess(validCopy1, now.AddMinutes(2));
        Assert.AreEqual(1, restoredEvents.Count);
        Assert.AreEqual(GateEventKind.SignatureRestored, restoredEvents[0].Kind);
        Assert.AreEqual(signedIdentity, restoredEvents[0].Program);
        Assert.IsFalse(store.Programs.IsSignatureInactive(signedIdentity));

        Rule? winnerAfterRestore = RuleSelection.SelectWinner(attemptCopy2, store.BuildDecisionState(), now.AddMinutes(2));
        Assert.IsNotNull(winnerAfterRestore);
        Assert.AreEqual(allowRule.Id, winnerAfterRestore.Id);
    }
}
