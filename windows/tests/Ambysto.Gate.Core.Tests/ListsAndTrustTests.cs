using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Lists;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Store;
using Ambysto.Gate.Core.Trust;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Ambysto.Gate.Core.Tests;

[TestClass]
public sealed class ListsAndTrustTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 25, 12, 0, 0, TimeSpan.Zero);

    [TestMethod]
    public void EndpointListParse_SupportsAllSpecSection9Formats_AndCountsSkippedInvalidLines()
    {
        string raw = """
            # Full-line hash comment
            ; Full-line semicolon comment

            Ads.Example.COM. # inline comment
            *.Tracker.Example.org ; semicolon inline
            0.0.0.0 metrics.example.net
            127.0.0.1 telemetry.example.net
            203.0.113.5
            2001:db8::abcd
            198.51.100.0/24
            2001:db8:1234::/48
            203.0.113.9:8443
            [2001:db8::9]:9443

            # Invalid lines below should be skipped and counted:
            999.999.999.999
            203.0.113.9:70000
            [2001:db8::9:443
            two tokens without hosts prefix
            """;

        EndpointList list = EndpointList.Parse(raw);
        Assert.AreEqual(10, list.Entries.Count);
        Assert.AreEqual(4, list.SkippedInvalidLineCount);

        IpAddressValue unrelatedIp = IpAddressValue.Parse("93.184.216.34");

        // Exact name & hosts-file entries (match provided name only, case-insensitive)
        Assert.IsTrue(list.Matches("ADS.EXAMPLE.COM", unrelatedIp, 443));
        Assert.IsFalse(list.Matches("sub.ads.example.com", unrelatedIp, 443));
        Assert.IsTrue(list.Matches("metrics.example.net", unrelatedIp, 80));
        Assert.IsTrue(list.Matches("telemetry.example.net", unrelatedIp, 80));

        // *.domain matches domain itself and subdomains
        Assert.IsTrue(list.Matches("tracker.example.org", unrelatedIp, 443));
        Assert.IsTrue(list.Matches("a.b.tracker.example.org", unrelatedIp, 443));
        Assert.IsFalse(list.Matches("nottracker.example.org", unrelatedIp, 443));

        // Single IPv4, IPv6, and CIDR ranges
        Assert.IsTrue(list.Matches(null, IpAddressValue.Parse("203.0.113.5"), 443));
        Assert.IsTrue(list.Matches(null, IpAddressValue.Parse("2001:db8::abcd"), 443));
        Assert.IsTrue(list.Matches(null, IpAddressValue.Parse("198.51.100.200"), 80));
        Assert.IsTrue(list.Matches(null, IpAddressValue.Parse("2001:db8:1234:5678::1"), 80));

        // IPv4:port and [IPv6]:port match only on that specific port
        Assert.IsTrue(list.Matches(null, IpAddressValue.Parse("203.0.113.9"), 8443));
        Assert.IsFalse(list.Matches(null, IpAddressValue.Parse("203.0.113.9"), 443));
        Assert.IsTrue(list.Matches(null, IpAddressValue.Parse("2001:db8::9"), 9443));
        Assert.IsFalse(list.Matches(null, IpAddressValue.Parse("2001:db8::9"), 443));
    }

    [TestMethod]
    public void ListSourceConfigAndState_ValidatesHttpsAndIntervals_AndKeepsLastGoodCopyOnFailure()
    {
        // Interval bounds: 1 hour .. 7 days
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            new ListSourceConfig("https://example.com/list.txt", TimeSpan.FromMinutes(59)));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            new ListSourceConfig("https://example.com/list.txt", TimeSpan.FromDays(7) + TimeSpan.FromMinutes(1)));

        // HTTP rejected, HTTPS accepted
        Assert.ThrowsExactly<ArgumentException>(() =>
            new ListSourceConfig("http://example.com/list.txt", TimeSpan.FromHours(24)));

        var httpsCfg = new ListSourceConfig("https://example.com/list.txt", TimeSpan.FromHours(1));
        Assert.AreEqual(ListSourceKind.HttpsUrl, httpsCfg.Kind);

        var fileCfg = new ListSourceConfig(@"C:\Lists\blocklist.txt", TimeSpan.FromDays(7));
        Assert.AreEqual(ListSourceKind.LocalFile, fileCfg.Kind);

        // State before first load -> empty; first load failure -> stays empty with warning
        var state = new ListSourceState();
        state.SetSource(httpsCfg);
        Assert.IsFalse(state.HasLoadedCopy);
        Assert.AreEqual(0, state.ActiveList.Entries.Count);
        Assert.IsTrue(state.IsRefreshDue(Now));

        state.RecordLoadFailure("Network unreachable", Now);
        Assert.IsFalse(state.HasLoadedCopy);
        Assert.AreEqual(0, state.ActiveList.Entries.Count);
        Assert.AreEqual("Network unreachable", state.WarningMessage);

        // Load success populates list
        DateTimeOffset loadedAt = Now.AddHours(1);
        state.RecordLoadSuccess("bad.example.com\n203.0.113.10\n", loadedAt);
        Assert.IsTrue(state.HasLoadedCopy);
        Assert.AreEqual(2, state.ActiveList.Entries.Count);
        Assert.IsNull(state.WarningMessage);
        Assert.IsFalse(state.IsRefreshDue(loadedAt.AddMinutes(30)));
        Assert.IsTrue(state.IsRefreshDue(loadedAt.AddHours(1)));

        // Later load failure preserves last good copy while recording the warning
        state.RecordLoadFailure("HTTP 503", loadedAt.AddHours(1));
        Assert.IsTrue(state.HasLoadedCopy);
        Assert.AreEqual(2, state.ActiveList.Entries.Count);
        Assert.IsTrue(state.ActiveList.Matches("bad.example.com", null, 443));
        Assert.AreEqual("HTTP 503", state.WarningMessage);
    }

    [TestMethod]
    public void ExclusionList_MatchesShellsNetworkToolsRuntimesPackageRunners_WithVersionStripping_AndCancelsAllBuiltInTrust()
    {
        string[] excludedInputs =
        [
            "sh",
            "bash",
            "zsh",
            "cmd.exe",
            "powershell.exe",
            "pwsh",
            "curl",
            "curl.exe",
            "nc",
            "ssh",
            "scp",
            "sftp",
            "rsync",
            "ftp",
            "telnet",
            "whois",
            "nscurl",
            "openssl",
            "git.exe",
            "python3.11",
            "/usr/bin/python3.12",
            @"C:\Python\python3.13.exe",
            "ruby3.2",
            "perl5.34",
            "php8.3",
            "node20",
            "tclsh8.6",
            "wish8.6",
            "osascript",
            "osacompile",
            "shortcuts",
            "automator",
            "npm.cmd",
            "npx.cmd",
            "pip3.11",
            "cargo.exe",
        ];

        foreach (string tool in excludedInputs)
        {
            Assert.IsTrue(ExclusionList.IsExcluded(tool), $"Expected '{tool}' to be on the exclusion list.");
        }

        Assert.IsFalse(ExclusionList.IsExcluded("Safari"));
        Assert.IsFalse(ExclusionList.IsExcluded(@"C:\Windows\explorer.exe"));
        Assert.IsFalse(ExclusionList.IsExcluded(@"C:\Program Files\Ambysto\AmbystoGate.exe"));

        // Even if a tool is platform-signed, on the system volume, not an app bundle, in installed-before, and in Simulator:
        // the exclusion list cancels EVERY kind of built-in trust.
        var platformCurl = new ProcessSnapshot(
            processId: 500,
            startTimeTicks: 50,
            path: "/usr/bin/python3.12",
            signature: ProgramSignature.Platform("com.apple.python3"),
            isAppBundle: false,
            isOnSystemVolume: true,
            isSimulatorApp: true);

        var installedBefore = new HashSet<ProgramIdentity> { platformCurl.Identity };
        Assert.IsFalse(BuiltInTrust.IsSystemService(platformCurl));
        Assert.AreEqual(0, BuiltInTrust.QualifyingSwitches(platformCurl, installedBefore).Count);
    }

    [TestMethod]
    public void BuiltInTrustAndTrustStore_MultiSwitchQualification_DoNotTrustMarks_UserEnabledException_AndRestoreBuiltInTrust()
    {
        // 1. System service qualification (§8 step 10): platform-signed, on system volume, not app bundle, not excluded
        var validService = new ProcessSnapshot(
            100,
            10,
            @"C:\Windows\System32\svchost.exe",
            ProgramSignature.Platform("com.microsoft.windows.svchost"),
            isAppBundle: false,
            isOnSystemVolume: true);
        Assert.IsTrue(BuiltInTrust.IsSystemService(validService));

        // App bundle on system volume is NOT a system service (it's a platform-signed app for step 12)
        var safari = new ProcessSnapshot(
            200,
            20,
            "/System/Applications/Safari.app/Contents/MacOS/Safari",
            ProgramSignature.Platform("com.apple.Safari"),
            isAppBundle: true,
            isOnSystemVolume: true);
        Assert.IsFalse(BuiltInTrust.IsSystemService(safari));

        // Developer ID app by Apple/Microsoft is NOT platform-signed (§15 line 225)
        var devSigned = new ProcessSnapshot(
            201,
            21,
            @"C:\Windows\System32\devtool.exe",
            ProgramSignature.DeveloperId("com.apple.devtool", "APPLE_DEV", "Apple Inc."),
            isAppBundle: false,
            isOnSystemVolume: true);
        Assert.IsFalse(BuiltInTrust.IsSystemService(devSigned));

        // 2. Multi-switch qualification: Safari qualifies for both PlatformSignedApps and InstalledBeforeGate
        var installedBefore = new HashSet<ProgramIdentity> { safari.Identity };
        IReadOnlySet<TrustSwitch> safariSwitches = BuiltInTrust.QualifyingSwitches(safari, installedBefore);
        CollectionAssert.AreEquivalent(
            new[] { TrustSwitch.PlatformSignedApps, TrustSwitch.InstalledBeforeGate },
            safariSwitches.ToList());

        var trustStore = new TrustStore();
        TrustedEntry? entry = trustStore.RecordTrustedEntry(safari.Identity, safariSwitches, isSystemService: false, Now);
        Assert.IsNotNull(entry);

        var bothOn = new GateSettings { TrustPlatformSignedApps = true, TrustInstalledBeforeGate = true };
        var oneOn = new GateSettings { TrustPlatformSignedApps = false, TrustInstalledBeforeGate = true };
        var bothOff = new GateSettings { TrustPlatformSignedApps = false, TrustInstalledBeforeGate = false };

        Assert.AreEqual(TrustedEntryStatus.Active, trustStore.GetEntry(safari.Identity)!.GetStatus(bothOn));
        // Turning off one switch keeps Safari active because the other qualifying switch is still on!
        Assert.AreEqual(TrustedEntryStatus.Active, trustStore.GetEntry(safari.Identity)!.GetStatus(oneOn));
        // Turning off all qualifying switches makes the entry OffBySwitch
        Assert.AreEqual(TrustedEntryStatus.OffBySwitch, trustStore.GetEntry(safari.Identity)!.GetStatus(bothOff));
        Assert.AreEqual(0, trustStore.GetActiveTrustedRules(bothOff).Count);

        // 3. DisableEntry sets "do not trust" mark; turning switches back on does NOT re-enable it
        Assert.IsTrue(trustStore.DisableEntry(safari.Identity));
        Assert.IsTrue(trustStore.HasDoNotTrustMark(safari.Identity));
        Assert.AreEqual(TrustedEntryStatus.NotTrustedByUserChoice, trustStore.GetEntry(safari.Identity)!.GetStatus(bothOn));
        Assert.IsNull(trustStore.RecordTrustedEntry(safari.Identity, safariSwitches, isSystemService: false, Now));

        // 4. EnableEntryByHand while switches are off clears mark and creates a UserEnabledException that stays active
        Assert.IsTrue(trustStore.EnableEntryByHand(safari.Identity));
        Assert.IsFalse(trustStore.HasDoNotTrustMark(safari.Identity));
        Assert.IsTrue(trustStore.GetEntry(safari.Identity)!.UserEnabledException);
        Assert.AreEqual(TrustedEntryStatus.Active, trustStore.GetEntry(safari.Identity)!.GetStatus(bothOff));

        // 5. DeleteEntry removes the entry and sets "do not trust" mark; RestoreBuiltInTrust clears the mark so next connection re-creates it
        Assert.IsTrue(trustStore.DeleteEntry(safari.Identity));
        Assert.IsNull(trustStore.GetEntry(safari.Identity));
        Assert.IsTrue(trustStore.HasDoNotTrustMark(safari.Identity));
        Assert.IsNull(trustStore.RecordTrustedEntry(safari.Identity, safariSwitches, isSystemService: false, Now));

        trustStore.RestoreBuiltInTrust(safari.Identity);
        Assert.IsFalse(trustStore.HasDoNotTrustMark(safari.Identity));
        TrustedEntry? recreated = trustStore.RecordTrustedEntry(safari.Identity, safariSwitches, isSystemService: false, Now);
        Assert.IsNotNull(recreated);
        Assert.AreEqual(TrustedEntryStatus.Active, recreated.GetStatus(bothOn));
    }

    [TestMethod]
    public void InstalledBeforeScanner_RecordsValidInternalPreSetupBundlesAndSameTeamHelpers_RejectsExternalPostSetupAndMismatchedTeams()
    {
        DateTimeOffset setupTime = Now;
        ProgramSignature teamASig = ProgramSignature.DeveloperId("com.acme.suite", "TEAM_A", "Acme");
        ProgramSignature helperSameTeamSig = ProgramSignature.DeveloperId("com.acme.suite.helper", "TEAM_A", "Acme");
        ProgramSignature helperOtherTeamSig = ProgramSignature.DeveloperId("com.other.sdk", "TEAM_B", "Other");
        ProgramSignature helperUnsignedSig = ProgramSignature.UnsignedBinary();
        ProgramSignature helperCurlSig = ProgramSignature.DeveloperId("com.acme.curl", "TEAM_A", "Acme");

        var validBundle = new ScannedExecutableItem(
            Path: @"C:\Program Files\AcmeSuite\AcmeSuite.exe",
            InstalledAtUtc: setupTime.AddDays(-5),
            IsOnInternalFixedDisk: true,
            Signature: teamASig,
            NestedHelpers:
            [
                new ScannedExecutableItem(
                    @"C:\Program Files\AcmeSuite\AcmeHelper.exe",
                    setupTime.AddDays(-5),
                    IsOnInternalFixedDisk: true,
                    Signature: helperSameTeamSig),
                new ScannedExecutableItem(
                    @"C:\Program Files\AcmeSuite\OtherTeamHelper.exe",
                    setupTime.AddDays(-5),
                    IsOnInternalFixedDisk: true,
                    Signature: helperOtherTeamSig),
                new ScannedExecutableItem(
                    @"C:\Program Files\AcmeSuite\UnsignedHelper.exe",
                    setupTime.AddDays(-5),
                    IsOnInternalFixedDisk: true,
                    Signature: helperUnsignedSig),
                new ScannedExecutableItem(
                    @"C:\Program Files\AcmeSuite\curl.exe",
                    setupTime.AddDays(-5),
                    IsOnInternalFixedDisk: true,
                    Signature: helperCurlSig),
            ]);

        var externalDiskBundle = new ScannedExecutableItem(
            Path: @"E:\PortableApps\ExternalApp.exe",
            InstalledAtUtc: setupTime.AddDays(-10),
            IsOnInternalFixedDisk: false,
            Signature: ProgramSignature.DeveloperId("com.acme.external", "TEAM_A", "Acme"));

        var installedAfterSetupBundle = new ScannedExecutableItem(
            Path: @"C:\Program Files\LateApp\LateApp.exe",
            InstalledAtUtc: setupTime.AddMinutes(1),
            IsOnInternalFixedDisk: true,
            Signature: ProgramSignature.DeveloperId("com.acme.late", "TEAM_A", "Acme"));

        var brokenBundle = new ScannedExecutableItem(
            Path: @"C:\Program Files\BrokenApp\BrokenApp.exe",
            InstalledAtUtc: setupTime.AddDays(-2),
            IsOnInternalFixedDisk: true,
            Signature: ProgramSignature.Broken("com.acme.broken", "TEAM_A"));

        IReadOnlySet<ProgramIdentity> recorded = InstalledBeforeScanner.ScanItems(
            [validBundle, externalDiskBundle, installedAfterSetupBundle, brokenBundle],
            setupTime);

        Assert.AreEqual(2, recorded.Count);
        Assert.IsTrue(recorded.Contains(ProgramIdentity.Team("com.acme.suite", "TEAM_A")));
        Assert.IsTrue(recorded.Contains(ProgramIdentity.Team("com.acme.suite.helper", "TEAM_A")));
        Assert.IsFalse(recorded.Contains(ProgramIdentity.Team("com.other.sdk", "TEAM_B")));
        Assert.IsFalse(recorded.Contains(ProgramIdentity.Team("com.acme.external", "TEAM_A")));
        Assert.IsFalse(recorded.Contains(ProgramIdentity.Team("com.acme.late", "TEAM_A")));
    }
}
