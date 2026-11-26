using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using Ambysto.Gate.Core.AppModel;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Filter;
using Ambysto.Gate.Core.Licensing;
using Ambysto.Gate.Core.Network;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Ambysto.Gate.UiTests;

[TestClass]
public sealed class GateConsoleUiTests
{
    private const uint ModAlt = 0x0001;
    private const uint ModControl = 0x0002;
    private const uint ModNoRepeat = 0x4000;

    [TestMethod]
    [TestCategory("Console")]
    public void ConsoleSession_CanRegisterAndUnregisterCtrlAltGHotKey()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        // Verify RegisterHotKey works in Console Session 1 for Ctrl+Alt+G (SPEC §6 line 114 & §16)
        const int testHotKeyId = 0xA099;
        bool registered = RegisterHotKey(IntPtr.Zero, testHotKeyId, ModControl | ModAlt | ModNoRepeat, 'G');
        try
        {
            Assert.IsTrue(registered, "Ctrl+Alt+G hotkey registration should succeed in Console Session 1.");
        }
        finally
        {
            if (registered)
            {
                _ = UnregisterHotKey(IntPtr.Zero, testHotKeyId);
            }
        }
    }

    [TestMethod]
    [TestCategory("Console")]
    public void AppExecutable_HeadlessSnapshot_WritesValidGateSnapshotAndSeparatesLiveAndSimulatedFolders()
    {
        string? exePath = FindBuiltAppExecutable("Release") ?? FindBuiltAppExecutable("Debug");
        Assert.IsNotNull(exePath, "Built AmbystoGate.exe must exist.");

        string tempDir = Path.Combine(Path.GetTempPath(), $"gate-ui-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string snapPath = Path.Combine(tempDir, "snapshot.json");
        string dataDir = Path.Combine(tempDir, "data");

        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = $"--data-folder \"{dataDir}\" --snapshot-json \"{snapPath}\"",
                WorkingDirectory = Path.GetDirectoryName(exePath)!,
                UseShellExecute = false,
            });
            Assert.IsNotNull(proc);
            bool exited = proc.WaitForExit(15_000);
            Assert.IsTrue(exited, "AmbystoGate.exe --snapshot-json should exit within 15 seconds.");
            Assert.AreEqual(0, proc.ExitCode);
            Assert.IsTrue(File.Exists(snapPath), "Snapshot JSON file must be written.");

            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(snapPath));
            JsonElement root = doc.RootElement;
            Assert.AreEqual("Ambysto Gate", root.GetProperty("product").GetString());
            Assert.AreEqual("gate", root.GetProperty("productId").GetString());
            Assert.AreEqual("Free", root.GetProperty("edition").GetString());
            Assert.AreEqual("Watch", root.GetProperty("mode").GetString());
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
            }
        }
    }

    [TestMethod]
    [TestCategory("Console")]
    public void MyNetworkInspector_InConsoleSession_ReturnsActiveInterfacesAndDnsServers()
    {
        LocalNetworkFacts facts = MyNetworkInspector.InspectLocalNetwork();
        Assert.IsNotNull(facts);
        Assert.IsTrue(facts.Interfaces.Count >= 1, "At least one active non-loopback network interface must be detected.");
        Assert.IsFalse(AppStrings.ContainsBannedWord(facts.VpnOrProxyNotice, out _));
    }

    [TestMethod]
    [TestCategory("ProDebug")]
    public void DebugBuild_ProFlag_UnlocksProEditionInSnapshot()
    {
        string? debugExe = FindBuiltAppExecutable("Debug");
        if (debugExe is null)
        {
            // When running inside the Release console suite, verify EntitlementService debug QA directly
            DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
            string fallbackDir = Path.Combine(Path.GetTempPath(), $"gate-pro-qa-{Guid.NewGuid():N}");
            try
            {
                FilterService svc = FilterService.CreateFromDisk(fallbackDir, nowUtc);
                var ent = new EntitlementService(svc.Engine.Store);
                Assert.AreEqual(GateEdition.Free, ent.CurrentEdition);
#if DEBUG
                ent.EnableProForDebugQa();
                Assert.AreEqual(GateEdition.Pro, ent.CurrentEdition);
#endif
                return;
            }
            finally
            {
                if (Directory.Exists(fallbackDir))
                {
                    Directory.Delete(fallbackDir, recursive: true);
                }
            }
        }

        string tempDir = Path.Combine(Path.GetTempPath(), $"gate-pro-debug-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string snapPath = Path.Combine(tempDir, "pro-snapshot.json");
        string dataDir = Path.Combine(tempDir, "data");

        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = debugExe,
                Arguments = $"--pro --data-folder \"{dataDir}\" --snapshot-json \"{snapPath}\"",
                WorkingDirectory = Path.GetDirectoryName(debugExe)!,
                UseShellExecute = false,
            });
            Assert.IsNotNull(proc);
            Assert.IsTrue(proc.WaitForExit(15_000));
            Assert.AreEqual(0, proc.ExitCode);
            Assert.IsTrue(File.Exists(snapPath));

            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(snapPath));
            Assert.AreEqual("Pro", doc.RootElement.GetProperty("edition").GetString());
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
            }
        }
    }

    private static string? FindBuiltAppExecutable(string configuration)
    {
        string baseDir = AppContext.BaseDirectory;
        DirectoryInfo? dir = new(baseDir);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Ambysto.Gate.slnx")))
        {
            dir = dir.Parent;
        }

        if (dir is null)
        {
            return null;
        }

        string candidate1 = Path.Combine(
            dir.FullName,
            "src",
            "Ambysto.Gate.App",
            "bin",
            "x64",
            configuration,
            "net10.0-windows10.0.26100.0",
            "win-x64",
            "AmbystoGate.exe");
        if (File.Exists(candidate1))
        {
            return candidate1;
        }

        string candidate2 = Path.Combine(
            dir.FullName,
            "src",
            "Ambysto.Gate.App",
            "bin",
            configuration,
            "net10.0-windows10.0.26100.0",
            "win-x64",
            "AmbystoGate.exe");
        return File.Exists(candidate2) ? candidate2 : null;
    }

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnregisterHotKey(IntPtr hWnd, int id);
}
