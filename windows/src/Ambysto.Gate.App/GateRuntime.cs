using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using Ambysto.Gate.Core.AppModel;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Filter;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Licensing;
using Ambysto.Gate.Core.Network;
using Ambysto.Gate.Core.Rules;
using Microsoft.UI.Dispatching;

namespace Ambysto.Gate.App;

internal sealed class AppOptions
{
    public string? OpenTarget { get; set; }
    public string? SnapshotJsonPath { get; set; }
    public string? DataFolderPath { get; set; }
    public bool DemoPrompts { get; set; }
    public bool DemoWatch { get; set; }
#if DEBUG
    public bool DebugPro { get; set; }
    public string? DebugUpdateQaUrl { get; set; }
#endif

    public bool IsSimulatedMode => DemoPrompts || DemoWatch;

    public static AppOptions Parse(string[] args)
    {
        var opts = new AppOptions();
        for (int i = 1; i < args.Length; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, "--open", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                opts.OpenTarget = args[++i];
            }
            else if (string.Equals(arg, "--snapshot-json", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                opts.SnapshotJsonPath = args[++i];
            }
            else if (string.Equals(arg, "--data-folder", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                opts.DataFolderPath = args[++i];
            }
            else if (string.Equals(arg, "--no-shell-launch", StringComparison.OrdinalIgnoreCase))
            {
                // QA: the launcher answers yes without opening anything, so UI tests can click a link button.
                SystemLauncher.SuppressExternalLaunch = true;
            }
            else if (string.Equals(arg, "--demo-prompts", StringComparison.OrdinalIgnoreCase))
            {
                opts.DemoPrompts = true;
            }
            else if (string.Equals(arg, "--demo-watch", StringComparison.OrdinalIgnoreCase))
            {
                opts.DemoWatch = true;
            }
#if DEBUG
            else if (string.Equals(arg, "--pro", StringComparison.OrdinalIgnoreCase))
            {
                opts.DebugPro = true;
            }
            else if (string.Equals(arg, "--update-qa", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                opts.DebugUpdateQaUrl = args[++i];
            }
#endif
        }

        return opts;
    }

    public string ResolveDataFolder()
    {
        if (!string.IsNullOrWhiteSpace(DataFolderPath))
        {
            return Path.GetFullPath(DataFolderPath);
        }

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string folderName = IsSimulatedMode
            ? "Ambysto Gate (Simulated)"
            : "Ambysto Gate (Live)";
        return Path.Combine(localAppData, folderName);
    }
}

internal sealed class GateRuntime : IDisposable
{
    private readonly DispatcherQueue _dispatcher;
    private readonly DispatcherQueueTimer _pollTimer;
    private readonly UserModeConnectionMonitor _monitor = new();
    private readonly TrayIconController _trayIcon;
    private readonly GlobalHotKeyController _hotKey;
    private MainWindow? _mainWindow;
    private PromptWindow? _promptWindow;
    private bool _disposed;

    public AppOptions Options { get; }
    public string DataDirectory { get; }
    public GateController Controller { get; }
    public EntitlementService Entitlements { get; }

    public GateRuntime(AppOptions options, DispatcherQueue dispatcher)
    {
        Options = options ?? throw new ArgumentNullException(nameof(options));
        _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));

        DataDirectory = options.ResolveDataFolder();
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;

        FilterService service = FilterService.CreateFromDisk(
            DataDirectory,
            nowUtc,
            reverseResolver: new DnsReverseResolver());

        Controller = new GateController(service);
        Entitlements = new EntitlementService(Controller.Store);

#if DEBUG
        if (options.DebugPro)
        {
            Entitlements.EnableProForDebugQa();
        }
#endif

        // SPEC §15 line 226: Opening Gate by hand after Quit turns filtering back on immediately.
        Controller.Engine.OpenGateByHand(nowUtc);

        if (options.DemoPrompts)
        {
            SeedDemoPrompts(nowUtc);
        }
        else if (options.DemoWatch)
        {
            SeedDemoWatch(nowUtc);
        }

        _trayIcon = new TrayIconController(
            onLeftClick: () => _dispatcher.TryEnqueue(() => ShowMainWindow("activity")),
            onRightClick: () => _dispatcher.TryEnqueue(() => ShowMainWindow("modes")));

        _hotKey = new GlobalHotKeyController(() => _dispatcher.TryEnqueue(FocusPromptViaShortcut));

        _pollTimer = _dispatcher.CreateTimer();
        _pollTimer.Interval = TimeSpan.FromSeconds(1);
        _pollTimer.Tick += OnPollTimerTick;
        _pollTimer.Start();

        RefreshUiState(nowUtc);
    }

    public static void RunHeadlessSnapshotAndExit(AppOptions options)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        string dataDir = options.ResolveDataFolder();
        FilterService service = FilterService.CreateFromDisk(dataDir, nowUtc);
        var controller = new GateController(service);
        var entitlements = new EntitlementService(controller.Store);
#if DEBUG
        if (options.DebugPro)
        {
            entitlements.EnableProForDebugQa();
        }
#endif
        MenuStatusModel status = controller.GetMenuStatus(nowUtc);
        LocalNetworkFacts net = MyNetworkInspector.InspectLocalNetwork();

        var snapshot = new
        {
            product = "Ambysto Gate",
            productId = GateLicenseConfig.ProductId,
            edition = entitlements.CurrentEdition.ToString(),
            mode = status.CurrentMode.ToString(),
            statusLine = status.StatusLine,
            dataDirectory = dataDir,
            interfaceCount = net.Interfaces.Count,
            dnsServerCount = net.DnsServers.Count,
            timestampUtc = nowUtc,
        };

        string json = JsonSerializer.Serialize(snapshot, new JsonSerializerOptions { WriteIndented = true });
        string outPath = Path.GetFullPath(options.SnapshotJsonPath!);
        string? dir = Path.GetDirectoryName(outPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        File.WriteAllText(outPath, json, Encoding.UTF8);
    }

    public void ShowMainWindow(string? targetSection = null)
    {
        if (_mainWindow is null)
        {
            _mainWindow = new MainWindow(this);
            _mainWindow.Closed += (_, _) => _mainWindow = null;
        }

        _mainWindow.Activate();
        if (!string.IsNullOrWhiteSpace(targetSection))
        {
            _mainWindow.NavigateToSection(targetSection);
        }
    }

    public void FocusPromptViaShortcut()
    {
        Controller.Prompts.Focus.FocusByGlobalShortcut();
        EnsurePromptWindowUpdated(DateTimeOffset.UtcNow, activateFocus: true);
    }

    public void RefreshUiState(DateTimeOffset nowUtc)
    {
        Controller.Service.Tick(nowUtc);
        MenuStatusModel status = Controller.GetMenuStatus(nowUtc);
        _trayIcon.Update(status);
        SuiteGlanceWriter.WriteGlance(DataDirectory, status, nowUtc);
        EnsurePromptWindowUpdated(nowUtc, activateFocus: false);
        _mainWindow?.RefreshView(nowUtc);
    }

    private void OnPollTimerTick(DispatcherQueueTimer sender, object args)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        if (!Options.IsSimulatedMode)
        {
            IReadOnlyList<ConnectionAttempt> newConns = _monitor.PollNewOutboundConnections();
            foreach (ConnectionAttempt conn in newConns)
            {
                Controller.Service.HandleNewConnection(conn, nowUtc, initialBytesIn: 512, initialBytesOut: 256);
            }
        }

        RefreshUiState(nowUtc);
    }

    private void EnsurePromptWindowUpdated(DateTimeOffset nowUtc, bool activateFocus)
    {
        PromptBoard board = Controller.Service.GetPromptBoard(nowUtc);
        if (board.TopPrompt is null)
        {
            if (_promptWindow is not null)
            {
                _promptWindow.Close();
                _promptWindow = null;
            }

            return;
        }

        if (_promptWindow is null)
        {
            _promptWindow = new PromptWindow(this);
            _promptWindow.Closed += (_, _) => _promptWindow = null;
            _promptWindow.ShowNonActivating();
        }

        _promptWindow.BindSnapshot(board.TopPrompt, board.WaitingAppsCount, nowUtc);
        if (activateFocus)
        {
            _promptWindow.ActivateByUserFocus();
        }
    }

    private void SeedDemoPrompts(DateTimeOffset nowUtc)
    {
        Controller.Store.ChooseMode(GateMode.Ask, nowUtc);

        var parentTerminal = new ProcessAncestor(
            Identity: ProgramIdentity.Team("com.microsoft.WindowsTerminal", "MSFT"),
            Name: "WindowsTerminal.exe",
            Path: "C:/Program Files/WindowsApps/WindowsTerminal.exe",
            ProcessId: 1200,
            StartTimeTicks: 100);

        var app1 = new ProcessSnapshot(
            processId: 4100,
            startTimeTicks: 200,
            path: "C:/Program Files/Acme/Studio.exe",
            signature: ProgramSignature.DeveloperId("com.acme.studio", "TEAMACME1", "Acme Corp"),
            ancestors: [parentTerminal]);

        var app2 = new ProcessSnapshot(
            processId: 4200,
            startTimeTicks: 300,
            path: "C:/Users/alice/Tools/custom-sync.exe",
            signature: ProgramSignature.UnsignedBinary(),
            ancestors: [parentTerminal]);

        var app3 = new ProcessSnapshot(
            processId: 4300,
            startTimeTicks: 400,
            path: "C:/Program Files/Git/usr/bin/curl.exe",
            signature: ProgramSignature.DeveloperId("se.haxx.curl", "TEAMCURL", "cURL Project"),
            ancestors: [parentTerminal]);

        Controller.Service.HandleNewConnection(
            new ConnectionAttempt(Guid.NewGuid(), app1, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp, "api.acme.example.com"),
            nowUtc);
        Controller.Service.HandleNewConnection(
            new ConnectionAttempt(Guid.NewGuid(), app2, IpAddressValue.Parse("198.51.100.42"), 8443, RuleProtocol.Tcp),
            nowUtc.AddSeconds(1));
        Controller.Service.HandleNewConnection(
            new ConnectionAttempt(Guid.NewGuid(), app3, IpAddressValue.Parse("203.0.113.19"), 443, RuleProtocol.Tcp, "releases.example.org"),
            nowUtc.AddSeconds(2));
    }

    private void SeedDemoWatch(DateTimeOffset nowUtc)
    {
        Controller.Store.CompleteInitialSetup(new GateSettings { WatchDays = 7 }, Array.Empty<ProgramIdentity>(), nowUtc.AddDays(-8));
        var app1 = new ProcessSnapshot(
            processId: 5100,
            startTimeTicks: 100,
            path: "C:/Program Files/Contoso/Reader.exe",
            signature: ProgramSignature.DeveloperId("com.contoso.reader", "CONTOSO1", "Contoso Ltd"));
        var curl = new ProcessSnapshot(
            processId: 5200,
            startTimeTicks: 200,
            path: "C:/Windows/System32/curl.exe",
            signature: ProgramSignature.Platform("microsoft.curl"));

        Controller.Service.HandleNewConnection(
            new ConnectionAttempt(Guid.NewGuid(), app1, IpAddressValue.Parse("93.184.216.34"), 443, RuleProtocol.Tcp, "sync.contoso.com"),
            nowUtc.AddDays(-1));
        Controller.Service.HandleNewConnection(
            new ConnectionAttempt(Guid.NewGuid(), curl, IpAddressValue.Parse("203.0.113.10"), 443, RuleProtocol.Tcp, "packages.example.com"),
            nowUtc.AddHours(-2));
        Controller.Store.CheckEndOfWatch(nowUtc);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;

        _pollTimer.Stop();
        Controller.OutsideLookups.ClearInMemoryCacheOnQuit();
        Controller.Service.SaveToDisk(DateTimeOffset.UtcNow);
        _hotKey.Dispose();
        _trayIcon.Dispose();
    }
}
