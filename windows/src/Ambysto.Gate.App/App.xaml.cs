using System;
using System.Globalization;
using System.IO;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace Ambysto.Gate.App;

public partial class App : Application, IDisposable
{
    private GateRuntime? _runtime;

    public void Dispose()
    {
        _runtime?.Dispose();
        GC.SuppressFinalize(this);
    }

    public App()
    {
        UnhandledException += (_, e) => CrashLog.Append("UnhandledException", e.Exception, e.Message);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => CrashLog.Append("AppDomain", e.ExceptionObject as Exception, null);
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            AlertNotifier.UseAppId();
            AppOptions options = AppOptions.Parse(Environment.GetCommandLineArgs());

            if (!string.IsNullOrWhiteSpace(options.SnapshotJsonPath))
            {
                GateRuntime.RunHeadlessSnapshotAndExit(options);
                Environment.Exit(0);
                return;
            }

            _runtime = new GateRuntime(options, DispatcherQueue.GetForCurrentThread());
            _runtime.ShowMainWindow(options.OpenTarget);
        }
        catch (Exception ex)
        {
            CrashLog.Append("OnLaunched", ex, null);
            throw;
        }
    }
}

internal static class CrashLog
{
    internal static void Append(string where, Exception? exception, string? message)
    {
        try
        {
            string folder = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Ambysto Gate (Live)");
            Directory.CreateDirectory(folder);
            string text = string.Create(
                CultureInfo.InvariantCulture,
                $"--- {DateTime.UtcNow:O} {where}\nmessage: {message}\n{exception}\n");
            File.AppendAllText(Path.Combine(folder, "crash.log"), text);
        }
        catch (Exception)
        {
        }
    }
}
