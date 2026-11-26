using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using Windows.System;

namespace Ambysto.Gate.App;

/// <summary>The ONLY file in <c>windows/src</c> allowed to call <c>Windows.System.Launcher</c> or <c>Process.Start</c>.</summary>
internal static class SystemLauncher
{
    internal static bool SuppressExternalLaunch { get; set; }
    internal static string? LastLaunchTarget { get; private set; }

    internal static Task<bool> OpenWebPageAsync(Uri page)
    {
        ArgumentNullException.ThrowIfNull(page);
        if (page.Scheme != Uri.UriSchemeHttps && page.Scheme != Uri.UriSchemeHttp)
        {
            return Task.FromResult(false);
        }

        LastLaunchTarget = page.ToString();
        if (SuppressExternalLaunch)
        {
            return Task.FromResult(true);
        }

        return Launcher.LaunchUriAsync(page).AsTask();
    }

    internal static bool LaunchExecutable(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) ||
            !Path.IsPathFullyQualified(executablePath) ||
            !File.Exists(executablePath) ||
            (File.GetAttributes(executablePath) & FileAttributes.ReparsePoint) != 0)
        {
            return false;
        }

        LastLaunchTarget = executablePath;
        if (SuppressExternalLaunch)
        {
            return true;
        }

        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = executablePath,
            WorkingDirectory = Path.GetDirectoryName(executablePath) ?? string.Empty,
            UseShellExecute = false,
        });
        return proc is not null;
    }
}
