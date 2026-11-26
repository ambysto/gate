using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Ambysto.Gate.Core.Identity;

namespace Ambysto.Gate.Core.Trust;

public enum TrustSwitch
{
    PlatformSignedApps,
    InstalledBeforeGate,
    SimulatorApps,
    AllowDns,
    AllowLoopback,
}

/// <summary>
/// SPEC §8: Fixed read-only exclusion list of general-purpose command-line tools and runtime interpreters.
/// The exclusion list cancels every kind of built-in trust whoever signed the tool.
/// </summary>
public static class ExclusionList
{
    private static readonly string[] OrderedNames =
    [
        // Shells
        "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh",
        // Network & transfer tools
        "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "ftp", "telnet", "whois", "nscurl", "openssl", "git",
        // Runtimes & scripting engines
        "python", "python2", "python3", "ruby", "perl", "php", "node", "deno", "bun", "java", "javaw", "dotnet", "mono", "lua", "tclsh", "wish",
        "osascript", "osacompile", "shortcuts", "automator", "swift", "cscript", "wscript",
        // Package & build runners
        "pip", "pip3", "npm", "npx", "yarn", "pnpm", "gem", "bundle", "cargo", "go", "mvn", "gradle",
    ];

    private static readonly FrozenSet<string> ExcludedSet = OrderedNames.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<string> AllNames => OrderedNames;

    public static string NormalizeToolName(string? executableNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(executableNameOrPath))
        {
            return string.Empty;
        }

        string s = Path.GetFileName(executableNameOrPath.Trim().Replace('\\', '/'));
        s = StripExecutableExtension(s).ToLowerInvariant();

        // Strip trailing version numbers such as "3.11", "3.12", "5.34", "20", "-3.11", "_8.3"
        int end = s.Length;
        while (end > 0 && (char.IsDigit(s[end - 1]) || s[end - 1] is '.' or '-' or '_'))
        {
            end--;
        }

        if (end > 0 && s[end..].Any(char.IsDigit))
        {
            return s[..end];
        }

        return s;
    }

    public static bool IsExcluded(string? executableNameOrPath) =>
        ExcludedSet.Contains(NormalizeToolName(executableNameOrPath));

    private static string StripExecutableExtension(string fileName)
    {
        ReadOnlySpan<string> extensions = [".exe", ".cmd", ".bat", ".com"];
        foreach (string ext in extensions)
        {
            if (fileName.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
            {
                return fileName[..^ext.Length];
            }
        }

        return fileName;
    }
}

/// <summary>
/// SPEC §8: Built-in trust evaluation for OS system services and optional trust switches.
/// </summary>
public static class BuiltInTrust
{
    public static bool IsExcludedProcess(ProcessSnapshot process)
    {
        ArgumentNullException.ThrowIfNull(process);
        return ExclusionList.IsExcluded(process.Path);
    }

    /// <summary>
    /// SPEC §8 (step 10): A program is a system service when all of these hold:
    /// - validly signed by the OS platform itself (not App Store, not a developer)
    /// - located on the read-only system volume
    /// - not an app with its own window (not an app bundle)
    /// - not on the exclusion list
    /// </summary>
    public static bool IsSystemService(ProcessSnapshot process)
    {
        ArgumentNullException.ThrowIfNull(process);

        if (IsExcludedProcess(process))
        {
            return false;
        }

        if (!process.Signature.IsValid || process.Signature.Kind != SignatureKind.SystemPlatform)
        {
            return false;
        }

        if (!process.IsOnSystemVolume || process.IsAppBundle)
        {
            return false;
        }

        return true;
    }

    /// <summary>
    /// SPEC §8 (step 12): Returns every optional <see cref="TrustSwitch"/> that <paramref name="process"/> qualifies for.
    /// Excluded tools never qualify for any built-in trust switch.
    /// </summary>
    public static IReadOnlySet<TrustSwitch> QualifyingSwitches(
        ProcessSnapshot process,
        IReadOnlySet<ProgramIdentity>? installedBefore)
    {
        ArgumentNullException.ThrowIfNull(process);

        if (IsExcludedProcess(process))
        {
            return FrozenSet<TrustSwitch>.Empty;
        }

        var result = new HashSet<TrustSwitch>();

        // 1. Platform-signed apps (signed by Apple/Platform itself; App Store and Developer ID are not included)
        if (process.Signature.IsValid && process.Signature.Kind == SignatureKind.SystemPlatform)
        {
            result.Add(TrustSwitch.PlatformSignedApps);
        }

        // 2. Apps installed before Gate (must be an app bundle with a valid signature whose identity was recorded at setup)
        if (process.IsAppBundle &&
            process.Signature.IsValid &&
            installedBefore?.Contains(process.Identity) == true)
        {
            result.Add(TrustSwitch.InstalledBeforeGate);
        }

        // 3. Simulator apps for development
        if (process.IsSimulatorApp && process.Signature.IsValid)
        {
            result.Add(TrustSwitch.SimulatorApps);
        }

        return result;
    }
}
