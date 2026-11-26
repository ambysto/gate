using System;
using System.Collections.Generic;
using System.IO;

namespace Ambysto.Gate.Core.Identity;

public enum SignatureKind
{
    /// <summary>Signed by the OS platform itself (Apple platform / Microsoft Windows OS binary).</summary>
    SystemPlatform,

    /// <summary>Signed by the App Store / Microsoft Store (TestFlight included).</summary>
    AppStore,

    /// <summary>Signed with a certificate carrying a developer team identity (Developer ID, enterprise, or team cert).</summary>
    TeamSigned,

    /// <summary>Ad-hoc signed without a team identity.</summary>
    AdHoc,

    /// <summary>No code signature.</summary>
    Unsigned,

    /// <summary>Broken or invalid signature.</summary>
    Invalid,
}

public sealed record ProgramSignature(
    SignatureKind Kind,
    string? SigningId = null,
    string? TeamId = null,
    string? TeamName = null,
    bool IsDeveloperId = false,
    bool IsValid = true)
{
    public static ProgramSignature Platform(string signingId) =>
        new(SignatureKind.SystemPlatform, SigningId: signingId, TeamId: null, TeamName: "Platform", IsDeveloperId: false, IsValid: true);

    public static ProgramSignature Store(string signingId) =>
        new(SignatureKind.AppStore, SigningId: signingId, TeamId: null, TeamName: "App Store", IsDeveloperId: false, IsValid: true);

    public static ProgramSignature DeveloperId(string signingId, string teamId, string teamName) =>
        new(SignatureKind.TeamSigned, SigningId: signingId, TeamId: teamId, TeamName: teamName, IsDeveloperId: true, IsValid: true);

    public static ProgramSignature DevelopmentTeam(string signingId, string teamId, string teamName) =>
        new(SignatureKind.TeamSigned, SigningId: signingId, TeamId: teamId, TeamName: teamName, IsDeveloperId: false, IsValid: true);

    public static ProgramSignature AdHocSigned(string? signingId = null) =>
        new(SignatureKind.AdHoc, SigningId: signingId, IsValid: true);

    public static ProgramSignature UnsignedBinary() =>
        new(SignatureKind.Unsigned, IsValid: true);

    public static ProgramSignature Broken(string? signingId = null, string? teamId = null) =>
        new(SignatureKind.Invalid, SigningId: signingId, TeamId: teamId, IsValid: false);
}

public enum ProgramIdentityKind
{
    SigningId,
    Team,
    Path,
}

public sealed record ProgramIdentity : IComparable<ProgramIdentity>
{
    public ProgramIdentityKind Kind { get; }
    public string PrimaryId { get; }
    public string? TeamId { get; }

    public ProgramIdentity(ProgramIdentityKind kind, string primaryId, string? teamId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(primaryId);
        Kind = kind;
        PrimaryId = kind == ProgramIdentityKind.Path ? NormalizePath(primaryId) : primaryId.Trim();
        TeamId = string.IsNullOrWhiteSpace(teamId) ? null : teamId.Trim();
    }

    public static ProgramIdentity SigningId(string signingId) =>
        new(ProgramIdentityKind.SigningId, signingId);

    public static ProgramIdentity Team(string signingId, string teamId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(teamId);
        return new ProgramIdentity(ProgramIdentityKind.Team, signingId, teamId);
    }

    public static ProgramIdentity Path(string path) =>
        new(ProgramIdentityKind.Path, NormalizePath(path));

    /// <summary>
    /// SPEC §3:
    /// - Signed by Apple/Platform or App Store -> its signing identifier;
    /// - Signed with any certificate carrying a developer team identity -> signing identifier + team identity;
    /// - Unsigned, ad-hoc signed, or with an invalid signature -> its file path.
    /// </summary>
    public static ProgramIdentity From(ProgramSignature signature, string path)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        if (!signature.IsValid || signature.Kind == SignatureKind.Invalid)
        {
            return Path(path);
        }

        switch (signature.Kind)
        {
            case SignatureKind.SystemPlatform:
            case SignatureKind.AppStore:
                if (!string.IsNullOrWhiteSpace(signature.SigningId))
                {
                    return SigningId(signature.SigningId);
                }

                return Path(path);

            case SignatureKind.TeamSigned:
                if (!string.IsNullOrWhiteSpace(signature.SigningId) && !string.IsNullOrWhiteSpace(signature.TeamId))
                {
                    return Team(signature.SigningId, signature.TeamId);
                }

                return Path(path);

            case SignatureKind.AdHoc:
            case SignatureKind.Unsigned:
            default:
                return Path(path);
        }
    }

    public static string NormalizePath(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        string s = path.Trim().Replace('\\', '/');
        while (s.Length > 1 && s.EndsWith('/'))
        {
            // Keep drive root like "C:/"
            if (s.Length == 3 && s[1] == ':')
            {
                break;
            }

            s = s[..^1];
        }

        return s;
    }

    public bool IsSignedIdentity =>
        Kind is ProgramIdentityKind.SigningId or ProgramIdentityKind.Team;

    public int CompareTo(ProgramIdentity? other)
    {
        if (other is null)
        {
            return 1;
        }

        int k = Kind.CompareTo(other.Kind);
        if (k != 0)
        {
            return k;
        }

        int p = string.CompareOrdinal(PrimaryId, other.PrimaryId);
        if (p != 0)
        {
            return p;
        }

        return string.CompareOrdinal(TeamId, other.TeamId);
    }

    public override string ToString() => Kind switch
    {
        ProgramIdentityKind.SigningId => $"signing:{PrimaryId}",
        ProgramIdentityKind.Team => $"team:{TeamId}:{PrimaryId}",
        ProgramIdentityKind.Path => $"path:{PrimaryId}",
        _ => PrimaryId,
    };
}

public enum ProcessAccountKind
{
    Owner,
    OtherHuman,
    SystemRoot,
    SystemDaemon,
    ServiceAccount,
}

public sealed record ProcessAncestor(
    ProgramIdentity Identity,
    string Name,
    string Path,
    int ProcessId,
    long StartTimeTicks);

public sealed record ProcessSnapshot
{
    public int ProcessId { get; init; }
    public long StartTimeTicks { get; init; }
    public string Path { get; init; }
    public string ExecutableName { get; init; }
    public ProgramSignature Signature { get; init; }
    public ProgramIdentity Identity { get; init; }
    public ProcessAccountKind AccountKind { get; init; }
    public bool IsAppBundle { get; init; }
    public bool IsOnSystemVolume { get; init; }
    public bool IsKernel { get; init; }
    public bool IsGateItself { get; init; }
    public bool IsRunning { get; init; }
    public IReadOnlyList<ProcessAncestor> Ancestors { get; init; }
    public string CommandLine { get; init; }
    public bool ExecutableDeletedWhileRunning { get; init; }
    public bool IsSimulatorApp { get; init; }

    public ProcessSnapshot(
        int processId,
        long startTimeTicks,
        string path,
        ProgramSignature signature,
        ProcessAccountKind accountKind = ProcessAccountKind.Owner,
        bool isAppBundle = true,
        bool isOnSystemVolume = false,
        bool isKernel = false,
        bool isGateItself = false,
        bool isRunning = true,
        IReadOnlyList<ProcessAncestor>? ancestors = null,
        string? executableName = null,
        string? commandLine = null,
        bool executableDeletedWhileRunning = false,
        bool? isSimulatorApp = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(signature);
        ProcessId = processId;
        StartTimeTicks = startTimeTicks;
        Path = ProgramIdentity.NormalizePath(path);
        ExecutableName = string.IsNullOrWhiteSpace(executableName)
            ? GetFileNameFromNormalizedPath(Path)
            : executableName.Trim();
        Signature = signature;
        Identity = ProgramIdentity.From(signature, Path);
        AccountKind = accountKind;
        IsAppBundle = isAppBundle;
        IsOnSystemVolume = isOnSystemVolume;
        IsKernel = isKernel;
        IsGateItself = isGateItself;
        IsRunning = isRunning;
        Ancestors = ancestors ?? [];
        CommandLine = commandLine ?? Path;
        ExecutableDeletedWhileRunning = executableDeletedWhileRunning;
        IsSimulatorApp = isSimulatorApp ?? (
            Path.Contains("/CoreSimulator/Devices/", StringComparison.OrdinalIgnoreCase) ||
            Path.Contains("/Simulator/Devices/", StringComparison.OrdinalIgnoreCase));
    }

    private static string GetFileNameFromNormalizedPath(string normalizedPath)
    {
        int idx = normalizedPath.LastIndexOf('/');
        return idx >= 0 && idx + 1 < normalizedPath.Length
            ? normalizedPath[(idx + 1)..]
            : normalizedPath;
    }
}
