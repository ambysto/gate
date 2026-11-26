using System;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;

namespace Ambysto.Gate.Core.Rules;

public enum ProgramTargetKind
{
    Program,
    Folder,
    AnyProgram,
}

public sealed record ProgramTarget
{
    public static ProgramTarget Any { get; } = new(ProgramTargetKind.AnyProgram, null, null);

    public ProgramTargetKind Kind { get; }
    public ProgramIdentity? Program { get; }
    public string? FolderPath { get; }

    private ProgramTarget(ProgramTargetKind kind, ProgramIdentity? program, string? folderPath)
    {
        Kind = kind;
        Program = program;
        FolderPath = folderPath;
    }

    public static ProgramTarget ForProgram(ProgramIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        return new ProgramTarget(ProgramTargetKind.Program, identity, null);
    }

    public static ProgramTarget ForFolder(string folderPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folderPath);
        string norm = ProgramIdentity.NormalizePath(folderPath);
        if (!IsAbsoluteNormalizedPath(norm))
        {
            throw new ArgumentException($"Folder rule path must be absolute: '{folderPath}'.", nameof(folderPath));
        }

        return new ProgramTarget(ProgramTargetKind.Folder, null, norm);
    }

    public static bool IsAbsoluteNormalizedPath(string normalizedPath) =>
        normalizedPath.StartsWith('/') ||
        (normalizedPath.Length >= 3 && char.IsLetter(normalizedPath[0]) && normalizedPath[1] == ':' && normalizedPath[2] == '/');

    /// <summary>
    /// Checks whether <paramref name="processPath"/> sits inside <see cref="FolderPath"/> (including subfolders, SPEC §15)
    /// by exact path-component boundary so "/Apps" never matches "/Applications/App".
    /// Returns the number of folder path segments when matched, or -1 when not matched.
    /// </summary>
    public int GetContainingFolderDepth(string processPath)
    {
        if (Kind != ProgramTargetKind.Folder || string.IsNullOrEmpty(FolderPath))
        {
            return -1;
        }

        string normProc = ProgramIdentity.NormalizePath(processPath);
        string normFolder = FolderPath;

        bool caseInsensitive = normFolder.Length >= 2 && normFolder[1] == ':';
        StringComparison cmp = caseInsensitive ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

        if (string.Equals(normProc, normFolder, cmp))
        {
            return CountSegments(normFolder);
        }

        string prefix = normFolder.EndsWith('/') ? normFolder : normFolder + "/";
        if (normProc.StartsWith(prefix, cmp))
        {
            return CountSegments(normFolder);
        }

        return -1;
    }

    private static int CountSegments(string normalizedPath)
    {
        string trimmed = normalizedPath.Trim('/');
        if (trimmed.Length == 0)
        {
            return 0;
        }

        return trimmed.Split('/', StringSplitOptions.RemoveEmptyEntries).Length;
    }

    public override string ToString() => Kind switch
    {
        ProgramTargetKind.Program => Program?.ToString() ?? "program",
        ProgramTargetKind.Folder => $"folder:{FolderPath}",
        ProgramTargetKind.AnyProgram => "any-program",
        _ => "any-program",
    };
}

public enum RuleProtocol
{
    Any,
    Tcp,
    Udp,
}

public enum RuleAction
{
    Allow,
    Block,
}

public enum RuleScope
{
    App,
    AppAndChildren,
}

public enum RuleDurationKind
{
    Always,
    UntilQuit,
    UntilTime,
}

public sealed record RuleDuration
{
    public static RuleDuration Always { get; } = new(RuleDurationKind.Always, null, null, null);

    public RuleDurationKind Kind { get; }
    public int? ProcessId { get; }
    public long? StartTimeTicks { get; }
    public DateTimeOffset? ExpiresAtUtc { get; }

    private RuleDuration(RuleDurationKind kind, int? processId, long? startTimeTicks, DateTimeOffset? expiresAtUtc)
    {
        Kind = kind;
        ProcessId = processId;
        StartTimeTicks = startTimeTicks;
        ExpiresAtUtc = expiresAtUtc;
    }

    public static RuleDuration UntilQuit(int processId, long startTimeTicks)
    {
        if (processId <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(processId), "ProcessId must be positive.");
        }

        return new RuleDuration(RuleDurationKind.UntilQuit, processId, startTimeTicks, null);
    }

    public static RuleDuration UntilTime(DateTimeOffset expiresAtUtc) =>
        new(RuleDurationKind.UntilTime, null, null, expiresAtUtc.ToUniversalTime());

    public bool IsExpiredAt(DateTimeOffset now) =>
        Kind == RuleDurationKind.UntilTime && ExpiresAtUtc is { } exp && exp <= now;
}

public enum RuleOrigin
{
    BuiltInTrust,
    User,
    SuggestedFromWatch,
    FromReview,
}

public sealed record RuleEqualityKey(
    ProgramTarget Program,
    DestinationPattern Destination,
    ushort? Port,
    RuleProtocol Protocol,
    RuleScope Scope,
    int? UntilQuitProcessId,
    long? UntilQuitStartTimeTicks);

public sealed record Rule
{
    public Guid Id { get; init; }
    public ProgramTarget Program { get; init; }
    public DestinationPattern Destination { get; init; }
    public ushort? Port { get; init; }
    public RuleProtocol Protocol { get; init; }
    public RuleAction Action { get; init; }
    public RuleScope Scope { get; init; }
    public RuleDuration Duration { get; init; }
    public RuleOrigin Origin { get; init; }
    public bool Enabled { get; init; }
    public DateTimeOffset CreatedAtUtc { get; init; }
    public string? Note { get; init; }

    public bool IsProOnly => Duration.Kind == RuleDurationKind.UntilTime;

    public bool IsTemporaryUntilQuit => Duration.Kind == RuleDurationKind.UntilQuit;

    public Rule(
        Guid id,
        ProgramTarget program,
        DestinationPattern destination,
        ushort? port,
        RuleProtocol protocol,
        RuleAction action,
        RuleScope scope,
        RuleDuration duration,
        RuleOrigin origin,
        bool enabled,
        DateTimeOffset createdAtUtc,
        string? note = null)
    {
        ArgumentNullException.ThrowIfNull(program);
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(duration);

        if (port is 0)
        {
            throw new ArgumentOutOfRangeException(nameof(port), "Port must be between 1 and 65535, or null for any port.");
        }

        // SPEC §15: "Include child processes" exists only on program rules; disabled for folder and "any program" rules.
        if (scope == RuleScope.AppAndChildren && program.Kind != ProgramTargetKind.Program)
        {
            throw new ArgumentException("Include child processes (AppAndChildren) is only valid on program rules.", nameof(scope));
        }

        // "Until quit" rules only apply to a specific program
        if (duration.Kind == RuleDurationKind.UntilQuit && program.Kind != ProgramTargetKind.Program)
        {
            throw new ArgumentException("UntilQuit duration is only valid on program rules.", nameof(duration));
        }

        Id = id == Guid.Empty ? Guid.NewGuid() : id;
        Program = program;
        Destination = destination;
        Port = port;
        Protocol = protocol;
        Action = action;
        Scope = scope;
        Duration = duration;
        Origin = origin;
        Enabled = enabled;
        CreatedAtUtc = createdAtUtc.ToUniversalTime();
        Note = note;
    }

    /// <summary>
    /// SPEC §15 &amp; Ruling 3:
    /// Stored rules ("always" or "until time") share an equality key on (Program, Destination, Port, Protocol, Scope).
    /// "Until quit" rules never merge with stored rules, and two "until quit" rules merge only when bound to the same (ProcessId, StartTimeTicks).
    /// </summary>
    public RuleEqualityKey GetEqualityKey() =>
        Duration.Kind == RuleDurationKind.UntilQuit
            ? new RuleEqualityKey(Program, Destination, Port, Protocol, Scope, Duration.ProcessId, Duration.StartTimeTicks)
            : new RuleEqualityKey(Program, Destination, Port, Protocol, Scope, null, null);

    public bool HasSameMergeKey(Rule other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return GetEqualityKey() == other.GetEqualityKey();
    }
}
