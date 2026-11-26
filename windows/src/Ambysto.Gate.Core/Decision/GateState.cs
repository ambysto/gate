using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Lists;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Trust;

namespace Ambysto.Gate.Core.Decision;

public enum GateMode
{
    Watch,
    Ask,
    Lockdown,
}

public enum GateEdition
{
    Free,
    Pro,
}

public enum PauseKind
{
    None,
    Timed,
    UntilReEnabled,
    QuitUntilNextLogin,
}

public sealed record PauseState(
    PauseKind Kind,
    DateTimeOffset? ResumeAtUtc = null)
{
    public static PauseState None { get; } = new(PauseKind.None);

    public static PauseState Until(DateTimeOffset resumeAtUtc) =>
        new(PauseKind.Timed, resumeAtUtc);

    public static PauseState UntilReEnabled { get; } =
        new(PauseKind.UntilReEnabled);

    public static PauseState QuitUntilNextLogin { get; } =
        new(PauseKind.QuitUntilNextLogin);

    public bool IsPausedAt(DateTimeOffset nowUtc) => Kind switch
    {
        PauseKind.None => false,
        PauseKind.Timed => ResumeAtUtc is { } resume && nowUtc < resume,
        PauseKind.UntilReEnabled => true,
        PauseKind.QuitUntilNextLogin => true,
        _ => false,
    };
}

public sealed record GateSettings
{
    public static readonly TimeSpan MinPromptTimeout = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan MaxPromptTimeout = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan DefaultPromptTimeout = TimeSpan.FromSeconds(60);

    public bool AllowLoopback { get; init; } = true;
    public bool AllowDns { get; init; } = true;
    public bool TrustPlatformSignedApps { get; init; } = true;
    public bool TrustInstalledBeforeGate { get; init; } = true;
    public bool TrustSimulatorApps { get; init; } = false;
    public int WatchDays { get; init; } = 7;
    public TimeSpan PromptTimeout { get; init; } = DefaultPromptTimeout;
    public RuleAction TimeoutAction { get; init; } = RuleAction.Allow;
    public bool OutsideLookupsEnabled { get; init; } = false;
    public bool ShowMenuBarMiniGraph { get; init; } = false;

    public GateSettings Validate()
    {
        if (WatchDays < 0 || WatchDays > 30)
        {
            throw new ArgumentOutOfRangeException(nameof(WatchDays), "Watch period must be between 0 and 30 days.");
        }

        if (PromptTimeout < MinPromptTimeout || PromptTimeout > MaxPromptTimeout)
        {
            throw new ArgumentOutOfRangeException(nameof(PromptTimeout), "Prompt timeout must be between 15 seconds and 5 minutes.");
        }

        return this;
    }

    public bool IsSwitchOn(TrustSwitch sw) => sw switch
    {
        TrustSwitch.PlatformSignedApps => TrustPlatformSignedApps,
        TrustSwitch.InstalledBeforeGate => TrustInstalledBeforeGate,
        TrustSwitch.SimulatorApps => TrustSimulatorApps,
        TrustSwitch.AllowDns => AllowDns,
        TrustSwitch.AllowLoopback => AllowLoopback,
        _ => false,
    };
}

public sealed record SessionState(
    bool IsAppRunning = true,
    bool IsUserLoggedIn = true,
    bool IsOwnerSessionActive = true,
    bool IsScreenLocked = false)
{
    public static SessionState ActiveOwner { get; } = new(true, true, true, false);

    public bool CanAskOwner =>
        IsAppRunning &&
        IsUserLoggedIn &&
        IsOwnerSessionActive &&
        !IsScreenLocked;
}

public sealed record QuietPeriod(
    ProgramIdentity Program,
    DateTimeOffset ExpiresAtUtc,
    RuleAction Action)
{
    public bool IsActiveAt(DateTimeOffset nowUtc) => nowUtc < ExpiresAtUtc;
}

public sealed record ConnectionAttempt
{
    public Guid Id { get; init; }
    public ProcessSnapshot Process { get; init; }
    public ProcessSnapshot? OwningService { get; init; }
    public string? ProvidedName { get; init; }
    public IpAddressValue RemoteIp { get; init; }
    public ushort RemotePort { get; init; }
    public RuleProtocol Protocol { get; init; }

    public ConnectionAttempt(
        Guid id,
        ProcessSnapshot process,
        IpAddressValue remoteIp,
        ushort remotePort,
        RuleProtocol protocol,
        string? providedName = null,
        ProcessSnapshot? owningService = null)
    {
        ArgumentNullException.ThrowIfNull(process);
        ArgumentNullException.ThrowIfNull(remoteIp);
        if (remotePort == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(remotePort), "Remote port must be 1..65535.");
        }

        if (protocol == RuleProtocol.Any)
        {
            throw new ArgumentException("A connection attempt must have a specific protocol (TCP or UDP).", nameof(protocol));
        }

        Id = id == Guid.Empty ? Guid.NewGuid() : id;
        Process = process;
        OwningService = owningService;
        ProvidedName = string.IsNullOrWhiteSpace(providedName) ? null : providedName.Trim();
        RemoteIp = remoteIp;
        RemotePort = remotePort;
        Protocol = protocol;
    }
}

public sealed record GateState
{
    public bool IsSetupComplete { get; init; } = true;
    public GateMode Mode { get; init; } = GateMode.Watch;
    public GateEdition Edition { get; init; } = GateEdition.Free;
    public PauseState Pause { get; init; } = PauseState.None;
    public GateSettings Settings { get; init; } = new();
    public SessionState Session { get; init; } = SessionState.ActiveOwner;
    public EndpointList BlockList { get; init; } = EndpointList.Empty;
    public EndpointList AllowList { get; init; } = EndpointList.Empty;
    public IReadOnlyList<Rule> Rules { get; init; } = Array.Empty<Rule>();
    public IReadOnlyList<Rule> ActiveTrustedRules { get; init; } = Array.Empty<Rule>();
    public IReadOnlySet<ProgramIdentity> InstalledBeforeGate { get; init; } = FrozenSet<ProgramIdentity>.Empty;
    public IReadOnlySet<ProgramIdentity> DoNotTrustMarks { get; init; } = FrozenSet<ProgramIdentity>.Empty;
    public IReadOnlySet<ProgramIdentity> SignatureInactivePrograms { get; init; } = FrozenSet<ProgramIdentity>.Empty;
    public IReadOnlyDictionary<ProgramIdentity, QuietPeriod> QuietPeriods { get; init; } =
        FrozenDictionary<ProgramIdentity, QuietPeriod>.Empty;
    public IReadOnlySet<ProgramIdentity> OpenPromptPrograms { get; init; } = FrozenSet<ProgramIdentity>.Empty;
}
