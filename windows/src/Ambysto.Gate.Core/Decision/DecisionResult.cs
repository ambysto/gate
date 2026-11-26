using System;
using System.Collections.Generic;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Trust;

namespace Ambysto.Gate.Core.Decision;

public enum DecisionVerdict
{
    Allow,
    Block,
    Ask,
    JoinQueue,
    TimedOut,
}

public enum DecisionStep
{
    Step1PausedOrSetupIncomplete = 1,
    Step2KernelOrGateItself = 2,
    Step3QuitAppOrOwningService = 3,
    Step4OtherHumanAccount = 4,
    Step5AllowLoopback = 5,
    Step6AllowDns = 6,
    Step7BlockList = 7,
    Step8AllowList = 8,
    Step9MatchingRule = 9,
    Step10SystemServiceTrusted = 10,
    Step11LockdownBlock = 11,
    Step12BuiltInTrust = 12,
    Step13WatchMode = 13,
    Step14AllowedWhileNobodyCouldBeAsked = 14,
    Step15QuietPeriodTimedOut = 15,
    Step16Ask = 16,
}

public enum DecisionEffectKind
{
    CreateTrustedEntry,
    UpdateWatchSuggestion,
    MarkNeedsReview,
    OpenOrJoinPrompt,
}

public sealed record DecisionEffect(
    DecisionEffectKind Kind,
    ProgramIdentity Program,
    IReadOnlySet<TrustSwitch>? QualifyingSwitches = null,
    bool IsSystemService = false,
    bool IsExcludedTool = false,
    string? ProvidedName = null,
    IpAddressValue? RemoteIp = null,
    ushort? RemotePort = null,
    bool JoiningExistingPrompt = false);

public sealed record DecisionResult(
    DecisionVerdict Verdict,
    DecisionStep Step,
    string Reason,
    ProcessSnapshot AttributedProcess,
    ProgramIdentity AttributedProgram,
    Guid? WinningRuleId = null,
    RuleAction? AppliedAction = null,
    string? ActivityLabel = null,
    IReadOnlyList<DecisionEffect>? Effects = null)
{
    public IReadOnlyList<DecisionEffect> SideEffects => Effects ?? Array.Empty<DecisionEffect>();
}
