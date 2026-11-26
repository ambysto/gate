using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Trust;

namespace Ambysto.Gate.Core.Modes;

public sealed record ObservedActivityProgram(
    ProgramIdentity Program,
    string ExecutableName,
    string Path,
    DateTimeOffset LastSeenAtUtc,
    ProcessAccountKind AccountKind = ProcessAccountKind.Owner,
    bool IsSystemService = false,
    bool IsKernel = false,
    bool IsGateItself = false);

public sealed record LockdownCandidate(
    ProgramIdentity Program,
    string ExecutableName,
    string Path,
    DateTimeOffset LastSeenAtUtc,
    bool IsExcludedTool,
    bool IsPreTicked);

/// <summary>
/// SPEC §4: Pure builder for the Lockdown confirmation candidate list.
/// </summary>
public static class LockdownCandidates
{
    public static IReadOnlyList<LockdownCandidate> Build(
        IEnumerable<ObservedActivityProgram> observedHistory,
        GateState state,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(observedHistory);
        ArgumentNullException.ThrowIfNull(state);

        TimeSpan historyWindow = state.Edition == GateEdition.Pro
            ? TimeSpan.FromDays(7)
            : TimeSpan.FromHours(24);
        DateTimeOffset cutoff = nowUtc - historyWindow;

        var allRules = new List<Rule>(state.Rules.Count + state.ActiveTrustedRules.Count);
        allRules.AddRange(state.Rules);
        allRules.AddRange(state.ActiveTrustedRules);

        var candidates = new List<LockdownCandidate>();
        var seenPrograms = new HashSet<ProgramIdentity>();

        foreach (ObservedActivityProgram item in observedHistory
                     .OrderByDescending(x => x.LastSeenAtUtc))
        {
            if (item.LastSeenAtUtc < cutoff)
            {
                continue;
            }

            if (item.IsKernel || item.IsGateItself)
            {
                continue;
            }

            // Other users' apps are not affected by Lockdown and not listed
            if (item.AccountKind == ProcessAccountKind.OtherHuman)
            {
                continue;
            }

            // System services without a "do not trust" mark are still recognized and allowed at step 10 in Lockdown
            if (item.IsSystemService && !state.DoNotTrustMarks.Contains(item.Program))
            {
                continue;
            }

            if (!seenPrograms.Add(item.Program))
            {
                continue;
            }

            if (HasActiveStoredAllowRule(item.Program, allRules, state, nowUtc))
            {
                continue;
            }

            if (HasActiveOwnBlockAnyDestinationRule(item.Program, allRules, state, nowUtc))
            {
                continue;
            }

            bool isExcluded = ExclusionList.IsExcluded(item.ExecutableName) ||
                              ExclusionList.IsExcluded(item.Path);

            candidates.Add(new LockdownCandidate(
                Program: item.Program,
                ExecutableName: item.ExecutableName,
                Path: item.Path,
                LastSeenAtUtc: item.LastSeenAtUtc,
                IsExcludedTool: isExcluded,
                IsPreTicked: !isExcluded));
        }

        return candidates;
    }

    private static bool HasActiveStoredAllowRule(
        ProgramIdentity program,
        IReadOnlyList<Rule> allRules,
        GateState state,
        DateTimeOffset nowUtc)
    {
        if (state.SignatureInactivePrograms.Contains(program))
        {
            return false;
        }

        foreach (Rule rule in allRules)
        {
            if (!IsActiveStoredRuleForProgram(rule, program, state, nowUtc))
            {
                continue;
            }

            if (rule.Action == RuleAction.Allow)
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasActiveOwnBlockAnyDestinationRule(
        ProgramIdentity program,
        IReadOnlyList<Rule> allRules,
        GateState state,
        DateTimeOffset nowUtc)
    {
        if (state.SignatureInactivePrograms.Contains(program))
        {
            return false;
        }

        foreach (Rule rule in allRules)
        {
            if (!IsActiveStoredRuleForProgram(rule, program, state, nowUtc))
            {
                continue;
            }

            if (rule.Action == RuleAction.Block &&
                rule.Destination.Kind == DestinationPatternKind.Any &&
                rule.Port is null &&
                rule.Protocol == RuleProtocol.Any)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsActiveStoredRuleForProgram(
        Rule rule,
        ProgramIdentity program,
        GateState state,
        DateTimeOffset nowUtc)
    {
        if (!rule.Enabled)
        {
            return false;
        }

        // Disabled, Pro-in-Free, signature-inactive, and "until quit" rules do not count as active stored rules
        if (rule.Duration.Kind == RuleDurationKind.UntilQuit)
        {
            return false;
        }

        if (rule.Duration.IsExpiredAt(nowUtc))
        {
            return false;
        }

        if (state.Edition == GateEdition.Free && rule.IsProOnly)
        {
            return false;
        }

        return rule.Program.Kind == ProgramTargetKind.Program &&
               rule.Program.Program == program;
    }
}
