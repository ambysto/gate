using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Trust;

namespace Ambysto.Gate.Core.Decision;

/// <summary>
/// SPEC §5: Pure, deterministic 16-step decision engine for new outgoing connections.
/// Performs no I/O and never consults display-name or reverse-DNS caches.
/// </summary>
public static class DecisionEngine
{
    public static DecisionResult Decide(
        ConnectionAttempt connection,
        GateState state,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(state);

        ProcessSnapshot process = connection.Process;

        // Step 1: Gate paused, or setup not complete -> allow.
        if (!state.IsSetupComplete || state.Pause.IsPausedAt(now))
        {
            string label = state.Pause.IsPausedAt(now) ? "Gate paused" : "setup not complete";
            return new DecisionResult(
                Verdict: DecisionVerdict.Allow,
                Step: DecisionStep.Step1PausedOrSetupIncomplete,
                Reason: label,
                AttributedProcess: process,
                AttributedProgram: process.Identity,
                AppliedAction: RuleAction.Allow,
                ActivityLabel: label);
        }

        // Step 2: Kernel-owned connection, or a connection made by Gate itself -> allow.
        if (process.IsKernel || process.IsGateItself)
        {
            string label = process.IsKernel ? "macOS kernel" : "Gate";
            return new DecisionResult(
                Verdict: DecisionVerdict.Allow,
                Step: DecisionStep.Step2KernelOrGateItself,
                Reason: label,
                AttributedProcess: process,
                AttributedProgram: process.Identity,
                AppliedAction: RuleAction.Allow,
                ActivityLabel: label);
        }

        // Step 3: The connecting app has quit:
        // - if a system service owns the connection on its behalf, evaluate as that service from step 4;
        // - if neither the connecting app nor an owning service still exists -> block.
        ProcessSnapshot evaluated = process;
        if (!process.IsRunning)
        {
            if (connection.OwningService is { IsRunning: true } service)
            {
                evaluated = service;
            }
            else
            {
                return new DecisionResult(
                    Verdict: DecisionVerdict.Block,
                    Step: DecisionStep.Step3QuitAppOrOwningService,
                    Reason: "connecting app has quit",
                    AttributedProcess: process,
                    AttributedProgram: process.Identity,
                    AppliedAction: RuleAction.Block);
            }
        }

        // Step 4: Another human login account -> allow.
        if (evaluated.AccountKind == ProcessAccountKind.OtherHuman)
        {
            return new DecisionResult(
                Verdict: DecisionVerdict.Allow,
                Step: DecisionStep.Step4OtherHumanAccount,
                Reason: "other account",
                AttributedProcess: evaluated,
                AttributedProgram: evaluated.Identity,
                AppliedAction: RuleAction.Allow,
                ActivityLabel: "other account");
        }

        // Step 5: Loopback destination and "Allow local loopback" setting is on -> allow.
        if (state.Settings.AllowLoopback && connection.RemoteIp.IsLoopback)
        {
            return new DecisionResult(
                Verdict: DecisionVerdict.Allow,
                Step: DecisionStep.Step5AllowLoopback,
                Reason: "local loopback",
                AttributedProcess: evaluated,
                AttributedProgram: evaluated.Identity,
                AppliedAction: RuleAction.Allow);
        }

        // Step 6: DNS (TCP or UDP to port 53) and "Allow DNS" setting is on -> allow.
        if (state.Settings.AllowDns &&
            connection.RemotePort == 53 &&
            connection.Protocol is RuleProtocol.Tcp or RuleProtocol.Udp)
        {
            return new DecisionResult(
                Verdict: DecisionVerdict.Allow,
                Step: DecisionStep.Step6AllowDns,
                Reason: "DNS",
                AttributedProcess: evaluated,
                AttributedProgram: evaluated.Identity,
                AppliedAction: RuleAction.Allow);
        }

        // Steps 7 & 8: Block list & Allow list (Pro only; skipped in Free).
        if (state.Edition == GateEdition.Pro)
        {
            // Step 7: Block list match -> block.
            if (state.BlockList.Matches(connection.ProvidedName, connection.RemoteIp, connection.RemotePort))
            {
                return new DecisionResult(
                    Verdict: DecisionVerdict.Block,
                    Step: DecisionStep.Step7BlockList,
                    Reason: "block list",
                    AttributedProcess: evaluated,
                    AttributedProgram: evaluated.Identity,
                    AppliedAction: RuleAction.Block);
            }

            // Step 8: Allow list match -> allow.
            if (state.AllowList.Matches(connection.ProvidedName, connection.RemoteIp, connection.RemotePort))
            {
                return new DecisionResult(
                    Verdict: DecisionVerdict.Allow,
                    Step: DecisionStep.Step8AllowList,
                    Reason: "allow list",
                    AttributedProcess: evaluated,
                    AttributedProgram: evaluated.Identity,
                    AppliedAction: RuleAction.Allow);
            }
        }

        // Step 9: Matching rule -> the winning rule's action (§7.3).
        if (RuleSelection.SelectWinner(connection, evaluated, state, now) is { } winningRule)
        {
            DecisionVerdict verdict = winningRule.Action == RuleAction.Allow
                ? DecisionVerdict.Allow
                : DecisionVerdict.Block;
            return new DecisionResult(
                Verdict: verdict,
                Step: DecisionStep.Step9MatchingRule,
                Reason: winningRule.Origin == RuleOrigin.BuiltInTrust ? "trusted entry" : "matching rule",
                AttributedProcess: evaluated,
                AttributedProgram: evaluated.Identity,
                WinningRuleId: winningRule.Id,
                AppliedAction: winningRule.Action);
        }

        // Step 10: System service (§8) without a "do not trust" mark -> allow and create its trusted entry.
        if (!state.DoNotTrustMarks.Contains(evaluated.Identity) &&
            !state.SignatureInactivePrograms.Contains(evaluated.Identity) &&
            BuiltInTrust.IsSystemService(evaluated))
        {
            IReadOnlySet<TrustSwitch> switches = BuiltInTrust.QualifyingSwitches(evaluated, state.InstalledBeforeGate);
            var effect = new DecisionEffect(
                Kind: DecisionEffectKind.CreateTrustedEntry,
                Program: evaluated.Identity,
                QualifyingSwitches: switches,
                IsSystemService: true);
            return new DecisionResult(
                Verdict: DecisionVerdict.Allow,
                Step: DecisionStep.Step10SystemServiceTrusted,
                Reason: "system service",
                AttributedProcess: evaluated,
                AttributedProgram: evaluated.Identity,
                AppliedAction: RuleAction.Allow,
                Effects: [effect]);
        }

        // Step 11: Lockdown mode -> block.
        if (state.Mode == GateMode.Lockdown)
        {
            return new DecisionResult(
                Verdict: DecisionVerdict.Block,
                Step: DecisionStep.Step11LockdownBlock,
                Reason: "Lockdown mode",
                AttributedProcess: evaluated,
                AttributedProgram: evaluated.Identity,
                AppliedAction: RuleAction.Block);
        }

        // Step 12: Built-in trust applies (§8) and program has no "do not trust" mark -> allow and create trusted entry.
        if (!state.DoNotTrustMarks.Contains(evaluated.Identity) &&
            !state.SignatureInactivePrograms.Contains(evaluated.Identity))
        {
            IReadOnlySet<TrustSwitch> qualifyingSwitches = BuiltInTrust.QualifyingSwitches(evaluated, state.InstalledBeforeGate);
            if (qualifyingSwitches.Any(sw => state.Settings.IsSwitchOn(sw)))
            {
                var effect = new DecisionEffect(
                    Kind: DecisionEffectKind.CreateTrustedEntry,
                    Program: evaluated.Identity,
                    QualifyingSwitches: qualifyingSwitches,
                    IsSystemService: false);
                return new DecisionResult(
                    Verdict: DecisionVerdict.Allow,
                    Step: DecisionStep.Step12BuiltInTrust,
                    Reason: "built-in trust",
                    AttributedProcess: evaluated,
                    AttributedProgram: evaluated.Identity,
                    AppliedAction: RuleAction.Allow,
                    Effects: [effect]);
            }
        }

        // Step 13: Watch mode -> allow, record, and update suggestions.
        if (state.Mode == GateMode.Watch)
        {
            var effects = new List<DecisionEffect>(1);
            if (!state.DoNotTrustMarks.Contains(evaluated.Identity))
            {
                effects.Add(new DecisionEffect(
                    Kind: DecisionEffectKind.UpdateWatchSuggestion,
                    Program: evaluated.Identity,
                    IsExcludedTool: BuiltInTrust.IsExcludedProcess(evaluated),
                    ProvidedName: connection.ProvidedName,
                    RemoteIp: connection.RemoteIp,
                    RemotePort: connection.RemotePort));
            }

            return new DecisionResult(
                Verdict: DecisionVerdict.Allow,
                Step: DecisionStep.Step13WatchMode,
                Reason: "Watch mode",
                AttributedProcess: evaluated,
                AttributedProgram: evaluated.Identity,
                AppliedAction: RuleAction.Allow,
                Effects: effects);
        }

        // Step 14: Gate app not running, no user logged in, owner session not active, or screen locked -> allow.
        if (!state.Session.CanAskOwner)
        {
            var effect = new DecisionEffect(
                Kind: DecisionEffectKind.MarkNeedsReview,
                Program: evaluated.Identity);
            return new DecisionResult(
                Verdict: DecisionVerdict.Allow,
                Step: DecisionStep.Step14AllowedWhileNobodyCouldBeAsked,
                Reason: "allowed while nobody could be asked",
                AttributedProcess: evaluated,
                AttributedProgram: evaluated.Identity,
                AppliedAction: RuleAction.Allow,
                ActivityLabel: "allowed while nobody could be asked",
                Effects: [effect]);
        }

        // Step 15: Post-timeout quiet period (§6) -> timeout action, recorded as "timed out".
        if (state.QuietPeriods.TryGetValue(evaluated.Identity, out QuietPeriod? quietPeriod) &&
            quietPeriod.IsActiveAt(now))
        {
            return new DecisionResult(
                Verdict: DecisionVerdict.TimedOut,
                Step: DecisionStep.Step15QuietPeriodTimedOut,
                Reason: "timed out",
                AttributedProcess: evaluated,
                AttributedProgram: evaluated.Identity,
                AppliedAction: quietPeriod.Action,
                ActivityLabel: "timed out");
        }

        // Step 16: Ask mode -> ask (or join existing waiting queue for this program).
        bool joining = state.OpenPromptPrograms.Contains(evaluated.Identity);
        var promptEffect = new DecisionEffect(
            Kind: DecisionEffectKind.OpenOrJoinPrompt,
            Program: evaluated.Identity,
            JoiningExistingPrompt: joining);
        return new DecisionResult(
            Verdict: joining ? DecisionVerdict.JoinQueue : DecisionVerdict.Ask,
            Step: DecisionStep.Step16Ask,
            Reason: joining ? "joined waiting queue" : "Ask mode",
            AttributedProcess: evaluated,
            AttributedProgram: evaluated.Identity,
            Effects: [promptEffect]);
    }
}
