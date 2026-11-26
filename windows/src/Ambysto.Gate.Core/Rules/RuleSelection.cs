using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;

namespace Ambysto.Gate.Core.Rules;

public static class RuleSelection
{
    private static bool IsLaunchService(ProcessAncestor ancestor) =>
        string.Equals(ancestor.Name, "launchd", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(ancestor.Name, "services.exe", StringComparison.OrdinalIgnoreCase);

    private sealed record CandidateEntry(
        Rule Rule,
        int ProgramCategoryRank, // 4 = own program, 3 = ancestor (+children), 2 = folder, 1 = any program
        int AncestorDistance,    // 0 for own/folder/any; 0..N for ancestor index (smaller is nearer)
        int FolderDepth);        // >0 for folder rules (larger is deeper)

    /// <summary>
    /// SPEC §7.3 &amp; Ruling 2:
    /// Selects the winning rule for <paramref name="connection"/> evaluated as <paramref name="evaluatedProcess"/>,
    /// eliminating candidates tier by tier:
    /// 1. Program: own program &gt; ancestor with children (nearer first) &gt; folder (deeper first) &gt; any program
    /// 2. Destination: exact name or single IP &gt; domain with subdomains or IP range (longer domain / narrower range; domain and range survive side by side) &gt; any
    /// 3. Port: specific port &gt; any port
    /// 4. Protocol: specific protocol &gt; any
    /// 5. Action: block beats allow
    /// </summary>
    public static Rule? SelectWinner(
        ConnectionAttempt connection,
        GateState state,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(connection);
        return SelectWinner(connection, connection.OwningService ?? connection.Process, state, now);
    }

    public static Rule? SelectWinner(
        ConnectionAttempt connection,
        ProcessSnapshot evaluatedProcess,
        GateState state,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(evaluatedProcess);
        ArgumentNullException.ThrowIfNull(state);

        var allRules = new List<Rule>(state.Rules.Count + state.ActiveTrustedRules.Count);
        allRules.AddRange(state.Rules);
        allRules.AddRange(state.ActiveTrustedRules);

        var candidates = new List<CandidateEntry>();
        foreach (Rule rule in allRules)
        {
            if (!IsRuleEligible(rule, evaluatedProcess, state, now, out CandidateEntry? entry) || entry is null)
            {
                continue;
            }

            if (!MatchesEndpoint(rule, connection))
            {
                continue;
            }

            candidates.Add(entry);
        }

        if (candidates.Count == 0)
        {
            return null;
        }

        // Tier 1: Program specificity
        int bestCat = candidates.Max(c => c.ProgramCategoryRank);
        candidates.RemoveAll(c => c.ProgramCategoryRank < bestCat);

        if (bestCat == 3)
        {
            // Ancestor with children: nearer ancestor (smaller index) wins
            int minDist = candidates.Min(c => c.AncestorDistance);
            candidates.RemoveAll(c => c.AncestorDistance > minDist);
        }
        else if (bestCat == 2)
        {
            // Folder rule: deeper folder wins
            int maxDepth = candidates.Max(c => c.FolderDepth);
            candidates.RemoveAll(c => c.FolderDepth < maxDepth);
        }

        // Tier 2: Destination specificity (Ruling 2: elimination so domain and range survive side by side)
        int bestDestTier = candidates.Max(c => GetDestinationTier(c.Rule.Destination.Kind));
        candidates.RemoveAll(c => GetDestinationTier(c.Rule.Destination.Kind) < bestDestTier);

        if (bestDestTier == 2)
        {
            // Among domains with subdomains, only the longest (most labels) survive.
            int maxLabels = candidates
                .Where(c => c.Rule.Destination.Kind == DestinationPatternKind.DomainWithSubdomains)
                .Select(c => c.Rule.Destination.Host!.Value.LabelCount)
                .DefaultIfEmpty(0)
                .Max();
            candidates.RemoveAll(c =>
                c.Rule.Destination.Kind == DestinationPatternKind.DomainWithSubdomains &&
                c.Rule.Destination.Host!.Value.LabelCount < maxLabels);

            // Among IP ranges, only the narrowest (smallest Width) survive.
            UInt128 minWidth = candidates
                .Where(c => c.Rule.Destination.Kind == DestinationPatternKind.IpRange)
                .Select(c => c.Rule.Destination.Range!.Value.Width)
                .DefaultIfEmpty(UInt128.MaxValue)
                .Min();
            candidates.RemoveAll(c =>
                c.Rule.Destination.Kind == DestinationPatternKind.IpRange &&
                c.Rule.Destination.Range!.Value.Width > minWidth);
        }

        // Tier 3: Port specificity (specific port > any port)
        bool anySpecificPort = candidates.Any(c => c.Rule.Port.HasValue);
        if (anySpecificPort)
        {
            candidates.RemoveAll(c => !c.Rule.Port.HasValue);
        }

        // Tier 4: Protocol specificity (specific protocol > any)
        bool anySpecificProto = candidates.Any(c => c.Rule.Protocol != RuleProtocol.Any);
        if (anySpecificProto)
        {
            candidates.RemoveAll(c => c.Rule.Protocol == RuleProtocol.Any);
        }

        // Tier 5: Action (Block beats Allow)
        bool anyBlock = candidates.Any(c => c.Rule.Action == RuleAction.Block);
        if (anyBlock)
        {
            candidates.RemoveAll(c => c.Rule.Action != RuleAction.Block);
        }

        // Deterministic tie-breaker if multiple identical-tier rules remain
        return candidates
            .OrderBy(c => c.Rule.CreatedAtUtc)
            .ThenBy(c => c.Rule.Id)
            .First()
            .Rule;
    }

    private static int GetDestinationTier(DestinationPatternKind kind) => kind switch
    {
        DestinationPatternKind.ExactName or DestinationPatternKind.SingleIp => 3,
        DestinationPatternKind.DomainWithSubdomains or DestinationPatternKind.IpRange => 2,
        DestinationPatternKind.Any => 1,
        _ => 1,
    };

    private static bool MatchesEndpoint(Rule rule, ConnectionAttempt connection)
    {
        if (rule.Port is { } rulePort && rulePort != connection.RemotePort)
        {
            return false;
        }

        if (rule.Protocol != RuleProtocol.Any && rule.Protocol != connection.Protocol)
        {
            return false;
        }

        return rule.Destination.Matches(connection.ProvidedName, connection.RemoteIp);
    }

    private static bool IsRuleEligible(
        Rule rule,
        ProcessSnapshot process,
        GateState state,
        DateTimeOffset now,
        out CandidateEntry? entry)
    {
        entry = null;
        if (!rule.Enabled)
        {
            return false;
        }

        if (rule.Duration.IsExpiredAt(now))
        {
            return false;
        }

        // SPEC §7.3 & §13: Pro rules (UntilTime) are not applied in Free
        if (state.Edition == GateEdition.Free && rule.IsProOnly)
        {
            return false;
        }

        switch (rule.Program.Kind)
        {
            case ProgramTargetKind.Program:
            {
                ProgramIdentity ruleProg = rule.Program.Program!;

                // Signature-inactive check (SPEC §3 & Ruling 1)
                if (state.SignatureInactivePrograms.Contains(ruleProg))
                {
                    return false;
                }

                // 1. Own program match
                if (process.Identity == ruleProg &&
                    (rule.Duration.Kind != RuleDurationKind.UntilQuit ||
                     (rule.Duration.ProcessId == process.ProcessId &&
                      rule.Duration.StartTimeTicks == process.StartTimeTicks)))
                {
                    entry = new CandidateEntry(rule, ProgramCategoryRank: 4, AncestorDistance: 0, FolderDepth: 0);
                    return true;
                }

                // 2. Ancestor match (requires Scope == AppAndChildren; followed up to, not including, the system's launch service)
                if (rule.Scope == RuleScope.AppAndChildren)
                {
                    for (int i = 0; i < process.Ancestors.Count; i++)
                    {
                        ProcessAncestor anc = process.Ancestors[i];
                        if (IsLaunchService(anc))
                        {
                            break;
                        }

                        if (anc.Identity != ruleProg)
                        {
                            continue;
                        }

                        if (rule.Duration.Kind == RuleDurationKind.UntilQuit &&
                            (rule.Duration.ProcessId != anc.ProcessId ||
                             rule.Duration.StartTimeTicks != anc.StartTimeTicks))
                        {
                            continue;
                        }

                        entry = new CandidateEntry(rule, ProgramCategoryRank: 3, AncestorDistance: i, FolderDepth: 0);
                        return true;
                    }
                }

                return false;
            }

            case ProgramTargetKind.Folder:
            {
                int depth = rule.Program.GetContainingFolderDepth(process.Path);
                if (depth < 0)
                {
                    return false;
                }

                entry = new CandidateEntry(rule, ProgramCategoryRank: 2, AncestorDistance: 0, FolderDepth: depth);
                return true;
            }

            default:
                entry = new CandidateEntry(rule, ProgramCategoryRank: 1, AncestorDistance: 0, FolderDepth: 0);
                return true;
        }
    }
}
