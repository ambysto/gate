using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Identity;

namespace Ambysto.Gate.Core.Rules;

public sealed record RuleSaveOutcome(Rule SavedRule, Rule? ReplacedRule, bool WasUpdatedInPlace);

public sealed class RuleSet
{
    private readonly List<Rule> _rules = [];

    public IReadOnlyList<Rule> Rules => _rules;

    public RuleSet Clone()
    {
        var copy = new RuleSet();
        copy._rules.AddRange(_rules);
        return copy;
    }

    public Rule? FindById(Guid id) =>
        _rules.FirstOrDefault(r => r.Id == id);

    public Rule? FindByEqualityKey(RuleEqualityKey key) =>
        _rules.FirstOrDefault(r => r.GetEqualityKey() == key);

    public Rule? FindMatchingByKey(Rule candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        return FindByEqualityKey(candidate.GetEqualityKey());
    }

    /// <summary>
    /// SPEC §15 &amp; Rulings 3 &amp; 4:
    /// Saving a rule whose (program, destination, port, protocol, scope) equals an existing rule's updates that rule
    /// (and enables it) instead of adding a duplicate, keeping the existing rule's Id, CreatedAtUtc, and Origin
    /// (except BuiltInTrust which becomes User).
    /// "Until quit" rules never merge with stored rules, and only merge with an "until quit" rule of the same process.
    /// </summary>
    public RuleSaveOutcome Save(Rule candidate)
    {
        Rule saved = Save(candidate, out Rule? replaced);
        return new RuleSaveOutcome(saved, replaced, WasUpdatedInPlace: replaced is not null);
    }

    public Rule Save(Rule candidate, out Rule? replacedRule)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        RuleEqualityKey key = candidate.GetEqualityKey();
        int existingIdx = _rules.FindIndex(r => r.GetEqualityKey() == key);

        if (existingIdx >= 0)
        {
            Rule existing = _rules[existingIdx];
            replacedRule = existing;
            RuleOrigin preservedOrigin = existing.Origin == RuleOrigin.BuiltInTrust
                ? RuleOrigin.User
                : existing.Origin;
            Rule updated = existing with
            {
                Action = candidate.Action,
                Duration = candidate.Duration,
                Origin = preservedOrigin,
                Enabled = true,
                Note = candidate.Note,
            };
            _rules[existingIdx] = updated;
            return updated;
        }

        if (_rules.Any(r => r.Id == candidate.Id))
        {
            throw new InvalidOperationException($"A rule with ID '{candidate.Id}' already exists.");
        }

        replacedRule = null;
        _rules.Add(candidate);
        SortStable();
        return candidate;
    }

    public bool UpdateById(Rule updatedRule) =>
        UpdateById(updatedRule, out _);

    public bool UpdateById(Rule updatedRule, out Rule? previous)
    {
        ArgumentNullException.ThrowIfNull(updatedRule);
        int idx = _rules.FindIndex(r => r.Id == updatedRule.Id);
        if (idx < 0)
        {
            previous = null;
            return false;
        }

        previous = _rules[idx];
        _rules[idx] = updatedRule;
        SortStable();
        return true;
    }

    /// <summary>
    /// Used by Import Merge (SPEC §7.6 &amp; §15): updates Action, Duration, Enabled (keeping candidate's Enabled flag), and Note.
    /// </summary>
    public RuleSaveOutcome SaveFromImport(Rule candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        RuleEqualityKey key = candidate.GetEqualityKey();
        int existingIdx = _rules.FindIndex(r => r.GetEqualityKey() == key);

        if (existingIdx >= 0)
        {
            Rule existing = _rules[existingIdx];
            Rule updated = existing with
            {
                Action = candidate.Action,
                Duration = candidate.Duration,
                Enabled = candidate.Enabled,
                Note = candidate.Note,
            };
            _rules[existingIdx] = updated;
            return new RuleSaveOutcome(updated, existing, WasUpdatedInPlace: true);
        }

        Rule toAdd = _rules.Any(r => r.Id == candidate.Id)
            ? candidate with { Id = Guid.NewGuid() }
            : candidate;
        _rules.Add(toAdd);
        SortStable();
        return new RuleSaveOutcome(toAdd, null, WasUpdatedInPlace: false);
    }

    public void SetDirect(Rule? before, Rule? after)
    {
        if (before is not null)
        {
            _rules.RemoveAll(r => r.Id == before.Id);
        }

        if (after is not null)
        {
            _rules.RemoveAll(r => r.Id == after.Id);
            _rules.Add(after);
        }

        SortStable();
    }

    public Rule? Remove(Guid id)
    {
        Remove(id, out Rule? removed);
        return removed;
    }

    public bool Remove(Guid id, out Rule? removed)
    {
        int idx = _rules.FindIndex(r => r.Id == id);
        if (idx < 0)
        {
            removed = null;
            return false;
        }

        removed = _rules[idx];
        _rules.RemoveAt(idx);
        return true;
    }

    public IReadOnlyList<Rule> ExpireTimedRules(DateTimeOffset now)
    {
        var expired = new List<Rule>();
        for (int i = _rules.Count - 1; i >= 0; i--)
        {
            Rule r = _rules[i];
            if (r.Duration.IsExpiredAt(now))
            {
                _rules.RemoveAt(i);
                expired.Add(r);
            }
        }

        expired.Reverse();
        return expired;
    }

    public IReadOnlyList<Rule> EndUntilQuitRules(int processId, long startTimeTicks)
    {
        var ended = new List<Rule>();
        for (int i = _rules.Count - 1; i >= 0; i--)
        {
            Rule r = _rules[i];
            if (r.Duration.Kind == RuleDurationKind.UntilQuit &&
                r.Duration.ProcessId == processId &&
                r.Duration.StartTimeTicks == startTimeTicks)
            {
                _rules.RemoveAt(i);
                ended.Add(r);
            }
        }

        ended.Reverse();
        return ended;
    }

    public IReadOnlyList<RecordedGateEvent> EndUntilQuitRules(int processId, long startTimeTicks, DateTimeOffset now)
    {
        IReadOnlyList<Rule> ended = EndUntilQuitRules(processId, startTimeTicks);
        return ended.Select(r =>
        {
            ProgramIdentity prog = r.Program.Program ?? ProgramIdentity.SigningId("any");
            return new RecordedGateEvent(
                Guid.NewGuid(),
                now,
                GateEventKind.UntilQuitRuleEnded,
                prog,
                $"Temporary 'until quit' rule ended when process {processId} exited.");
        }).ToList();
    }

    public void ClearUntilQuitRules() =>
        _rules.RemoveAll(r => r.Duration.Kind == RuleDurationKind.UntilQuit);

    public void LoadRules(IEnumerable<Rule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        _rules.Clear();
        _rules.AddRange(rules);
        SortStable();
    }

    private void SortStable()
    {
        _rules.Sort((a, b) =>
        {
            int c = a.CreatedAtUtc.CompareTo(b.CreatedAtUtc);
            return c != 0 ? c : a.Id.CompareTo(b.Id);
        });
    }
}
