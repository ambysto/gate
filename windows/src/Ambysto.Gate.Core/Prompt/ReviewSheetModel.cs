using System;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Filter;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;

namespace Ambysto.Gate.Core.Prompt;

public enum ReviewRuleDurationChoice
{
    Always,
    UntilChosenTime,
}

/// <summary>
/// SPEC §15 line 232: "Make a rule" from a "needs review" mark opens a sheet like the prompt:
/// Allow/Block, destination, children, and "always" or "until a time"; the rule's origin is "from review".
/// </summary>
public sealed class ReviewSheetModel
{
    public ProgramIdentity Program { get; }
    public string? ProvidedName { get; }
    public IpAddressValue RemoteIp { get; }
    public ushort RemotePort { get; }
    public GateEdition Edition { get; }

    public PromptDestinationChoice DestinationChoice { get; set; } = PromptDestinationChoice.AnyDestination;
    public bool IncludeChildProcesses { get; set; }
    public ReviewRuleDurationChoice DurationChoice { get; set; } = ReviewRuleDurationChoice.Always;
    public DateTimeOffset? ChosenTimeUtc { get; set; }
    public string? InlineValidationError { get; private set; }

    public bool IsUntilChosenTimeAvailable => Edition == GateEdition.Pro;

    public ReviewSheetModel(
        ProgramIdentity program,
        IpAddressValue remoteIp,
        ushort remotePort,
        GateEdition edition,
        string? providedName = null)
    {
        Program = program ?? throw new ArgumentNullException(nameof(program));
        RemoteIp = remoteIp;
        if (remotePort == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(remotePort));
        }

        RemotePort = remotePort;
        Edition = edition;
        ProvidedName = string.IsNullOrWhiteSpace(providedName) ? null : providedName.Trim();
    }

    public bool TryCreateRule(
        RuleAction action,
        DateTimeOffset nowUtc,
        out Rule? rule)
    {
        rule = null;
        InlineValidationError = null;

        RuleDuration duration;
        if (DurationChoice == ReviewRuleDurationChoice.UntilChosenTime)
        {
            if (Edition == GateEdition.Free)
            {
                InlineValidationError = "'Until a chosen time' is a Pro option.";
                return false;
            }

            if (ChosenTimeUtc is not { } chosen || !FilterEngine.IsChosenTimeWithinWindow(chosen, nowUtc))
            {
                InlineValidationError = "Choose a time between 1 minute and 23 hours 59 minutes ahead.";
                return false;
            }

            duration = RuleDuration.UntilTime(chosen);
        }
        else
        {
            duration = RuleDuration.Always;
        }

        DestinationPattern dest;
        ushort? port;
        if (DestinationChoice == PromptDestinationChoice.OnlyThisDestinationAndPort)
        {
            if (!string.IsNullOrWhiteSpace(ProvidedName) &&
                HostNameValue.TryParse(ProvidedName, out HostNameValue host))
            {
                dest = DestinationPattern.ExactName(host);
            }
            else
            {
                dest = DestinationPattern.SingleIp(RemoteIp);
            }

            port = RemotePort;
        }
        else
        {
            dest = DestinationPattern.Any;
            port = null;
        }

        rule = new Rule(
            id: Guid.NewGuid(),
            program: ProgramTarget.ForProgram(Program),
            destination: dest,
            port: port,
            protocol: RuleProtocol.Any,
            action: action,
            scope: IncludeChildProcesses ? RuleScope.AppAndChildren : RuleScope.App,
            duration: duration,
            origin: RuleOrigin.FromReview,
            enabled: true,
            createdAtUtc: nowUtc,
            note: null);
        return true;
    }

    public Rule SaveFromReview(
        FilterEngine engine,
        RuleAction action,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(engine);
        if (!TryCreateRule(action, nowUtc, out Rule? rule) || rule is null)
        {
            throw new InvalidOperationException(InlineValidationError ?? "Invalid review rule options.");
        }

        return engine.Store.SaveRule(rule, nowUtc);
    }
}
