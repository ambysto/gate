using System;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Filter;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;

namespace Ambysto.Gate.Core.Prompt;

/// <summary>
/// SPEC §6 &amp; §15: Option state machine and inline validation for a connection prompt.
/// </summary>
public sealed class PromptChoices
{
    public GateEdition Edition { get; }
    public bool ExecutableDeletedWhileRunning { get; }

    public bool IsOptionsExpanded { get; set; }
    public PromptDestinationChoice SelectedDestination { get; set; }
    public bool IncludeChildProcesses { get; set; }
    public PromptDurationChoice SelectedDuration { get; private set; }
    public DateTimeOffset? ChosenTimeUtc { get; set; }
    public string? InlineValidationError { get; private set; }

    public bool IsDestinationOptionEnabled =>
        SelectedDuration != PromptDurationChoice.ThisConnectionOnly;

    public bool IsIncludeChildrenEnabled =>
        SelectedDuration != PromptDurationChoice.ThisConnectionOnly;

    public bool IsAlwaysOptionAvailable =>
        !ExecutableDeletedWhileRunning;

    public bool IsUntilChosenTimeAvailable =>
        Edition == GateEdition.Pro && !ExecutableDeletedWhileRunning;

    public bool IsUntilChosenTimeShownWithProLabel =>
        Edition == GateEdition.Free;

    public PromptChoices(
        FilterEngine engine,
        ProcessSnapshot connectingProcess,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(connectingProcess);

        Edition = engine.Store.Edition;
        ExecutableDeletedWhileRunning = connectingProcess.ExecutableDeletedWhileRunning;
        IsOptionsExpanded = false;
        SelectedDestination = engine.RememberedDestinationChoice;
        IncludeChildProcesses = engine.RememberedIncludeChildren;
        SelectedDuration = engine.GetPreselectedDuration(connectingProcess, nowUtc);
        ChosenTimeUtc = engine.RememberedChosenTimeUtc;
    }

    public bool TrySelectDuration(PromptDurationChoice duration)
    {
        if (ExecutableDeletedWhileRunning &&
            duration is PromptDurationChoice.Always or PromptDurationChoice.UntilChosenTime)
        {
            InlineValidationError = "Only 'this connection only' and 'until this app quits' are available because the app's file was removed while running.";
            return false;
        }

        if (duration == PromptDurationChoice.UntilChosenTime && Edition == GateEdition.Free)
        {
            InlineValidationError = "'Until a chosen time' is a Pro option.";
            return false;
        }

        SelectedDuration = duration;
        InlineValidationError = null;
        return true;
    }

    public bool ValidateAndBuildAnswer(
        RuleAction action,
        DateTimeOffset nowUtc,
        out PromptAnswer? answer)
    {
        answer = null;
        InlineValidationError = null;

        if (ExecutableDeletedWhileRunning &&
            SelectedDuration is PromptDurationChoice.Always or PromptDurationChoice.UntilChosenTime)
        {
            InlineValidationError = "Only 'this connection only' and 'until this app quits' are available.";
            return false;
        }

        if (SelectedDuration == PromptDurationChoice.UntilChosenTime)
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
        }

        answer = new PromptAnswer(
            Action: action,
            DestinationChoice: IsDestinationOptionEnabled ? SelectedDestination : PromptDestinationChoice.AnyDestination,
            IncludeChildProcesses: IsIncludeChildrenEnabled && IncludeChildProcesses,
            DurationChoice: SelectedDuration,
            ChosenTimeUtc: SelectedDuration == PromptDurationChoice.UntilChosenTime ? ChosenTimeUtc : null);
        return true;
    }
}
