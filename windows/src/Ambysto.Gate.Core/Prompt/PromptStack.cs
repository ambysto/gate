using System;
using System.Collections.Generic;
using Ambysto.Gate.Core.Filter;
using Ambysto.Gate.Core.Rules;

namespace Ambysto.Gate.Core.Prompt;

public enum PromptKeyInput
{
    KeyA,
    KeyB,
    Enter,
    Escape,
    Other,
}

/// <summary>
/// SPEC §6 line 114 &amp; §15 line 231:
/// Connection prompts never steal keyboard focus on appearance and have no default button.
/// Shortcuts (A = Allow, B = Block) work ONLY after the user clicks the prompt or presses
/// the global shortcut (Ctrl+Alt+G / ⌃⌥G) to focus it. Return and Escape always do nothing.
/// </summary>
public sealed class PromptFocus
{
    public bool IsFocusedByUser { get; private set; }
    public bool HasDefaultButton => false;
    public bool CanCloseWithoutAnswer => false;

    public void OnPromptShownNonActivating()
    {
        IsFocusedByUser = false;
    }

    public void FocusByPointerClick()
    {
        IsFocusedByUser = true;
    }

    public void FocusByGlobalShortcut()
    {
        IsFocusedByUser = true;
    }

    public void ResetFocus()
    {
        IsFocusedByUser = false;
    }

    public bool TryHandleKey(PromptKeyInput key, out RuleAction? triggeredAction)
    {
        triggeredAction = null;

        // Return and Escape never trigger an answer or close the prompt
        if (key is PromptKeyInput.Enter or PromptKeyInput.Escape)
        {
            return false;
        }

        if (!IsFocusedByUser)
        {
            return false;
        }

        switch (key)
        {
            case PromptKeyInput.KeyA:
                triggeredAction = RuleAction.Allow;
                return true;
            case PromptKeyInput.KeyB:
                triggeredAction = RuleAction.Block;
                return true;
            default:
                return false;
        }
    }
}

/// <summary>
/// SPEC §6 line 114: Stacks open prompts ordered by earliest deadline on top, with a counter ("N apps waiting").
/// </summary>
public sealed class PromptStack
{
    public PromptFocus Focus { get; } = new();
    public PromptBoard CurrentBoard { get; private set; } =
        new(0, null, Array.Empty<PromptViewSnapshot>(), null);

    public string CounterLabel =>
        CurrentBoard.WaitingAppsCount == 0
            ? string.Empty
            : CurrentBoard.WaitingAppsCount == 1
                ? "1 app waiting"
                : $"{CurrentBoard.WaitingAppsCount} apps waiting";

    public void Refresh(FilterEngine engine, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(engine);
        int previousCount = CurrentBoard.WaitingAppsCount;
        var previousTop = CurrentBoard.TopPrompt?.Program;

        CurrentBoard = engine.GetPromptBoard(nowUtc);

        if (CurrentBoard.WaitingAppsCount == 0 ||
            (previousCount == 0 && CurrentBoard.WaitingAppsCount > 0) ||
            CurrentBoard.TopPrompt?.Program != previousTop)
        {
            // Newly appeared or rotated top prompt starts unfocused so it never steals focus
            Focus.OnPromptShownNonActivating();
        }
    }
}
