using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Network;

namespace Ambysto.Gate.Core.AppModel;

/// <summary>
/// SPEC §6 line 127 &amp; §15 line 252:
/// User-facing strings written by Gate and validator against the fixed banned-word list.
/// </summary>
public static class AppStrings
{
    public static IReadOnlyList<string> BannedWords { get; } =
    [
        "threat",
        "threats",
        "danger",
        "dangerous",
        "malicious",
        "malware",
        "attack",
        "attacker",
        "infected",
        "infection",
        "virus",
        "hacker",
        "compromised",
        "warning!",
        "urgent",
        "immediately",
    ];

    public const string ProductName = "Ambysto Gate";
    public const string ShortProductName = "Gate";
    public const string Tagline = "Measure first, change safely, always reversible.";

    // Menu bar / Tray icon status lines (§11)
    public const string StatusWatching = "Watching outgoing connections";
    public const string StatusAsking = "Asking before new connections";
    public const string StatusLockdown = "Lockdown active — only allowed connections pass";
    public const string StatusPaused = "Gate paused";
    public const string StatusProblemSetupIncomplete = "Setup is not complete";
    public const string StatusProblemFilterNotRunning = "Network filter is not running";
    public const string StatusProblemRulesCouldNotBeRead = "Rules could not be read; previous files were kept aside";
    public const string StatusProblemMovedOutOfApplications = "Gate needs to run from the Applications folder";

    // Onboarding & Lockdown disclosures (§2, §4, §12)
    public const string OnboardingWhatGateDoes =
        "Gate shows which app connects to which destination, how much data it uses, and lets you allow or block outgoing connections per app.";
    public const string OnboardingWhatGateDoesNotDo =
        "Gate does not inspect traffic content, filter incoming connections, or send your activity anywhere.";
    public const string OsTrafficDisclosure =
        "Existing connections are not cut, other user accounts' traffic is not affected, and some operating-system traffic never reaches third-party filters.";
    public const string SystemServiceDisableNote =
        "Disabling or deleting a system service entry may cause some operating-system features to stop working.";
    public const string FolderBlockSystemServiceNote =
        "A folder or 'any program' block rule can block a system service that does not have its own trusted entry yet.";
    public const string NameMatchingDisclosure =
        "Name rules and lists match only the hostname provided when a connection starts, never reverse DNS or cached labels.";
    public const string DuplicateRuleUpdateNote =
        "A rule with the same program, destination, port, protocol, and scope already exists and will be updated and enabled.";
    public const string QuitConfirmationText =
        "Quitting Gate turns connection filtering off until your next login.";
    public const string UninstallConfirmationText =
        "Uninstalling removes the Ambysto Gate application, filter component, rules, lists, settings, activity history, and journal.";

    public static IReadOnlyList<string> AllUserStrings
    {
        get
        {
            var list = new List<string>
            {
                ProductName,
                ShortProductName,
                Tagline,
                StatusWatching,
                StatusAsking,
                StatusLockdown,
                StatusPaused,
                StatusProblemSetupIncomplete,
                StatusProblemFilterNotRunning,
                StatusProblemRulesCouldNotBeRead,
                StatusProblemMovedOutOfApplications,
                OnboardingWhatGateDoes,
                OnboardingWhatGateDoesNotDo,
                OsTrafficDisclosure,
                SystemServiceDisableNote,
                FolderBlockSystemServiceNote,
                NameMatchingDisclosure,
                DuplicateRuleUpdateNote,
                QuitConfirmationText,
                UninstallConfirmationText,
                OutsideLookupService.LocalAddressNothingToCheckMessage,
                OutsideLookupService.NoInternetConnectionMessage,
                OutsideLookupService.DidNotAnswerLabel,
                OutsideLookupService.NotUsedWithCurrentDnsLabel,
            };

            ResponsibilityNoteModel note = OutsideLookupService.BuildResponsibilityNote();
            list.AddRange(note.Paragraphs);
            list.Add(note.ConfirmButtonLabel);
            list.Add(note.CancelButtonLabel);
            return list;
        }
    }

    public static bool ContainsBannedWord(string? text, out string? matchedWord)
    {
        matchedWord = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        foreach (string banned in BannedWords)
        {
            if (ContainsWholeToken(text, banned))
            {
                matchedWord = banned;
                return true;
            }
        }

        return false;
    }

    private static bool ContainsWholeToken(string text, string bannedWord)
    {
        int index = 0;
        while ((index = text.IndexOf(bannedWord, index, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            bool startBoundary = index == 0 || !char.IsLetterOrDigit(text[index - 1]);
            int afterIndex = index + bannedWord.Length;
            bool endBoundary = afterIndex >= text.Length || !char.IsLetterOrDigit(text[afterIndex]);

            if (startBoundary && endBoundary)
            {
                return true;
            }

            index = afterIndex;
        }

        return false;
    }
}
