using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Filter;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;

namespace Ambysto.Gate.Core.Prompt;

public sealed record FormattedPromptModel(
    string AppName,
    string HeadlineText,
    string PrimaryDestinationLabel,
    bool IsSeenEarlierFromCache,
    IReadOnlyList<string> TooltipOtherKnownNames,
    ushort Port,
    RuleProtocol Protocol,
    string SigningBadge,
    string SigningDetails,
    IReadOnlyList<ProcessAncestor> DisplayedParentChain,
    string LastHourConnectionsText,
    string LastHourDataUsedText,
    int RemainingSeconds,
    string TimeoutOutcomeText,
    int WaitingAppsCounter,
    string? AdditionalDestinationsText,
    string? AnotherCopyNotice,
    string ExpandedPath,
    int ExpandedProcessId,
    string ExpandedCommandLine,
    string ExpandedIpAddress,
    string? ExpandedReverseName,
    DateTimeOffset ExpandedArrivalTimeUtc);

/// <summary>
/// SPEC §6: Formats a <see cref="PromptViewSnapshot"/> into neutral, non-alarming user-facing strings.
/// </summary>
public static class PromptPresenter
{
    public const int MaxDisplayedAncestors = 5;

    private static readonly HashSet<string> LaunchServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "launchd",
        "/sbin/launchd",
        "services.exe",
        "wininit.exe",
    };

    public static FormattedPromptModel Format(
        PromptViewSnapshot snapshot,
        int totalWaitingApps,
        DisplayNameCache displayCache,
        IReverseResolver reverseResolver,
        bool isSignatureInactive,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(displayCache);
        ArgumentNullException.ThrowIfNull(reverseResolver);

        ConnectionAttempt conn = snapshot.LeadConnection;
        ProcessSnapshot proc = conn.OwningService ?? conn.Process;

        string? reverseName = reverseResolver.TryResolveReverseName(conn.RemoteIp);
        IReadOnlyList<string> cachedNames = displayCache.GetAllKnownNames(conn.RemoteIp, nowUtc);

        string primaryDest;
        bool isSeenEarlier = false;
        var tooltipNames = new List<string>();

        if (!string.IsNullOrWhiteSpace(conn.ProvidedName))
        {
            primaryDest = conn.ProvidedName.Trim();
            foreach (string c in cachedNames)
            {
                if (!string.Equals(c, primaryDest, StringComparison.OrdinalIgnoreCase))
                {
                    tooltipNames.Add(c);
                }
            }
        }
        else if (cachedNames.Count > 0)
        {
            primaryDest = $"{cachedNames[0]} (seen earlier)";
            isSeenEarlier = true;
            for (int i = 1; i < cachedNames.Count; i++)
            {
                tooltipNames.Add(cachedNames[i]);
            }
        }
        else if (!string.IsNullOrWhiteSpace(reverseName))
        {
            primaryDest = reverseName;
        }
        else
        {
            primaryDest = conn.RemoteIp.CanonicalString;
        }

        string badge = FormatSigningBadge(proc.Signature, isSignatureInactive);
        string badgeDetails = FormatSigningDetails(proc, isSignatureInactive);

        var ancestors = new List<ProcessAncestor>();
        foreach (ProcessAncestor anc in proc.Ancestors)
        {
            if (LaunchServices.Contains(anc.Name) || LaunchServices.Contains(anc.Path))
            {
                break;
            }

            ancestors.Add(anc);
            if (ancestors.Count >= MaxDisplayedAncestors)
            {
                break;
            }
        }

        string lastHourConns = snapshot.LastHour.ConnectionCount == 1
            ? "1 connection in the last hour"
            : $"{snapshot.LastHour.ConnectionCount} connections in the last hour";

        string lastHourBytes = $"{FormatBytes(snapshot.LastHour.BytesUsed)} used in the last hour";

        int remainingSec = Math.Max(0, (int)Math.Ceiling(snapshot.RemainingTime.TotalSeconds));
        string timeoutOutcome = snapshot.TimeoutAction == RuleAction.Allow
            ? $"At 0 s: allows this connection once ({remainingSec} s left)"
            : $"At 0 s: blocks this connection once ({remainingSec} s left)";

        string? extraDests = snapshot.AdditionalDestinationCount > 0
            ? $"and {snapshot.AdditionalDestinationCount} more destination{(snapshot.AdditionalDestinationCount == 1 ? string.Empty : "s")}"
            : null;

        return new FormattedPromptModel(
            AppName: proc.ExecutableName,
            HeadlineText: $"{proc.ExecutableName} is connecting to {primaryDest}",
            PrimaryDestinationLabel: primaryDest,
            IsSeenEarlierFromCache: isSeenEarlier,
            TooltipOtherKnownNames: tooltipNames,
            Port: conn.RemotePort,
            Protocol: conn.Protocol,
            SigningBadge: badge,
            SigningDetails: badgeDetails,
            DisplayedParentChain: ancestors,
            LastHourConnectionsText: lastHourConns,
            LastHourDataUsedText: lastHourBytes,
            RemainingSeconds: remainingSec,
            TimeoutOutcomeText: timeoutOutcome,
            WaitingAppsCounter: totalWaitingApps,
            AdditionalDestinationsText: extraDests,
            AnotherCopyNotice: snapshot.AnotherCopyNotice,
            ExpandedPath: proc.Path,
            ExpandedProcessId: proc.ProcessId,
            ExpandedCommandLine: proc.CommandLine,
            ExpandedIpAddress: conn.RemoteIp.CanonicalString,
            ExpandedReverseName: reverseName,
            ExpandedArrivalTimeUtc: snapshot.FirstArrivalUtc);
    }

    public static string FormatSigningBadge(ProgramSignature signature, bool isSignatureInactive = false)
    {
        ArgumentNullException.ThrowIfNull(signature);

        if (isSignatureInactive || !signature.IsValid || signature.Kind == SignatureKind.Invalid)
        {
            return "signature problem";
        }

        return signature.Kind switch
        {
            SignatureKind.SystemPlatform => "Apple",
            SignatureKind.AppStore => "App Store",
            SignatureKind.TeamSigned when signature.IsDeveloperId =>
                $"identified developer: {signature.TeamName ?? signature.TeamId ?? "Unknown"}",
            SignatureKind.TeamSigned =>
                $"development build: {signature.TeamName ?? signature.TeamId ?? "Unknown"}",
            SignatureKind.AdHoc => "ad-hoc",
            SignatureKind.Unsigned => "unsigned",
            _ => "unsigned",
        };
    }

    public static string FormatSigningDetails(ProcessSnapshot process, bool isSignatureInactive = false)
    {
        ArgumentNullException.ThrowIfNull(process);
        ProgramSignature sig = process.Signature;
        if (isSignatureInactive || !sig.IsValid || sig.Kind == SignatureKind.Invalid)
        {
            return $"Signature problem for {process.ExecutableName} ({process.Path}). Earlier signed rules are inactive until the signature is valid again.";
        }

        return sig.Kind switch
        {
            SignatureKind.SystemPlatform => $"Signed by platform ({sig.SigningId ?? process.ExecutableName})",
            SignatureKind.AppStore => $"Signed by App Store ({sig.SigningId ?? process.ExecutableName})",
            SignatureKind.TeamSigned => $"Signed by {sig.TeamName ?? sig.TeamId} (Identifier: {sig.SigningId}, Team: {sig.TeamId})",
            SignatureKind.AdHoc => $"Ad-hoc signed ({process.Path})",
            _ => $"Unsigned executable ({process.Path})",
        };
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024)
        {
            return $"{bytes} B";
        }

        double kb = bytes / 1024.0;
        if (kb < 1024.0)
        {
            return $"{kb:0.#} KB";
        }

        double mb = kb / 1024.0;
        if (mb < 1024.0)
        {
            return $"{mb:0.#} MB";
        }

        double gb = mb / 1024.0;
        return $"{gb:0.##} GB";
    }
}
