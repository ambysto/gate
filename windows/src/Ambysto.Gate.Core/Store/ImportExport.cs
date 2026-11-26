using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;

namespace Ambysto.Gate.Core.Store;

public enum ExportScope
{
    All,
    Mine,
}

public enum ImportMode
{
    Merge,
    ReplaceMine,
}

public sealed record ImportPreview(
    ImportMode Mode,
    IReadOnlyList<Rule> RulesToAdd,
    IReadOnlyList<(Rule Existing, Rule Updated)> RulesToUpdate,
    IReadOnlyList<Rule> RulesToRemove,
    int SkippedTrustedCount,
    int SkippedSuggestionsCount,
    int SkippedExpiredCount,
    int SkippedTemporaryCount);

internal sealed record RuleFileEnvelopeDto(
    [property: JsonPropertyName("format")] string Format,
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("exportedAtUtc")] DateTimeOffset ExportedAtUtc,
    [property: JsonPropertyName("scope")] string Scope,
    [property: JsonPropertyName("rules")] List<RuleDto> Rules);

internal sealed record RuleDto(
    [property: JsonPropertyName("id")] Guid Id,
    [property: JsonPropertyName("programTargetKind")] string ProgramTargetKind,
    [property: JsonPropertyName("programIdentityKind")] string? ProgramIdentityKind,
    [property: JsonPropertyName("programPrimaryId")] string? ProgramPrimaryId,
    [property: JsonPropertyName("programTeamId")] string? ProgramTeamId,
    [property: JsonPropertyName("folderPath")] string? FolderPath,
    [property: JsonPropertyName("destination")] string Destination,
    [property: JsonPropertyName("port")] ushort? Port,
    [property: JsonPropertyName("protocol")] string Protocol,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("scope")] string Scope,
    [property: JsonPropertyName("durationKind")] string DurationKind,
    [property: JsonPropertyName("expiresAtUtc")] DateTimeOffset? ExpiresAtUtc,
    [property: JsonPropertyName("origin")] string Origin,
    [property: JsonPropertyName("enabled")] bool Enabled,
    [property: JsonPropertyName("createdAtUtc")] DateTimeOffset CreatedAtUtc,
    [property: JsonPropertyName("note")] string? Note);

/// <summary>
/// SPEC §7.6, §15 &amp; Ruling 8:
/// Exports and imports rules in the versioned "ambysto-gate-rules" JSON format.
/// </summary>
public static class ImportExport
{
    public const string FormatName = "ambysto-gate-rules";
    public const int FormatVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public static string ExportToJson(
        IEnumerable<Rule> storedRules,
        IEnumerable<Rule> trustedRules,
        ExportScope scope,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(storedRules);
        ArgumentNullException.ThrowIfNull(trustedRules);

        var exported = new List<RuleDto>();

        // Stored rules in RuleSet (User, FromReview, and accepted SuggestedFromWatch); exclude UntilQuit and expired UntilTime
        foreach (Rule rule in storedRules)
        {
            if (rule.Duration.Kind == RuleDurationKind.UntilQuit || rule.Duration.IsExpiredAt(nowUtc))
            {
                continue;
            }

            if (rule.Origin == RuleOrigin.BuiltInTrust && scope == ExportScope.Mine)
            {
                continue;
            }

            exported.Add(ToDto(rule));
        }

        if (scope == ExportScope.All)
        {
            foreach (Rule trusted in trustedRules)
            {
                if (trusted.Duration.Kind == RuleDurationKind.UntilQuit)
                {
                    continue;
                }

                exported.Add(ToDto(trusted));
            }
        }

        var envelope = new RuleFileEnvelopeDto(
            Format: FormatName,
            Version: FormatVersion,
            ExportedAtUtc: nowUtc,
            Scope: scope == ExportScope.All ? "all" : "mine",
            Rules: exported);

        return JsonSerializer.Serialize(envelope, JsonOptions);
    }

    public static ImportPreview PreviewImport(
        string json,
        IReadOnlyList<Rule> existingStoredRules,
        ImportMode mode,
        DateTimeOffset nowUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(json);
        ArgumentNullException.ThrowIfNull(existingStoredRules);

        RuleFileEnvelopeDto? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<RuleFileEnvelopeDto>(json, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new FormatException("Invalid rule file JSON.", ex);
        }

        if (envelope is null ||
            !string.Equals(envelope.Format, FormatName, StringComparison.Ordinal) ||
            envelope.Version != FormatVersion ||
            envelope.Rules is null)
        {
            throw new FormatException($"Unsupported rule file format or version (expected {FormatName} v{FormatVersion}).");
        }

        int skippedTrusted = 0;
        int skippedSuggestions = 0;
        int skippedExpired = 0;
        int skippedTemporary = 0;

        var candidateRules = new List<Rule>();
        foreach (RuleDto dto in envelope.Rules)
        {
            Rule parsed = FromDto(dto);

            if (parsed.Origin == RuleOrigin.BuiltInTrust)
            {
                skippedTrusted++;
                continue;
            }

            // Ruling 8: Import skips rules in the file that came from Watch suggestions (accepted or not)
            if (parsed.Origin == RuleOrigin.SuggestedFromWatch)
            {
                skippedSuggestions++;
                continue;
            }

            if (parsed.Duration.Kind == RuleDurationKind.UntilQuit)
            {
                skippedTemporary++;
                continue;
            }

            if (parsed.Duration.IsExpiredAt(nowUtc))
            {
                skippedExpired++;
                continue;
            }

            candidateRules.Add(parsed);
        }

        var rulesToAdd = new List<Rule>();
        var rulesToUpdate = new List<(Rule Existing, Rule Updated)>();
        var rulesToRemove = new List<Rule>();

        if (mode == ImportMode.Merge)
        {
            var workingExisting = existingStoredRules.ToList();
            foreach (Rule incoming in candidateRules)
            {
                Rule? match = workingExisting.FirstOrDefault(r =>
                    r.Origin != RuleOrigin.BuiltInTrust &&
                    r.Duration.Kind != RuleDurationKind.UntilQuit &&
                    r.HasSameMergeKey(incoming));

                if (match is not null)
                {
                    Rule updated = match with
                    {
                        Action = incoming.Action,
                        Duration = incoming.Duration,
                        Enabled = incoming.Enabled,
                        Note = incoming.Note,
                    };
                    rulesToUpdate.Add((match, updated));
                    int idx = workingExisting.IndexOf(match);
                    workingExisting[idx] = updated;
                }
                else
                {
                    rulesToAdd.Add(incoming);
                    workingExisting.Add(incoming);
                }
            }
        }
        else
        {
            // ReplaceMine: replaces all stored "mine" rules (never trusted entries or UntilQuit rules)
            foreach (Rule existing in existingStoredRules)
            {
                if (existing.Origin != RuleOrigin.BuiltInTrust &&
                    existing.Duration.Kind != RuleDurationKind.UntilQuit)
                {
                    rulesToRemove.Add(existing);
                }
            }

            // Deduplicate incoming by merge key if needed
            var deduped = new List<Rule>();
            foreach (Rule incoming in candidateRules)
            {
                int idx = deduped.FindIndex(r => r.HasSameMergeKey(incoming));
                if (idx >= 0)
                {
                    deduped[idx] = deduped[idx] with
                    {
                        Action = incoming.Action,
                        Duration = incoming.Duration,
                        Enabled = incoming.Enabled,
                        Note = incoming.Note,
                    };
                }
                else
                {
                    deduped.Add(incoming);
                }
            }

            rulesToAdd.AddRange(deduped);
        }

        return new ImportPreview(
            Mode: mode,
            RulesToAdd: rulesToAdd,
            RulesToUpdate: rulesToUpdate,
            RulesToRemove: rulesToRemove,
            SkippedTrustedCount: skippedTrusted,
            SkippedSuggestionsCount: skippedSuggestions,
            SkippedExpiredCount: skippedExpired,
            SkippedTemporaryCount: skippedTemporary);
    }

    internal static RuleDto ToDto(Rule rule) =>
        new(
            Id: rule.Id,
            ProgramTargetKind: rule.Program.Kind.ToString(),
            ProgramIdentityKind: rule.Program.Program?.Kind.ToString(),
            ProgramPrimaryId: rule.Program.Program?.PrimaryId,
            ProgramTeamId: rule.Program.Program?.TeamId,
            FolderPath: rule.Program.FolderPath,
            Destination: rule.Destination.CanonicalString,
            Port: rule.Port,
            Protocol: rule.Protocol.ToString(),
            Action: rule.Action.ToString(),
            Scope: rule.Scope.ToString(),
            DurationKind: rule.Duration.Kind.ToString(),
            ExpiresAtUtc: rule.Duration.ExpiresAtUtc,
            Origin: rule.Origin.ToString(),
            Enabled: rule.Enabled,
            CreatedAtUtc: rule.CreatedAtUtc,
            Note: rule.Note);

    internal static Rule FromDto(RuleDto dto)
    {
        if (!Enum.TryParse<ProgramTargetKind>(dto.ProgramTargetKind, ignoreCase: true, out ProgramTargetKind targetKind))
        {
            throw new FormatException($"Unknown programTargetKind '{dto.ProgramTargetKind}'.");
        }

        ProgramTarget target = targetKind switch
        {
            ProgramTargetKind.AnyProgram => ProgramTarget.Any,
            ProgramTargetKind.Folder => ProgramTarget.ForFolder(dto.FolderPath ?? throw new FormatException("Missing folderPath.")),
            ProgramTargetKind.Program => ProgramTarget.ForProgram(ParseProgramIdentity(dto)),
            _ => throw new FormatException("Unsupported programTargetKind."),
        };

        DestinationPattern destination = DestinationPattern.Parse(dto.Destination);

        if (!Enum.TryParse<RuleProtocol>(dto.Protocol, ignoreCase: true, out RuleProtocol protocol))
        {
            throw new FormatException($"Unknown protocol '{dto.Protocol}'.");
        }

        if (!Enum.TryParse<RuleAction>(dto.Action, ignoreCase: true, out RuleAction action))
        {
            throw new FormatException($"Unknown action '{dto.Action}'.");
        }

        if (!Enum.TryParse<RuleScope>(dto.Scope, ignoreCase: true, out RuleScope scope))
        {
            throw new FormatException($"Unknown scope '{dto.Scope}'.");
        }

        if (!Enum.TryParse<RuleDurationKind>(dto.DurationKind, ignoreCase: true, out RuleDurationKind durationKind))
        {
            throw new FormatException($"Unknown durationKind '{dto.DurationKind}'.");
        }

        RuleDuration duration = durationKind switch
        {
            RuleDurationKind.Always => RuleDuration.Always,
            RuleDurationKind.UntilTime => RuleDuration.UntilTime(dto.ExpiresAtUtc ?? throw new FormatException("Missing expiresAtUtc.")),
            RuleDurationKind.UntilQuit => RuleDuration.UntilQuit(1, 1),
            _ => throw new FormatException("Unsupported durationKind."),
        };

        if (!Enum.TryParse<RuleOrigin>(dto.Origin, ignoreCase: true, out RuleOrigin origin))
        {
            throw new FormatException($"Unknown origin '{dto.Origin}'.");
        }

        return new Rule(
            id: dto.Id == Guid.Empty ? Guid.NewGuid() : dto.Id,
            program: target,
            destination: destination,
            port: dto.Port,
            protocol: protocol,
            action: action,
            scope: scope,
            duration: duration,
            origin: origin,
            enabled: dto.Enabled,
            createdAtUtc: dto.CreatedAtUtc,
            note: dto.Note);
    }

    private static ProgramIdentity ParseProgramIdentity(RuleDto dto)
    {
        if (!Enum.TryParse<ProgramIdentityKind>(dto.ProgramIdentityKind, ignoreCase: true, out ProgramIdentityKind idKind) ||
            string.IsNullOrWhiteSpace(dto.ProgramPrimaryId))
        {
            throw new FormatException("Invalid program identity in rule DTO.");
        }

        return new ProgramIdentity(idKind, dto.ProgramPrimaryId, dto.ProgramTeamId);
    }
}
