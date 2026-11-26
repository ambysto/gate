using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Lists;
using Ambysto.Gate.Core.Modes;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Trust;

namespace Ambysto.Gate.Core.Store;

public sealed record StoreLoadResult(
    RuleStore Store,
    bool IsFreshStore,
    bool RecoveredFromPrevious,
    bool RulesCouldNotBeRead,
    IReadOnlyList<string> MovedAsideCorruptPaths);

internal sealed record StoreEnvelopeDto(
    [property: JsonPropertyName("format")] string Format,
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("sha256")] string Sha256,
    [property: JsonPropertyName("payload")] string Payload);

internal sealed record StorePayloadDto(
    [property: JsonPropertyName("isSetupComplete")] bool IsSetupComplete,
    [property: JsonPropertyName("mode")] string Mode,
    [property: JsonPropertyName("modeBeforeLockdown")] string ModeBeforeLockdown,
    [property: JsonPropertyName("setupCompletedAtUtc")] DateTimeOffset? SetupCompletedAtUtc,
    [property: JsonPropertyName("watchEndsAtUtc")] DateTimeOffset? WatchEndsAtUtc,
    [property: JsonPropertyName("keepWatchingCount")] int KeepWatchingCount,
    [property: JsonPropertyName("endOfWatchWindowOpen")] bool EndOfWatchWindowOpen,
    [property: JsonPropertyName("endOfWatchMissedMark")] bool EndOfWatchMissedMark,
    [property: JsonPropertyName("pauseKind")] string PauseKind,
    [property: JsonPropertyName("pauseResumeAtUtc")] DateTimeOffset? PauseResumeAtUtc,
    [property: JsonPropertyName("settings")] GateSettings Settings,
    [property: JsonPropertyName("rules")] List<RuleDto> Rules,
    [property: JsonPropertyName("trustedEntries")] List<TrustedEntryDto> TrustedEntries,
    [property: JsonPropertyName("doNotTrustMarks")] List<ProgramIdentityDto> DoNotTrustMarks,
    [property: JsonPropertyName("installedBeforeGate")] List<ProgramIdentityDto> InstalledBeforeGate,
    [property: JsonPropertyName("suggestions")] List<SuggestionDto> Suggestions,
    [property: JsonPropertyName("programLocations")] List<ProgramLocationDto> ProgramLocations,
    [property: JsonPropertyName("signatureInactivePrograms")] List<ProgramIdentityDto> SignatureInactivePrograms,
    [property: JsonPropertyName("gateEvents")] List<GateEventDto> GateEvents,
    [property: JsonPropertyName("blockListLocation")] string? BlockListLocation,
    [property: JsonPropertyName("blockListRefreshMinutes")] double? BlockListRefreshMinutes,
    [property: JsonPropertyName("blockListLastGoodText")] string? BlockListLastGoodText,
    [property: JsonPropertyName("blockListLastLoadedUtc")] DateTimeOffset? BlockListLastLoadedUtc,
    [property: JsonPropertyName("allowListLocation")] string? AllowListLocation,
    [property: JsonPropertyName("allowListRefreshMinutes")] double? AllowListRefreshMinutes,
    [property: JsonPropertyName("allowListLastGoodText")] string? AllowListLastGoodText,
    [property: JsonPropertyName("allowListLastLoadedUtc")] DateTimeOffset? AllowListLastLoadedUtc,
    [property: JsonPropertyName("journalEntries")] List<JournalEntryDto> JournalEntries,
    [property: JsonPropertyName("freeLastChangeAlreadyUndone")] bool FreeLastChangeAlreadyUndone,
    [property: JsonPropertyName("needsReviewPrograms")] List<ProgramIdentityDto>? NeedsReviewPrograms = null,
    [property: JsonPropertyName("hadWaitingConnectionsInFlight")] bool HadWaitingConnectionsInFlight = false,
    [property: JsonPropertyName("inFlightWaitingPrograms")] List<ProgramIdentityDto>? InFlightWaitingPrograms = null);

internal sealed record ProgramIdentityDto(
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("primaryId")] string PrimaryId,
    [property: JsonPropertyName("teamId")] string? TeamId)
{
    public static ProgramIdentityDto From(ProgramIdentity id) =>
        new(id.Kind.ToString(), id.PrimaryId, id.TeamId);

    public ProgramIdentity ToDomain() =>
        new(Enum.Parse<ProgramIdentityKind>(Kind, ignoreCase: true), PrimaryId, TeamId);
}

internal sealed record TrustedEntryDto(
    [property: JsonPropertyName("ruleId")] Guid RuleId,
    [property: JsonPropertyName("program")] ProgramIdentityDto Program,
    [property: JsonPropertyName("switches")] List<string> Switches,
    [property: JsonPropertyName("isSystemService")] bool IsSystemService,
    [property: JsonPropertyName("disabledByUser")] bool DisabledByUser,
    [property: JsonPropertyName("userEnabledException")] bool UserEnabledException,
    [property: JsonPropertyName("createdAtUtc")] DateTimeOffset CreatedAtUtc);

internal sealed record SuggestionDto(
    [property: JsonPropertyName("id")] Guid Id,
    [property: JsonPropertyName("program")] ProgramIdentityDto Program,
    [property: JsonPropertyName("destination")] string Destination,
    [property: JsonPropertyName("port")] ushort? Port,
    [property: JsonPropertyName("isExcludedTool")] bool IsExcludedTool,
    [property: JsonPropertyName("connectionCount")] int ConnectionCount,
    [property: JsonPropertyName("firstSeenAtUtc")] DateTimeOffset FirstSeenAtUtc,
    [property: JsonPropertyName("lastSeenAtUtc")] DateTimeOffset LastSeenAtUtc,
    [property: JsonPropertyName("dismissed")] bool Dismissed,
    [property: JsonPropertyName("accepted")] bool Accepted);

internal sealed record ProgramLocationDto(
    [property: JsonPropertyName("program")] ProgramIdentityDto Program,
    [property: JsonPropertyName("locations")] List<string> Locations);

internal sealed record GateEventDto(
    [property: JsonPropertyName("id")] Guid Id,
    [property: JsonPropertyName("timestampUtc")] DateTimeOffset TimestampUtc,
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("program")] ProgramIdentityDto Program,
    [property: JsonPropertyName("summary")] string Summary);

internal sealed record JournalEntryDto(
    [property: JsonPropertyName("id")] Guid Id,
    [property: JsonPropertyName("timestampUtc")] DateTimeOffset TimestampUtc,
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("summary")] string Summary,
    [property: JsonPropertyName("isUndoEntry")] bool IsUndoEntry,
    [property: JsonPropertyName("isUndone")] bool IsUndone,
    [property: JsonPropertyName("reversedEntryId")] Guid? ReversedEntryId);

/// <summary>
/// SPEC §14, §15 &amp; Ruling 7:
/// Atomic store persistence ("ambysto-gate-store" v1) with SHA-256 verification,
/// .previous rotation via MoveFileExW, and untouched .corrupt-&lt;ticks&gt; move-aside when both fail.
/// </summary>
public sealed class StoreFile
{
    public const string FormatName = "ambysto-gate-store";
    public const int FormatVersion = 1;

    private const uint MOVEFILE_REPLACE_EXISTING = 0x00000001;
    private const uint MOVEFILE_WRITE_THROUGH = 0x00000008;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public string FilePath { get; }
    public string PreviousFilePath => FilePath + ".previous";
    public string TempFilePath => FilePath + ".tmp";

    public StoreFile(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        FilePath = Path.GetFullPath(filePath);
    }

    public void Save(
        RuleStore store,
        DateTimeOffset nowUtc,
        IEnumerable<ProgramIdentity>? needsReviewPrograms = null,
        bool hadWaitingConnectionsInFlight = false,
        IEnumerable<ProgramIdentity>? inFlightWaitingPrograms = null)
    {
        ArgumentNullException.ThrowIfNull(store);

        string? directory = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        // SPEC §7.4: "Until quit" rules live only while that process runs and are never saved.
        // Expired timed rules are also removed before saving.
        store.ExpireTimedRules(nowUtc);
        store.Programs.PruneExpiredEvents(nowUtc);
        store.Journal.PruneExpired(nowUtc);

        List<RuleDto> ruleDtos = store.Rules.Rules
            .Where(r => r.Duration.Kind != RuleDurationKind.UntilQuit && !r.Duration.IsExpiredAt(nowUtc))
            .Select(ImportExport.ToDto)
            .ToList();

        List<TrustedEntryDto> trustedDtos = store.Trust.Entries
            .Select(e => new TrustedEntryDto(
                RuleId: e.RuleId,
                Program: ProgramIdentityDto.From(e.Program),
                Switches: e.QualifyingSwitches.Select(s => s.ToString()).ToList(),
                IsSystemService: e.IsSystemService,
                DisabledByUser: e.DisabledByUser,
                UserEnabledException: e.UserEnabledException,
                CreatedAtUtc: e.CreatedAtUtc))
            .ToList();

        List<ProgramIdentityDto> markDtos = store.Trust.DoNotTrustMarks
            .Select(ProgramIdentityDto.From)
            .ToList();

        List<ProgramIdentityDto> installedBeforeDtos = store.InstalledBeforeGate
            .Select(ProgramIdentityDto.From)
            .ToList();

        List<SuggestionDto> suggestionDtos = store.Suggestions.AllRecords
            .Select(s => new SuggestionDto(
                Id: s.Id,
                Program: ProgramIdentityDto.From(s.Key.Program),
                Destination: s.Key.Destination.CanonicalString,
                Port: s.Key.Port,
                IsExcludedTool: s.IsExcludedTool,
                ConnectionCount: s.ConnectionCount,
                FirstSeenAtUtc: s.FirstSeenAtUtc,
                LastSeenAtUtc: s.LastSeenAtUtc,
                Dismissed: s.Dismissed,
                Accepted: s.Accepted))
            .ToList();

        List<ProgramLocationDto> locationDtos = store.Programs.AllRememberedLocations
            .Select(kv => new ProgramLocationDto(
                Program: ProgramIdentityDto.From(kv.Key),
                Locations: kv.Value.ToList()))
            .ToList();

        List<ProgramIdentityDto> sigInactiveDtos = store.Programs.SignatureInactivePrograms
            .Select(ProgramIdentityDto.From)
            .ToList();

        List<GateEventDto> eventDtos = store.Programs.GateEvents
            .Select(ev => new GateEventDto(
                Id: ev.Id,
                TimestampUtc: ev.TimestampUtc,
                Kind: ev.Kind.ToString(),
                Program: ProgramIdentityDto.From(ev.Program),
                Summary: ev.Summary))
            .ToList();

        List<JournalEntryDto> journalDtos = store.Journal.AllEntries
            .Select(j => new JournalEntryDto(
                Id: j.Id,
                TimestampUtc: j.TimestampUtc,
                Kind: j.Kind.ToString(),
                Summary: j.Summary,
                IsUndoEntry: j.IsUndoEntry,
                IsUndone: j.IsUndone,
                ReversedEntryId: j.ReversedEntryId))
            .ToList();

        var payload = new StorePayloadDto(
            IsSetupComplete: store.IsSetupComplete,
            Mode: store.Mode.ToString(),
            ModeBeforeLockdown: store.ModeBeforeLockdown.ToString(),
            SetupCompletedAtUtc: store.SetupCompletedAtUtc,
            WatchEndsAtUtc: store.WatchEndsAtUtc,
            KeepWatchingCount: store.KeepWatchingCount,
            EndOfWatchWindowOpen: store.EndOfWatchWindowOpen,
            EndOfWatchMissedMark: store.EndOfWatchMissedMark,
            PauseKind: store.Pause.Kind.ToString(),
            PauseResumeAtUtc: store.Pause.ResumeAtUtc,
            Settings: store.Settings,
            Rules: ruleDtos,
            TrustedEntries: trustedDtos,
            DoNotTrustMarks: markDtos,
            InstalledBeforeGate: installedBeforeDtos,
            Suggestions: suggestionDtos,
            ProgramLocations: locationDtos,
            SignatureInactivePrograms: sigInactiveDtos,
            GateEvents: eventDtos,
            BlockListLocation: store.BlockListSource.Config?.Location,
            BlockListRefreshMinutes: store.BlockListSource.Config?.RefreshInterval.TotalMinutes,
            BlockListLastGoodText: store.BlockListSource.LastGoodRawText,
            BlockListLastLoadedUtc: store.BlockListSource.LastLoadedAtUtc,
            AllowListLocation: store.AllowListSource.Config?.Location,
            AllowListRefreshMinutes: store.AllowListSource.Config?.RefreshInterval.TotalMinutes,
            AllowListLastGoodText: store.AllowListSource.LastGoodRawText,
            AllowListLastLoadedUtc: store.AllowListSource.LastLoadedAtUtc,
            JournalEntries: journalDtos,
            FreeLastChangeAlreadyUndone: store.Journal.FreeLastChangeAlreadyUndone,
            NeedsReviewPrograms: needsReviewPrograms?.Select(ProgramIdentityDto.From).ToList(),
            HadWaitingConnectionsInFlight: hadWaitingConnectionsInFlight,
            InFlightWaitingPrograms: inFlightWaitingPrograms?.Select(ProgramIdentityDto.From).ToList());

        string payloadJson = JsonSerializer.Serialize(payload, JsonOptions);
        string shaHex = ComputeSha256Hex(payloadJson);

        var envelope = new StoreEnvelopeDto(
            Format: FormatName,
            Version: FormatVersion,
            Sha256: shaHex,
            Payload: payloadJson);

        string fullJson = JsonSerializer.Serialize(envelope, JsonOptions);
        byte[] bytes = Encoding.UTF8.GetBytes(fullJson);

        using (var fs = new FileStream(TempFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }

        // Only rotate FilePath -> PreviousFilePath if FilePath currently holds a valid store envelope
        if (File.Exists(FilePath) && TryReadValidPayload(FilePath, out _))
        {
            AtomicReplaceFile(FilePath, PreviousFilePath);
        }

        AtomicReplaceFile(TempFilePath, FilePath);
    }

    public StoreLoadResult Load(DateTimeOffset nowUtc) =>
        Load(nowUtc, out _, out _, out _);

    public StoreLoadResult Load(
        DateTimeOffset nowUtc,
        out IReadOnlyList<ProgramIdentity> loadedNeedsReviewPrograms,
        out bool hadWaitingConnectionsInFlight,
        out IReadOnlyList<ProgramIdentity> inFlightWaitingPrograms)
    {
        loadedNeedsReviewPrograms = Array.Empty<ProgramIdentity>();
        hadWaitingConnectionsInFlight = false;
        inFlightWaitingPrograms = Array.Empty<ProgramIdentity>();

        bool mainExists = File.Exists(FilePath);
        bool prevExists = File.Exists(PreviousFilePath);

        if (!mainExists && !prevExists)
        {
            return new StoreLoadResult(
                Store: new RuleStore(),
                IsFreshStore: true,
                RecoveredFromPrevious: false,
                RulesCouldNotBeRead: false,
                MovedAsideCorruptPaths: Array.Empty<string>());
        }

        if (mainExists && TryReadValidPayload(FilePath, out StorePayloadDto? mainPayload) && mainPayload is not null)
        {
            RuleStore loaded = HydrateStore(
                mainPayload,
                nowUtc,
                out loadedNeedsReviewPrograms,
                out hadWaitingConnectionsInFlight,
                out inFlightWaitingPrograms);
            return new StoreLoadResult(
                Store: loaded,
                IsFreshStore: false,
                RecoveredFromPrevious: false,
                RulesCouldNotBeRead: false,
                MovedAsideCorruptPaths: Array.Empty<string>());
        }

        if (prevExists && TryReadValidPayload(PreviousFilePath, out StorePayloadDto? prevPayload) && prevPayload is not null)
        {
            RuleStore recovered = HydrateStore(
                prevPayload,
                nowUtc,
                out loadedNeedsReviewPrograms,
                out hadWaitingConnectionsInFlight,
                out inFlightWaitingPrograms);

            // Restore main file from previous good copy
            File.Copy(PreviousFilePath, TempFilePath, overwrite: true);
            AtomicReplaceFile(TempFilePath, FilePath);

            return new StoreLoadResult(
                Store: recovered,
                IsFreshStore: false,
                RecoveredFromPrevious: true,
                RulesCouldNotBeRead: false,
                MovedAsideCorruptPaths: Array.Empty<string>());
        }

        // Ruling 7 (SPEC §15 line 272):
        // Both the rule store and its last good copy are unreadable:
        // move both files aside untouched (never overwritten), start with an empty configuration
        // in Watch mode with no end date, and show the problem state "rules could not be read".
        long ticks = nowUtc.UtcTicks;
        var movedAside = new List<string>();

        if (mainExists)
        {
            string corruptMain = $"{FilePath}.corrupt-{ticks}";
            AtomicReplaceFile(FilePath, corruptMain);
            movedAside.Add(corruptMain);
        }

        if (prevExists)
        {
            string corruptPrev = $"{PreviousFilePath}.corrupt-{ticks}";
            AtomicReplaceFile(PreviousFilePath, corruptPrev);
            movedAside.Add(corruptPrev);
        }

        var fallbackStore = new RuleStore
        {
            RulesCouldNotBeReadProblem = true,
        };
        fallbackStore.LoadPersistedState(
            settings: new GateSettings(),
            mode: GateMode.Watch,
            modeBeforeLockdown: GateMode.Watch,
            isSetupComplete: true,
            setupCompletedAtUtc: nowUtc,
            watchEndsAtUtc: null,
            keepWatchingCount: 0,
            endOfWatchWindowOpen: false,
            endOfWatchMissedMark: false,
            pause: PauseState.None);

        return new StoreLoadResult(
            Store: fallbackStore,
            IsFreshStore: false,
            RecoveredFromPrevious: false,
            RulesCouldNotBeRead: true,
            MovedAsideCorruptPaths: movedAside);
    }

    private static bool TryReadValidPayload(string path, out StorePayloadDto? payload)
    {
        payload = null;
        try
        {
            string raw = File.ReadAllText(path, Encoding.UTF8);
            StoreEnvelopeDto? envelope = JsonSerializer.Deserialize<StoreEnvelopeDto>(raw, JsonOptions);
            if (envelope is null ||
                !string.Equals(envelope.Format, FormatName, StringComparison.Ordinal) ||
                envelope.Version != FormatVersion ||
                string.IsNullOrWhiteSpace(envelope.Sha256) ||
                string.IsNullOrWhiteSpace(envelope.Payload))
            {
                return false;
            }

            string actualSha = ComputeSha256Hex(envelope.Payload);
            if (!string.Equals(actualSha, envelope.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            payload = JsonSerializer.Deserialize<StorePayloadDto>(envelope.Payload, JsonOptions);
            return payload is not null;
        }
        catch
        {
            return false;
        }
    }

    private static RuleStore HydrateStore(
        StorePayloadDto dto,
        DateTimeOffset nowUtc,
        out IReadOnlyList<ProgramIdentity> needsReview,
        out bool hadInFlight,
        out IReadOnlyList<ProgramIdentity> inFlightPrograms)
    {
        var store = new RuleStore();

        GateMode mode = Enum.TryParse<GateMode>(dto.Mode, ignoreCase: true, out GateMode m) ? m : GateMode.Watch;
        GateMode modeBefore = Enum.TryParse<GateMode>(dto.ModeBeforeLockdown, ignoreCase: true, out GateMode mb) ? mb : GateMode.Watch;
        PauseKind pauseKind = Enum.TryParse<PauseKind>(dto.PauseKind, ignoreCase: true, out PauseKind pk) ? pk : PauseKind.None;
        var pause = new PauseState(pauseKind, dto.PauseResumeAtUtc);

        store.LoadPersistedState(
            settings: dto.Settings ?? new GateSettings(),
            mode: mode,
            modeBeforeLockdown: modeBefore,
            isSetupComplete: dto.IsSetupComplete,
            setupCompletedAtUtc: dto.SetupCompletedAtUtc,
            watchEndsAtUtc: dto.WatchEndsAtUtc,
            keepWatchingCount: dto.KeepWatchingCount,
            endOfWatchWindowOpen: dto.EndOfWatchWindowOpen,
            endOfWatchMissedMark: dto.EndOfWatchMissedMark,
            pause: pause);

        if (dto.InstalledBeforeGate is not null)
        {
            foreach (ProgramIdentityDto idDto in dto.InstalledBeforeGate)
            {
                store.InstalledBeforeGate.Add(idDto.ToDomain());
            }
        }

        var sigInactiveSet = new HashSet<ProgramIdentity>(
            (dto.SignatureInactivePrograms ?? []).Select(p => p.ToDomain()));

        if (dto.ProgramLocations is not null)
        {
            foreach (ProgramLocationDto loc in dto.ProgramLocations)
            {
                ProgramIdentity pid = loc.Program.ToDomain();
                store.Programs.RestoreProgramLocations(pid, loc.Locations ?? [], sigInactiveSet.Contains(pid));
            }
        }

        if (dto.GateEvents is not null)
        {
            var events = dto.GateEvents.Select(ev => new RecordedGateEvent(
                Id: ev.Id,
                TimestampUtc: ev.TimestampUtc,
                Kind: Enum.Parse<GateEventKind>(ev.Kind, ignoreCase: true),
                Program: ev.Program.ToDomain(),
                Summary: ev.Summary));
            store.Programs.LoadEvents(events);
            store.Programs.PruneExpiredEvents(nowUtc);
        }

        // Load rules and immediately expire any timed rules whose time passed while Gate was off (§7.4)
        if (dto.Rules is not null)
        {
            var loadedRules = dto.Rules
                .Select(ImportExport.FromDto)
                .Where(r => r.Duration.Kind != RuleDurationKind.UntilQuit);
            store.Rules.LoadRules(loadedRules);
            store.ExpireTimedRules(nowUtc);
        }

        // Load TrustStore
        var trustedEntries = (dto.TrustedEntries ?? []).Select(te => new TrustedEntry(
            RuleId: te.RuleId,
            Program: te.Program.ToDomain(),
            QualifyingSwitches: new HashSet<TrustSwitch>(
                (te.Switches ?? []).Select(s => Enum.Parse<TrustSwitch>(s, ignoreCase: true))),
            IsSystemService: te.IsSystemService,
            DisabledByUser: te.DisabledByUser,
            UserEnabledException: te.UserEnabledException,
            CreatedAtUtc: te.CreatedAtUtc)).ToList();

        var marks = new HashSet<ProgramIdentity>(
            (dto.DoNotTrustMarks ?? []).Select(m => m.ToDomain()));

        store.Trust.RestoreSnapshot(new TrustStoreSnapshot(trustedEntries, marks));

        // Load Suggestions
        if (dto.Suggestions is not null)
        {
            var records = dto.Suggestions.Select(s => new SuggestionRecord(
                Id: s.Id,
                Key: new SuggestionKey(
                    Program: s.Program.ToDomain(),
                    Destination: DestinationPattern.Parse(s.Destination),
                    Port: s.Port),
                IsExcludedTool: s.IsExcludedTool,
                ConnectionCount: s.ConnectionCount,
                FirstSeenAtUtc: s.FirstSeenAtUtc,
                LastSeenAtUtc: s.LastSeenAtUtc,
                Dismissed: s.Dismissed,
                Accepted: s.Accepted)).ToList();
            store.Suggestions.RestoreSnapshot(new SuggestionBookSnapshot(records));
        }

        // Load list sources
        if (!string.IsNullOrWhiteSpace(dto.BlockListLocation))
        {
            TimeSpan interval = dto.BlockListRefreshMinutes is { } blockMin
                ? TimeSpan.FromMinutes(blockMin)
                : ListSourceConfig.DefaultRefreshInterval;
            store.BlockListSource.SetSource(new ListSourceConfig(dto.BlockListLocation, interval));
            if (dto.BlockListLastGoodText is not null && dto.BlockListLastLoadedUtc is { } loadedAt)
            {
                store.BlockListSource.RecordLoadSuccess(dto.BlockListLastGoodText, loadedAt);
            }
        }

        if (!string.IsNullOrWhiteSpace(dto.AllowListLocation))
        {
            TimeSpan interval = dto.AllowListRefreshMinutes is { } allowMin
                ? TimeSpan.FromMinutes(allowMin)
                : ListSourceConfig.DefaultRefreshInterval;
            store.AllowListSource.SetSource(new ListSourceConfig(dto.AllowListLocation, interval));
            if (dto.AllowListLastGoodText is not null && dto.AllowListLastLoadedUtc is { } loadedAt)
            {
                store.AllowListSource.RecordLoadSuccess(dto.AllowListLastGoodText, loadedAt);
            }
        }

        if (dto.JournalEntries is not null)
        {
            var entries = dto.JournalEntries.Select(j => new JournalEntry(
                Id: j.Id,
                TimestampUtc: j.TimestampUtc,
                Kind: Enum.Parse<ChangeKind>(j.Kind, ignoreCase: true),
                Summary: j.Summary,
                Items: Array.Empty<ChangeItem>(),
                IsUndoEntry: j.IsUndoEntry,
                IsUndone: j.IsUndone,
                ReversedEntryId: j.ReversedEntryId));
            store.Journal.LoadEntries(entries, dto.FreeLastChangeAlreadyUndone);
            store.Journal.PruneExpired(nowUtc);
        }

        needsReview = (dto.NeedsReviewPrograms ?? []).Select(p => p.ToDomain()).ToList();
        hadInFlight = dto.HadWaitingConnectionsInFlight;
        inFlightPrograms = (dto.InFlightWaitingPrograms ?? []).Select(p => p.ToDomain()).ToList();

        return store;
    }

    private static string ComputeSha256Hex(string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        byte[] hash = SHA256.HashData(bytes);
        return Convert.ToHexStringLower(hash);
    }

    private static void AtomicReplaceFile(string sourcePath, string destinationPath)
    {
        if (OperatingSystem.IsWindows())
        {
            if (!MoveFileExW(
                    sourcePath,
                    destinationPath,
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            {
                int err = Marshal.GetLastWin32Error();
                throw new IOException($"MoveFileExW failed moving '{sourcePath}' to '{destinationPath}' (Win32 error {err}).");
            }
        }
        else
        {
            File.Move(sourcePath, destinationPath, overwrite: true);
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileExW(
        string lpExistingFileName,
        string lpNewFileName,
        uint dwFlags);
}
