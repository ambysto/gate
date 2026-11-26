using System;
using System.Collections.Generic;
using System.Linq;

namespace Ambysto.Gate.Core.Identity;

public enum GateEventKind
{
    TrustedEntryCreated,
    TimedRuleExpired,
    UntilQuitRuleEnded,
    SignatureBecameInvalid,
    SignatureRestored,
}

public sealed record RecordedGateEvent(
    Guid Id,
    DateTimeOffset TimestampUtc,
    GateEventKind Kind,
    ProgramIdentity Program,
    string Summary);

public sealed class ProgramRegistry
{
    public static readonly TimeSpan EventRetentionPeriod = TimeSpan.FromDays(90);

    private readonly Dictionary<ProgramIdentity, HashSet<string>> _locationsByProgram = new();
    private readonly Dictionary<string, ProgramIdentity> _signedProgramByPath = new(StringComparer.Ordinal);
    private readonly HashSet<ProgramIdentity> _signatureInactive = new();
    private readonly Dictionary<ProgramIdentity, string> _displayNames = new();
    private readonly Dictionary<ProgramIdentity, string> _signerLabels = new();
    private readonly List<RecordedGateEvent> _gateEvents = new();

    public IReadOnlySet<ProgramIdentity> SignatureInactivePrograms => _signatureInactive;
    public IReadOnlyList<RecordedGateEvent> GateEvents => _gateEvents;

    public IReadOnlyDictionary<ProgramIdentity, IReadOnlyList<string>> AllLocations =>
        _locationsByProgram.ToDictionary(
            kv => kv.Key,
            kv => (IReadOnlyList<string>)kv.Value.OrderBy(p => p, StringComparer.Ordinal).ToList());

    public IReadOnlyDictionary<ProgramIdentity, IReadOnlyList<string>> AllRememberedLocations => AllLocations;

    public ProgramRegistry Clone()
    {
        var copy = new ProgramRegistry();
        foreach (var kv in _locationsByProgram)
        {
            copy._locationsByProgram[kv.Key] = new HashSet<string>(kv.Value, StringComparer.Ordinal);
        }

        foreach (var kv in _signedProgramByPath)
        {
            copy._signedProgramByPath[kv.Key] = kv.Value;
        }

        foreach (var id in _signatureInactive)
        {
            copy._signatureInactive.Add(id);
        }

        foreach (var kv in _displayNames)
        {
            copy._displayNames[kv.Key] = kv.Value;
        }

        foreach (var kv in _signerLabels)
        {
            copy._signerLabels[kv.Key] = kv.Value;
        }

        copy._gateEvents.AddRange(_gateEvents);
        return copy;
    }

    public bool IsSignatureInactive(ProgramIdentity identity) =>
        _signatureInactive.Contains(identity);

    public IReadOnlyList<string> GetRememberedLocations(ProgramIdentity identity) =>
        _locationsByProgram.TryGetValue(identity, out HashSet<string>? paths)
            ? paths.OrderBy(p => p, StringComparer.Ordinal).ToList()
            : [];

    public string GetDisplayName(ProgramIdentity identity) =>
        _displayNames.TryGetValue(identity, out string? name) ? name : identity.PrimaryId;

    public string GetSignerLabel(ProgramIdentity identity) =>
        _signerLabels.TryGetValue(identity, out string? label) ? label : identity.Kind.ToString();

    public void SeedLocation(ProgramIdentity identity, string path, string? displayName = null, string? signerLabel = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        string norm = ProgramIdentity.NormalizePath(path);
        if (!_locationsByProgram.TryGetValue(identity, out HashSet<string>? set))
        {
            set = new HashSet<string>(StringComparer.Ordinal);
            _locationsByProgram[identity] = set;
        }

        set.Add(norm);
        if (identity.IsSignedIdentity)
        {
            _signedProgramByPath[norm] = identity;
        }

        if (!string.IsNullOrWhiteSpace(displayName))
        {
            _displayNames[identity] = displayName;
        }

        if (!string.IsNullOrWhiteSpace(signerLabel))
        {
            _signerLabels[identity] = signerLabel;
        }
    }

    public void RestoreProgramLocations(
        ProgramIdentity identity,
        IEnumerable<string> locations,
        bool signatureInactive)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(locations);

        foreach (string loc in locations)
        {
            SeedLocation(identity, loc);
        }

        MarkSignatureInactive(identity, signatureInactive);
    }

    public void MarkSignatureInactive(ProgramIdentity identity, bool inactive)
    {
        if (inactive)
        {
            _signatureInactive.Add(identity);
        }
        else
        {
            _signatureInactive.Remove(identity);
        }
    }

    /// <summary>
    /// SPEC §3 &amp; Ruling 1:
    /// - Remembers every location a program is seen at.
    /// - If a process launches with an invalid/broken/unsigned signature at a path remembered for signed program X,
    ///   all of X's rules and its trusted entry become signature-inactive across the whole program, and a GateEvent is emitted.
    /// - If signed program X is seen again with a valid signature at any location, X becomes active again automatically.
    /// </summary>
    public IReadOnlyList<RecordedGateEvent> ObserveProcess(ProcessSnapshot process, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(process);
        var events = new List<RecordedGateEvent>();
        string normPath = ProgramIdentity.NormalizePath(process.Path);

        bool notValidlySigned = !process.Signature.IsValid ||
                                process.Signature.Kind is SignatureKind.Invalid or SignatureKind.Unsigned or SignatureKind.AdHoc;
        if (notValidlySigned)
        {
            ProgramIdentity? affectedSigned = null;
            if (_signedProgramByPath.TryGetValue(normPath, out ProgramIdentity? byPath))
            {
                affectedSigned = byPath;
            }
            else if (!string.IsNullOrWhiteSpace(process.Signature.SigningId) &&
                     (!process.Signature.IsValid || process.Signature.Kind == SignatureKind.Invalid))
            {
                affectedSigned = !string.IsNullOrWhiteSpace(process.Signature.TeamId)
                    ? ProgramIdentity.Team(process.Signature.SigningId, process.Signature.TeamId)
                    : ProgramIdentity.SigningId(process.Signature.SigningId);
            }

            if (affectedSigned is not null && _signatureInactive.Add(affectedSigned))
            {
                var ev = new RecordedGateEvent(
                    Guid.NewGuid(),
                    now,
                    GateEventKind.SignatureBecameInvalid,
                    affectedSigned,
                    $"Signature problem detected for {affectedSigned.PrimaryId} at {normPath}; earlier rules marked inactive.");
                events.Add(ev);
                _gateEvents.Add(ev);
            }

            // The broken/unsigned process itself is treated as a path-identified program
            SeedLocation(process.Identity, normPath, process.ExecutableName, "Signature problem");
            return events;
        }

        if (process.Identity.IsSignedIdentity)
        {
            if (_signatureInactive.Remove(process.Identity))
            {
                var ev = new RecordedGateEvent(
                    Guid.NewGuid(),
                    now,
                    GateEventKind.SignatureRestored,
                    process.Identity,
                    $"Valid signature restored for {process.Identity.PrimaryId} at {normPath}; rules active again.");
                events.Add(ev);
                _gateEvents.Add(ev);
            }
        }

        string signerLabel = process.Signature.Kind switch
        {
            SignatureKind.SystemPlatform => "Apple / Microsoft Platform",
            SignatureKind.AppStore => "App Store",
            SignatureKind.TeamSigned => process.Signature.TeamName ?? process.Signature.TeamId ?? "Identified developer",
            SignatureKind.AdHoc => "Ad-hoc",
            _ => "Unsigned",
        };
        SeedLocation(process.Identity, normPath, process.ExecutableName, signerLabel);
        return events;
    }

    public RecordedGateEvent RecordTrustedEntryCreated(ProgramIdentity program, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        var ev = new RecordedGateEvent(
            Guid.NewGuid(),
            nowUtc,
            GateEventKind.TrustedEntryCreated,
            program,
            $"Created built-in trusted entry for {program}");
        _gateEvents.Add(ev);
        return ev;
    }

    public RecordedGateEvent RecordTimedRuleExpired(ProgramIdentity program, string destination, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        var ev = new RecordedGateEvent(
            Guid.NewGuid(),
            nowUtc,
            GateEventKind.TimedRuleExpired,
            program,
            $"Timed rule for {program} ({destination}) expired");
        _gateEvents.Add(ev);
        return ev;
    }

    public RecordedGateEvent RecordUntilQuitRuleEnded(ProgramIdentity program, int processId, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        var ev = new RecordedGateEvent(
            Guid.NewGuid(),
            nowUtc,
            GateEventKind.UntilQuitRuleEnded,
            program,
            $"Until-quit rule for {program} (PID {processId}) ended");
        _gateEvents.Add(ev);
        return ev;
    }

    public void LoadEvents(IEnumerable<RecordedGateEvent> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        _gateEvents.Clear();
        _gateEvents.AddRange(events);
    }

    public void PruneExpiredEvents(DateTimeOffset nowUtc)
    {
        DateTimeOffset cutoff = nowUtc - EventRetentionPeriod;
        _gateEvents.RemoveAll(e => e.TimestampUtc < cutoff);
    }

    public void RemoveProgram(ProgramIdentity identity)
    {
        if (_locationsByProgram.TryGetValue(identity, out HashSet<string>? paths))
        {
            foreach (string p in paths)
            {
                if (_signedProgramByPath.TryGetValue(p, out ProgramIdentity? mapped) && mapped == identity)
                {
                    _signedProgramByPath.Remove(p);
                }
            }

            _locationsByProgram.Remove(identity);
        }

        _signatureInactive.Remove(identity);
        _displayNames.Remove(identity);
        _signerLabels.Remove(identity);
    }
}
