using System;
using System.Collections.Generic;
using System.IO;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Store;

namespace Ambysto.Gate.Core.Filter;

/// <summary>
/// Thread-safe service owning <see cref="FilterEngine"/>, <see cref="StoreFile"/>,
/// <see cref="ActivityStore"/>, and owner account authorization.
/// </summary>
public sealed class FilterService
{
    private readonly object _sync = new();

    public FilterEngine Engine { get; }
    public StoreFile? Persistence { get; }
    public OwnerAccount? Owner { get; private set; }
    public StoreLoadResult? LastLoadResult { get; }

    public FilterService(
        FilterEngine engine,
        StoreFile? persistence = null,
        OwnerAccount? owner = null,
        StoreLoadResult? loadResult = null)
    {
        Engine = engine ?? throw new ArgumentNullException(nameof(engine));
        Persistence = persistence;
        Owner = owner;
        LastLoadResult = loadResult;
    }

    public static FilterService CreateFromDisk(
        string dataDirectory,
        DateTimeOffset nowUtc,
        OwnerAccount? owner = null,
        IReverseResolver? reverseResolver = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        Directory.CreateDirectory(dataDirectory);

        string storePath = Path.Combine(dataDirectory, "gate-store.json");
        var storeFile = new StoreFile(storePath);
        StoreLoadResult loadResult = storeFile.Load(
            nowUtc,
            out IReadOnlyList<ProgramIdentity> needsReview,
            out bool hadInFlight,
            out IReadOnlyList<ProgramIdentity> inFlightPrograms);

        var engine = new FilterEngine(
            loadResult.Store,
            reverseResolver: reverseResolver);

        engine.RestoreCrashInFlightNeedsReview(needsReview);
        if (hadInFlight)
        {
            // SPEC §15 line 230: If waiting connections were allowed because the Gate app crashed,
            // those programs are marked "needs review" when it relaunches.
            engine.RestoreCrashInFlightNeedsReview(inFlightPrograms);
        }

        return new FilterService(engine, storeFile, owner, loadResult);
    }

    public void SetOwnerIfUnset(OwnerAccount owner)
    {
        ArgumentNullException.ThrowIfNull(owner);
        lock (_sync)
        {
            Owner ??= owner;
        }
    }

    public DecisionResult HandleNewConnection(
        ConnectionAttempt connection,
        DateTimeOffset nowUtc,
        long initialBytesIn = 0,
        long initialBytesOut = 0)
    {
        lock (_sync)
        {
            return Engine.HandleNewConnection(connection, nowUtc, initialBytesIn, initialBytesOut);
        }
    }

    public IReadOnlyList<ResolvedWaitingConnection> AnswerPrompt(
        ProgramIdentity program,
        PromptAnswer answer,
        DateTimeOffset nowUtc)
    {
        lock (_sync)
        {
            IReadOnlyList<ResolvedWaitingConnection> res = Engine.AnswerPrompt(program, answer, nowUtc);
            SaveToDiskLocked(nowUtc);
            return res;
        }
    }

    public bool ConnectionGaveUp(Guid connectionId, DateTimeOffset nowUtc)
    {
        lock (_sync)
        {
            return Engine.ConnectionGaveUp(connectionId, nowUtc);
        }
    }

    public IReadOnlyList<ResolvedWaitingConnection> Tick(DateTimeOffset nowUtc)
    {
        lock (_sync)
        {
            return Engine.Tick(nowUtc);
        }
    }

    public PromptBoard GetPromptBoard(DateTimeOffset nowUtc)
    {
        lock (_sync)
        {
            return Engine.GetPromptBoard(nowUtc);
        }
    }

    public void SaveToDisk(DateTimeOffset nowUtc)
    {
        lock (_sync)
        {
            SaveToDiskLocked(nowUtc);
        }
    }

    private void SaveToDiskLocked(DateTimeOffset nowUtc)
    {
        if (Persistence is null)
        {
            return;
        }

        IReadOnlySet<ProgramIdentity> inFlight = Engine.OpenPromptPrograms;
        Persistence.Save(
            Engine.Store,
            nowUtc,
            needsReviewPrograms: Engine.NeedsReviewPrograms,
            hadWaitingConnectionsInFlight: inFlight.Count > 0,
            inFlightWaitingPrograms: inFlight);
    }
}
