using System;
using System.Collections.Generic;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Filter;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Store;

namespace Ambysto.Gate.Core.Simulation;

public sealed class FakeClock
{
    public DateTimeOffset UtcNow { get; private set; }

    public FakeClock(DateTimeOffset? initialUtc = null)
    {
        UtcNow = initialUtc ?? new DateTimeOffset(2026, 10, 25, 9, 0, 0, TimeSpan.Zero);
    }

    public DateTimeOffset Advance(TimeSpan delta)
    {
        UtcNow = UtcNow.Add(delta);
        return UtcNow;
    }

    public void Set(DateTimeOffset newUtcNow)
    {
        UtcNow = newUtcNow;
    }
}

/// <summary>
/// Deterministic in-memory flow simulator driving <see cref="FilterEngine"/>,
/// <see cref="RuleStore"/>, <see cref="DecisionEngine"/>, and <see cref="ActivityStore"/>
/// with a controllable <see cref="FakeClock"/>.
/// </summary>
public sealed class FlowSimulator
{
    public FakeClock Clock { get; }
    public RuleStore Store => Engine.Store;
    public FilterEngine Engine { get; }
    public ActivityStore Activity => Engine.Activity;
    public DisplayNameCache DisplayCache => Engine.DisplayCache;

    public FlowSimulator(
        FakeClock? clock = null,
        RuleStore? store = null,
        IReverseResolver? reverseResolver = null)
    {
        Clock = clock ?? new FakeClock();
        RuleStore effectiveStore = store ?? new RuleStore();
        Engine = new FilterEngine(effectiveStore, reverseResolver: reverseResolver);
    }

    public DecisionResult Connect(
        ProcessSnapshot process,
        string remoteIp,
        ushort remotePort = 443,
        RuleProtocol protocol = RuleProtocol.Tcp,
        string? providedName = null,
        ProcessSnapshot? owningService = null,
        long bytesIn = 0,
        long bytesOut = 0)
    {
        var attempt = new ConnectionAttempt(
            id: Guid.NewGuid(),
            process: process,
            remoteIp: IpAddressValue.Parse(remoteIp),
            remotePort: remotePort,
            protocol: protocol,
            providedName: providedName,
            owningService: owningService);

        return Engine.HandleNewConnection(attempt, Clock.UtcNow, bytesIn, bytesOut);
    }

    public DecisionResult Connect(
        ConnectionAttempt attempt,
        long bytesIn = 0,
        long bytesOut = 0) =>
        Engine.HandleNewConnection(attempt, Clock.UtcNow, bytesIn, bytesOut);

    public IReadOnlyList<ResolvedWaitingConnection> AdvanceTime(TimeSpan delta)
    {
        Clock.Advance(delta);
        return Engine.Tick(Clock.UtcNow);
    }

    public IReadOnlyList<ResolvedWaitingConnection> AnswerPrompt(
        ProgramIdentity program,
        PromptAnswer answer) =>
        Engine.AnswerPrompt(program, answer, Clock.UtcNow);

    public bool ConnectionGaveUp(Guid connectionId) =>
        Engine.ConnectionGaveUp(connectionId, Clock.UtcNow);

    public IReadOnlyList<Rule> ProcessQuit(int processId, long startTimeTicks) =>
        Store.NotifyProcessQuit(processId, startTimeTicks, Clock.UtcNow);
}
