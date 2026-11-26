using System;
using System.Collections.Generic;
using Ambysto.Gate.Core.Identity;

namespace Ambysto.Gate.Core.Filter;

public sealed record LastHourStats(
    int ConnectionCount,
    long BytesUsed);

/// <summary>
/// SPEC §6: Tracks rolling 1-hour connection count and byte tally per program
/// for connection prompts ("N connections in the last hour" and "data used in the last hour").
/// </summary>
public sealed class RecentActivity
{
    public static readonly TimeSpan Window = TimeSpan.FromHours(1);

    private sealed record Sample(DateTimeOffset TimestampUtc, long Bytes);

    private readonly Dictionary<ProgramIdentity, List<Sample>> _byProgram = new();

    public void Record(ProgramIdentity program, long bytes, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        if (bytes < 0)
        {
            bytes = 0;
        }

        Prune(nowUtc);

        if (!_byProgram.TryGetValue(program, out List<Sample>? list))
        {
            list = new List<Sample>();
            _byProgram[program] = list;
        }

        list.Add(new Sample(nowUtc, bytes));
    }

    public void AddBytes(ProgramIdentity program, long additionalBytes, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        if (additionalBytes <= 0)
        {
            return;
        }

        Prune(nowUtc);

        if (!_byProgram.TryGetValue(program, out List<Sample>? list) || list.Count == 0)
        {
            list = new List<Sample> { new(nowUtc, additionalBytes) };
            _byProgram[program] = list;
            return;
        }

        Sample last = list[^1];
        list[^1] = last with { Bytes = last.Bytes + additionalBytes };
    }

    public LastHourStats GetLastHourStats(ProgramIdentity program, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(program);
        Prune(nowUtc);

        if (!_byProgram.TryGetValue(program, out List<Sample>? list) || list.Count == 0)
        {
            return new LastHourStats(0, 0);
        }

        long totalBytes = 0;
        for (int i = 0; i < list.Count; i++)
        {
            totalBytes += list[i].Bytes;
        }

        return new LastHourStats(list.Count, totalBytes);
    }

    public void Prune(DateTimeOffset nowUtc)
    {
        DateTimeOffset cutoff = nowUtc - Window;
        var empty = new List<ProgramIdentity>();

        foreach ((ProgramIdentity prog, List<Sample> list) in _byProgram)
        {
            list.RemoveAll(s => s.TimestampUtc < cutoff);
            if (list.Count == 0)
            {
                empty.Add(prog);
            }
        }

        foreach (ProgramIdentity prog in empty)
        {
            _byProgram.Remove(prog);
        }
    }
}
