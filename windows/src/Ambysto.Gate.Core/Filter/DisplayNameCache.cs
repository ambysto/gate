using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.Destination;

namespace Ambysto.Gate.Core.Filter;

public sealed record CachedDisplayName(
    string Name,
    DateTimeOffset LastSeenAtUtc);

/// <summary>
/// SPEC §2 &amp; §6: Display-only cache mapping IP addresses to names provided with earlier connections.
/// Kept for 24 hours, capped at 10,000 IP entries. NEVER used to match rules or lists.
/// </summary>
public sealed class DisplayNameCache
{
    public static readonly TimeSpan RetentionPeriod = TimeSpan.FromHours(24);
    public const int DefaultMaxIpEntries = 10_000;

    private readonly int _maxIpEntries;
    private readonly Dictionary<IpAddressValue, List<CachedDisplayName>> _byIp = new();

    public DisplayNameCache(int maxIpEntries = DefaultMaxIpEntries)
    {
        if (maxIpEntries < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxIpEntries));
        }

        _maxIpEntries = maxIpEntries;
    }

    public int Count => _byIp.Count;

    public void RecordObservedName(IpAddressValue ip, string? providedName, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(ip);
        if (string.IsNullOrWhiteSpace(providedName))
        {
            return;
        }

        if (!HostNameValue.TryParse(providedName, out HostNameValue normalizedHost))
        {
            return;
        }

        PruneExpired(nowUtc);

        if (!_byIp.TryGetValue(ip, out List<CachedDisplayName>? list))
        {
            if (_byIp.Count >= _maxIpEntries)
            {
                EvictOldestIp();
            }

            list = new List<CachedDisplayName>();
            _byIp[ip] = list;
        }

        list.RemoveAll(x => string.Equals(x.Name, normalizedHost.Normalized, StringComparison.OrdinalIgnoreCase));
        list.Insert(0, new CachedDisplayName(normalizedHost.Normalized, nowUtc));
    }

    public string? GetMostRecentName(IpAddressValue ip, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(ip);
        PruneExpired(nowUtc);

        if (_byIp.TryGetValue(ip, out List<CachedDisplayName>? list) && list.Count > 0)
        {
            return list[0].Name;
        }

        return null;
    }

    public IReadOnlyList<string> GetAllKnownNames(IpAddressValue ip, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(ip);
        PruneExpired(nowUtc);

        if (_byIp.TryGetValue(ip, out List<CachedDisplayName>? list) && list.Count > 0)
        {
            return list.Select(x => x.Name).ToList();
        }

        return Array.Empty<string>();
    }

    public void PruneExpired(DateTimeOffset nowUtc)
    {
        DateTimeOffset cutoff = nowUtc - RetentionPeriod;
        var emptyIps = new List<IpAddressValue>();

        foreach ((IpAddressValue ip, List<CachedDisplayName> list) in _byIp)
        {
            list.RemoveAll(x => x.LastSeenAtUtc < cutoff);
            if (list.Count == 0)
            {
                emptyIps.Add(ip);
            }
        }

        foreach (IpAddressValue ip in emptyIps)
        {
            _byIp.Remove(ip);
        }
    }

    private void EvictOldestIp()
    {
        IpAddressValue? oldestIp = null;
        DateTimeOffset oldestTime = DateTimeOffset.MaxValue;

        foreach ((IpAddressValue ip, List<CachedDisplayName> list) in _byIp)
        {
            DateTimeOffset mostRecentForIp = list.Count > 0 ? list[0].LastSeenAtUtc : DateTimeOffset.MinValue;
            if (mostRecentForIp < oldestTime)
            {
                oldestTime = mostRecentForIp;
                oldestIp = ip;
            }
        }

        if (oldestIp is not null)
        {
            _byIp.Remove(oldestIp.Value);
        }
    }
}
