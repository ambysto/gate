using System;
using System.Collections.Concurrent;
using System.Net;
using Ambysto.Gate.Core.Destination;

namespace Ambysto.Gate.Core.Filter;

/// <summary>
/// SPEC §2 &amp; §6: Display-only reverse DNS look-up using the system's own resolver.
/// Results are used only as display labels, never for matching rules or lists.
/// </summary>
public interface IReverseResolver
{
    string? TryResolveReverseName(IpAddressValue ip);
}

public sealed class NullReverseResolver : IReverseResolver
{
    public static NullReverseResolver Instance { get; } = new();

    public string? TryResolveReverseName(IpAddressValue ip) => null;
}

public sealed class DnsReverseResolver : IReverseResolver
{
    private readonly ConcurrentDictionary<string, string?> _cache = new(StringComparer.Ordinal);

    public string? TryResolveReverseName(IpAddressValue ip)
    {
        ArgumentNullException.ThrowIfNull(ip);
        return _cache.GetOrAdd(ip.CanonicalString, static ipStr =>
        {
            try
            {
                if (!IPAddress.TryParse(ipStr, out IPAddress? addr))
                {
                    return null;
                }

                IPHostEntry entry = Dns.GetHostEntry(addr);
                if (!string.IsNullOrWhiteSpace(entry.HostName) &&
                    !string.Equals(entry.HostName, ipStr, StringComparison.OrdinalIgnoreCase) &&
                    HostNameValue.TryParse(entry.HostName, out HostNameValue host))
                {
                    return host.Normalized;
                }
            }
            catch
            {
                // Reverse DNS look-up is best-effort display metadata only
            }

            return null;
        });
    }
}
