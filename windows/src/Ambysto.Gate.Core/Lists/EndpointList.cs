using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Ambysto.Gate.Core.Destination;

namespace Ambysto.Gate.Core.Lists;

public sealed record EndpointListEntry(
    DestinationPattern Pattern,
    ushort? Port = null);

/// <summary>
/// SPEC §9: Plain-text endpoint list parser and matcher.
/// Name entries match the connection's provided name only; IP entries match destination IP (and optional port).
/// </summary>
public sealed class EndpointList
{
    public static EndpointList Empty { get; } = new(Array.Empty<EndpointListEntry>(), 0);

    public IReadOnlyList<EndpointListEntry> Entries { get; }
    public int SkippedInvalidLineCount { get; }

    public EndpointList(IReadOnlyList<EndpointListEntry> entries, int skippedInvalidLineCount)
    {
        Entries = entries ?? throw new ArgumentNullException(nameof(entries));
        SkippedInvalidLineCount = skippedInvalidLineCount;
    }

    public static EndpointList Parse(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return Empty;
        }

        var entries = new List<EndpointListEntry>();
        int skipped = 0;

        string[] lines = text.Replace("\r\n", "\n", StringComparison.Ordinal)
                             .Replace('\r', '\n')
                             .Split('\n');

        foreach (string rawLine in lines)
        {
            string line = StripComment(rawLine).Trim();
            if (line.Length == 0)
            {
                continue;
            }

            if (TryParseLine(line, out EndpointListEntry? entry))
            {
                entries.Add(entry!);
            }
            else
            {
                skipped++;
            }
        }

        return new EndpointList(entries, skipped);
    }

    public bool Matches(string? providedName, IpAddressValue? ip, ushort port)
    {
        for (int i = 0; i < Entries.Count; i++)
        {
            EndpointListEntry entry = Entries[i];
            if (entry.Port is { } reqPort && reqPort != port)
            {
                continue;
            }

            if (entry.Pattern.Matches(providedName, ip))
            {
                return true;
            }
        }

        return false;
    }

    private static string StripComment(string raw)
    {
        int cut = raw.IndexOfAny(['#', ';']);
        return cut >= 0 ? raw[..cut] : raw;
    }

    private static bool TryParseLine(string line, out EndpointListEntry? entry)
    {
        entry = null;

        // 1. Hosts-file line: "0.0.0.0 <name>" or "127.0.0.1 <name>"
        if (StartsWithHostsPrefix(line, "0.0.0.0", out string? hostsRest) ||
            StartsWithHostsPrefix(line, "127.0.0.1", out hostsRest))
        {
            string candidateName = (hostsRest ?? string.Empty).Trim();
            if (!HostNameValue.TryParse(candidateName, out HostNameValue hostName))
            {
                return false;
            }

            entry = new EndpointListEntry(DestinationPattern.ExactName(hostName), null);
            return true;
        }

        // Reject lines with embedded whitespace (unsupported multi-column formats)
        if (line.Any(char.IsWhiteSpace))
        {
            return false;
        }

        // 2. Bracketed IPv6 with port: [2001:db8::1]:443
        if (line.StartsWith('['))
        {
            int closeBracket = line.IndexOf(']', StringComparison.Ordinal);
            if (closeBracket <= 1 || closeBracket + 2 > line.Length || line[closeBracket + 1] != ':')
            {
                return false;
            }

            string ipv6Part = line[1..closeBracket];
            string portPart = line[(closeBracket + 2)..];
            if (!IpAddressValue.TryParse(ipv6Part, out IpAddressValue v6) ||
                v6.Family != IpAddressFamily.IPv6 ||
                !TryParsePort(portPart, out ushort v6Port))
            {
                return false;
            }

            entry = new EndpointListEntry(DestinationPattern.SingleIp(v6), v6Port);
            return true;
        }

        // 3. CIDR range (only CIDR "/prefix" is listed in SPEC §9; dash ranges are not part of §9 list format)
        if (line.Contains('/', StringComparison.Ordinal))
        {
            if (IpRangeValue.TryParse(line, out IpRangeValue cidr))
            {
                entry = new EndpointListEntry(DestinationPattern.IpRange(cidr), null);
                return true;
            }

            return false;
        }

        // 4. Single IPv4 or IPv6 address (check before IPv4:port because IPv6 has colons)
        if (IpAddressValue.TryParse(line, out IpAddressValue singleIp))
        {
            entry = new EndpointListEntry(DestinationPattern.SingleIp(singleIp), null);
            return true;
        }

        // 5. IPv4 address:port (203.0.113.7:443)
        int colonIdx = line.IndexOf(':', StringComparison.Ordinal);
        if (colonIdx > 0 && line.IndexOf(':', colonIdx + 1) < 0)
        {
            string ipPart = line[..colonIdx];
            string portPart = line[(colonIdx + 1)..];
            if (IpAddressValue.TryParse(ipPart, out IpAddressValue v4) &&
                v4.Family == IpAddressFamily.IPv4 &&
                TryParsePort(portPart, out ushort v4Port))
            {
                entry = new EndpointListEntry(DestinationPattern.SingleIp(v4), v4Port);
                return true;
            }

            return false;
        }

        // 6. Domain with subdomains (*.ads.example.com)
        if (line.StartsWith("*.", StringComparison.Ordinal))
        {
            string suffix = line[2..];
            if (HostNameValue.TryParse(suffix, out HostNameValue domainHost))
            {
                entry = new EndpointListEntry(DestinationPattern.DomainWithSubdomains(domainHost), null);
                return true;
            }

            return false;
        }

        // 7. Exact hostname (ads.example.com)
        if (HostNameValue.TryParse(line, out HostNameValue exactHost))
        {
            entry = new EndpointListEntry(DestinationPattern.ExactName(exactHost), null);
            return true;
        }

        return false;
    }

    private static bool StartsWithHostsPrefix(string line, string prefix, out string? rest)
    {
        rest = null;
        if (!line.StartsWith(prefix, StringComparison.Ordinal) ||
            line.Length <= prefix.Length ||
            !char.IsWhiteSpace(line[prefix.Length]))
        {
            return false;
        }

        rest = line[prefix.Length..];
        return true;
    }

    private static bool TryParsePort(string text, out ushort port) =>
        ushort.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out port) && port >= 1;
}
