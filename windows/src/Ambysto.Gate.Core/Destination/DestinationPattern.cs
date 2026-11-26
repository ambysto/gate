using System;

namespace Ambysto.Gate.Core.Destination;

public enum DestinationPatternKind
{
    Any,
    ExactName,
    DomainWithSubdomains,
    SingleIp,
    IpRange,
}

public sealed record DestinationPattern
{
    public static DestinationPattern Any { get; } = new(DestinationPatternKind.Any, null, null, null);

    public DestinationPatternKind Kind { get; }
    public HostNameValue? Host { get; }
    public IpAddressValue? Ip { get; }
    public IpRangeValue? Range { get; }

    private DestinationPattern(
        DestinationPatternKind kind,
        HostNameValue? host,
        IpAddressValue? ip,
        IpRangeValue? range)
    {
        Kind = kind;
        Host = host;
        Ip = ip;
        Range = range;
    }

    public static DestinationPattern ExactName(HostNameValue host) =>
        new(DestinationPatternKind.ExactName, host, null, null);

    public static DestinationPattern ExactName(string host) =>
        ExactName(HostNameValue.Parse(host));

    public static DestinationPattern DomainWithSubdomains(HostNameValue domain) =>
        new(DestinationPatternKind.DomainWithSubdomains, domain, null, null);

    public static DestinationPattern DomainWithSubdomains(string domain) =>
        DomainWithSubdomains(HostNameValue.Parse(domain.StartsWith("*.", StringComparison.Ordinal) ? domain[2..] : domain));

    public static DestinationPattern SingleIp(IpAddressValue ip) =>
        new(DestinationPatternKind.SingleIp, null, ip, null);

    public static DestinationPattern SingleIp(string ip) =>
        SingleIp(IpAddressValue.Parse(ip));

    public static DestinationPattern IpRange(IpRangeValue range) =>
        new(DestinationPatternKind.IpRange, null, null, range);

    public static DestinationPattern IpRange(string range) =>
        IpRange(IpRangeValue.Parse(range));

    public static bool TryParse(string? text, out DestinationPattern pattern)
    {
        pattern = Any;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string trimmed = text.Trim();
        if (string.Equals(trimmed, "*", StringComparison.Ordinal) ||
            string.Equals(trimmed, "any", StringComparison.OrdinalIgnoreCase))
        {
            pattern = Any;
            return true;
        }

        if (trimmed.StartsWith("*.", StringComparison.Ordinal))
        {
            if (HostNameValue.TryParse(trimmed[2..], out HostNameValue dom))
            {
                pattern = DomainWithSubdomains(dom);
                return true;
            }

            return false;
        }

        if (IpRangeValue.TryParse(trimmed, out IpRangeValue range))
        {
            pattern = IpRange(range);
            return true;
        }

        if (IpAddressValue.TryParse(trimmed, out IpAddressValue ip))
        {
            pattern = SingleIp(ip);
            return true;
        }

        if (HostNameValue.TryParse(trimmed, out HostNameValue exact))
        {
            pattern = ExactName(exact);
            return true;
        }

        return false;
    }

    public static DestinationPattern Parse(string text)
    {
        if (!TryParse(text, out DestinationPattern pattern))
        {
            throw new FormatException($"Invalid destination pattern: '{text}'.");
        }

        return pattern;
    }

    /// <summary>
    /// SPEC §2 &amp; §15: Matches only against the name provided with the connection or its IP address.
    /// Never matches against a display-cache or reverse-DNS name.
    /// </summary>
    public bool Matches(string? providedName, IpAddressValue? ip)
    {
        switch (Kind)
        {
            case DestinationPatternKind.Any:
                return true;

            case DestinationPatternKind.ExactName:
            {
                if (Host is not { } target || string.IsNullOrWhiteSpace(providedName))
                {
                    return false;
                }

                return HostNameValue.TryParse(providedName, out HostNameValue candidate) &&
                       string.Equals(candidate.Normalized, target.Normalized, StringComparison.Ordinal);
            }

            case DestinationPatternKind.DomainWithSubdomains:
            {
                if (Host is not { } domain || string.IsNullOrWhiteSpace(providedName))
                {
                    return false;
                }

                if (!HostNameValue.TryParse(providedName, out HostNameValue candidate))
                {
                    return false;
                }

                // SPEC §9 & §15: "*.domain" also matches "domain" itself
                if (string.Equals(candidate.Normalized, domain.Normalized, StringComparison.Ordinal))
                {
                    return true;
                }

                return candidate.Normalized.Length > domain.Normalized.Length + 1 &&
                       candidate.Normalized.EndsWith("." + domain.Normalized, StringComparison.Ordinal);
            }

            case DestinationPatternKind.SingleIp:
                return Ip is { } targetIp && ip is { } connIp && targetIp == connIp;

            case DestinationPatternKind.IpRange:
                return Range is { } targetRange && ip is { } rangeIp && targetRange.Contains(rangeIp);

            default:
                return false;
        }
    }

    public string CanonicalString => ToString();

    public override string ToString() => Kind switch
    {
        DestinationPatternKind.Any => "any",
        DestinationPatternKind.ExactName => Host?.Normalized ?? "any",
        DestinationPatternKind.DomainWithSubdomains => $"*.{Host?.Normalized}",
        DestinationPatternKind.SingleIp => Ip?.CanonicalString ?? "any",
        DestinationPatternKind.IpRange => Range?.CanonicalText ?? "any",
        _ => "any",
    };
}
