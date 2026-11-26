using System;
using System.Globalization;

namespace Ambysto.Gate.Core.Destination;

public readonly record struct IpRangeValue
{
    public IpAddressFamily Family { get; }
    public UInt128 Start { get; }
    public UInt128 End { get; }
    public string CanonicalText { get; }

    /// <summary>Width of the range as (End - Start), so a single IP has Width 0 and /0 has maximum Width.</summary>
    public UInt128 Width => End - Start;

    public IpRangeValue(IpAddressFamily family, UInt128 start, UInt128 end, string canonicalText)
    {
        if (start > end)
        {
            throw new ArgumentOutOfRangeException(nameof(start), "Range start must be less than or equal to end.");
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(canonicalText);
        Family = family;
        Start = start;
        End = end;
        CanonicalText = canonicalText;
    }

    public bool Contains(IpAddressValue ip) =>
        ip.Family == Family && ip.NumericValue >= Start && ip.NumericValue <= End;

    public static bool TryParse(string? text, out IpRangeValue range)
    {
        range = default;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string trimmed = text.Trim();

        // 1. CIDR form: <ip>/<prefix>
        int slashIdx = trimmed.IndexOf('/', StringComparison.Ordinal);
        if (slashIdx > 0)
        {
            string ipPart = trimmed[..slashIdx].Trim();
            string prefixPart = trimmed[(slashIdx + 1)..].Trim();
            if (!IpAddressValue.TryParse(ipPart, out IpAddressValue baseIp))
            {
                return false;
            }

            if (!int.TryParse(prefixPart, NumberStyles.None, CultureInfo.InvariantCulture, out int prefix))
            {
                return false;
            }

            int maxBits = baseIp.Family == IpAddressFamily.IPv4 ? 32 : 128;
            if (prefix < 0 || prefix > maxBits)
            {
                return false;
            }

            UInt128 maxVal = baseIp.Family == IpAddressFamily.IPv4
                ? 0xFFFF_FFFFu
                : UInt128.MaxValue;

            UInt128 mask;
            if (prefix == 0)
            {
                mask = UInt128.Zero;
            }
            else if (prefix == maxBits)
            {
                mask = maxVal;
            }
            else
            {
                int hostBits = maxBits - prefix;
                UInt128 hostMask = (UInt128.One << hostBits) - UInt128.One;
                mask = maxVal ^ hostMask;
            }

            UInt128 start = baseIp.NumericValue & mask;
            UInt128 end = start | (maxVal ^ mask);
            range = new IpRangeValue(baseIp.Family, start, end, $"{baseIp.CanonicalString}/{prefix}");
            return true;
        }

        // 2. "from-to" or "from–to" (hyphen or en-dash)
        int dashIdx = trimmed.IndexOf('–', StringComparison.Ordinal);
        int sepLen = 1;
        if (dashIdx < 0)
        {
            dashIdx = trimmed.IndexOf('-', StringComparison.Ordinal);
        }

        if (dashIdx > 0)
        {
            string left = trimmed[..dashIdx].Trim();
            string right = trimmed[(dashIdx + sepLen)..].Trim();
            if (!IpAddressValue.TryParse(left, out IpAddressValue startIp) ||
                !IpAddressValue.TryParse(right, out IpAddressValue endIp))
            {
                return false;
            }

            if (startIp.Family != endIp.Family || startIp.NumericValue > endIp.NumericValue)
            {
                return false;
            }

            range = new IpRangeValue(
                startIp.Family,
                startIp.NumericValue,
                endIp.NumericValue,
                $"{startIp.CanonicalString}-{endIp.CanonicalString}");
            return true;
        }

        return false;
    }

    public static IpRangeValue Parse(string text)
    {
        if (!TryParse(text, out IpRangeValue range))
        {
            throw new FormatException($"Invalid IP range: '{text}'.");
        }

        return range;
    }

    public override string ToString() => CanonicalText;
}
