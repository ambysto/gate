using System;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Ambysto.Gate.Core.Destination;

public enum IpAddressFamily
{
    IPv4,
    IPv6,
}

public readonly record struct IpAddressValue : IComparable<IpAddressValue>
{
    public IpAddressFamily Family { get; }
    public UInt128 NumericValue { get; }
    public string CanonicalString { get; }

    public IpAddressValue(IpAddressFamily family, UInt128 numericValue, string canonicalString)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(canonicalString);
        Family = family;
        NumericValue = numericValue;
        CanonicalString = canonicalString;
    }

    public bool IsLoopback => Family switch
    {
        // SPEC §5 step 5 & Ruling 4: 127.0.0.0/8 for IPv4, ::1 for IPv6
        IpAddressFamily.IPv4 => ((uint)NumericValue & 0xFF000000u) == 0x7F000000u,
        IpAddressFamily.IPv6 => NumericValue == UInt128.One,
        _ => false,
    };

    public bool IsPrivateOrLocal
    {
        get
        {
            if (IsLoopback)
            {
                return true;
            }

            if (Family == IpAddressFamily.IPv4)
            {
                uint v = (uint)NumericValue;
                if (v == 0u || v == 0xFFFFFFFFu)
                {
                    return true;
                }

                // 10.0.0.0/8
                if ((v & 0xFF000000u) == 0x0A000000u)
                {
                    return true;
                }

                // 172.16.0.0/12
                if ((v & 0xFFF00000u) == 0xAC100000u)
                {
                    return true;
                }

                // 192.168.0.0/16
                if ((v & 0xFFFF0000u) == 0xC0A80000u)
                {
                    return true;
                }

                // 169.254.0.0/16 (link-local)
                if ((v & 0xFFFF0000u) == 0xA9FE0000u)
                {
                    return true;
                }

                // 100.64.0.0/10 (CGNAT)
                if ((v & 0xFFC00000u) == 0x64400000u)
                {
                    return true;
                }

                return false;
            }
            else
            {
                if (NumericValue == UInt128.Zero)
                {
                    return true;
                }

                ulong high = (ulong)(NumericValue >> 64);
                // fc00::/7 Unique Local (fc00..fdff)
                if ((high & 0xFE00_0000_0000_0000UL) == 0xFC00_0000_0000_0000UL)
                {
                    return true;
                }

                // fe80::/10 Link-Local
                if ((high & 0xFFC0_0000_0000_0000UL) == 0xFE80_0000_0000_0000UL)
                {
                    return true;
                }

                // fec0::/10 Site-Local
                if ((high & 0xFFC0_0000_0000_0000UL) == 0xFEC0_0000_0000_0000UL)
                {
                    return true;
                }

                return false;
            }
        }
    }

    public static bool TryParse(string? text, out IpAddressValue value)
    {
        value = default;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string trimmed = text.Trim();
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length > 2)
        {
            trimmed = trimmed[1..^1];
        }

        int zoneIdx = trimmed.IndexOf('%', StringComparison.Ordinal);
        string parseTarget = zoneIdx > 0 ? trimmed[..zoneIdx] : trimmed;

        // Reject legacy shorthand IPv4 like "127.1" or "12345" if it contains only digits/dots without 3 dots
        if (!parseTarget.Contains(':', StringComparison.Ordinal))
        {
            string[] parts = parseTarget.Split('.');
            if (parts.Length != 4)
            {
                return false;
            }

            foreach (string part in parts)
            {
                if (part.Length == 0 || part.Length > 3)
                {
                    return false;
                }

                if (part.Length > 1 && part[0] == '0')
                {
                    return false;
                }

                if (!byte.TryParse(part, out _))
                {
                    return false;
                }
            }
        }

        if (!IPAddress.TryParse(parseTarget, out IPAddress? addr))
        {
            return false;
        }

        if (addr.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> bytes = stackalloc byte[4];
            if (!addr.TryWriteBytes(bytes, out _))
            {
                return false;
            }

            uint num = BinaryPrimitives.ReadUInt32BigEndian(bytes);
            value = new IpAddressValue(IpAddressFamily.IPv4, num, addr.ToString());
            return true;
        }

        if (addr.AddressFamily == AddressFamily.InterNetworkV6)
        {
            Span<byte> bytes = stackalloc byte[16];
            if (!addr.TryWriteBytes(bytes, out _))
            {
                return false;
            }

            ulong hi = BinaryPrimitives.ReadUInt64BigEndian(bytes[..8]);
            ulong lo = BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]);
            UInt128 num = ((UInt128)hi << 64) | lo;
            IPAddress clean = new(bytes);
            value = new IpAddressValue(IpAddressFamily.IPv6, num, clean.ToString().ToLowerInvariant());
            return true;
        }

        return false;
    }

    public static IpAddressValue Parse(string text)
    {
        if (!TryParse(text, out IpAddressValue value))
        {
            throw new FormatException($"Invalid IP address: '{text}'.");
        }

        return value;
    }

    public int CompareTo(IpAddressValue other)
    {
        int fam = Family.CompareTo(other.Family);
        return fam != 0 ? fam : NumericValue.CompareTo(other.NumericValue);
    }

    public override string ToString() => CanonicalString;
}
