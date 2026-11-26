using System;

namespace Ambysto.Gate.Core.Destination;

public readonly record struct HostNameValue : IComparable<HostNameValue>
{
    public string Normalized { get; }
    public int LabelCount { get; }

    public HostNameValue(string normalized, int labelCount)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(normalized);
        Normalized = normalized;
        LabelCount = labelCount;
    }

    public static bool TryParse(string? text, out HostNameValue host)
    {
        host = default;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string s = text.Trim().ToLowerInvariant();
        if (s.EndsWith('.'))
        {
            s = s[..^1];
        }

        if (s.Length == 0 || s.Length > 253)
        {
            return false;
        }

        // Must not be an IP address literal
        if (IpAddressValue.TryParse(s, out _))
        {
            return false;
        }

        string[] labels = s.Split('.');
        bool hasNonNumericChar = false;
        foreach (string label in labels)
        {
            if (label.Length == 0 || label.Length > 63)
            {
                return false;
            }

            if (label[0] == '-' || label[^1] == '-')
            {
                return false;
            }

            foreach (char c in label)
            {
                bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
                if (!ok)
                {
                    return false;
                }

                if (c < '0' || c > '9')
                {
                    hasNonNumericChar = true;
                }
            }
        }

        if (!hasNonNumericChar)
        {
            return false;
        }

        host = new HostNameValue(s, labels.Length);
        return true;
    }

    public static HostNameValue Parse(string text)
    {
        if (!TryParse(text, out HostNameValue host))
        {
            throw new FormatException($"Invalid host name: '{text}'.");
        }

        return host;
    }

    public int CompareTo(HostNameValue other) =>
        string.CompareOrdinal(Normalized, other.Normalized);

    public override string ToString() => Normalized;
}
