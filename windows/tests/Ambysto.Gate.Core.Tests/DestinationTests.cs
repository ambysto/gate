using System;
using Ambysto.Gate.Core.Destination;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Ambysto.Gate.Core.Tests;

[TestClass]
public sealed class DestinationTests
{
    [TestMethod]
    public void IpAddressValue_ParsesIPv4AndIPv6AndRejectsInvalidInputs()
    {
        Assert.IsTrue(IpAddressValue.TryParse("93.184.216.34", out IpAddressValue v4));
        Assert.AreEqual(IpAddressFamily.IPv4, v4.Family);
        Assert.AreEqual("93.184.216.34", v4.CanonicalString);
        Assert.AreEqual((UInt128)0x5DB8D822u, v4.NumericValue);
        Assert.IsFalse(v4.IsLoopback);
        Assert.IsFalse(v4.IsPrivateOrLocal);

        Assert.IsTrue(IpAddressValue.TryParse("2001:0DB8:0000:0000:0000:0000:0000:0001", out IpAddressValue v6));
        Assert.AreEqual(IpAddressFamily.IPv6, v6.Family);
        Assert.AreEqual("2001:db8::1", v6.CanonicalString);
        Assert.IsFalse(v6.IsLoopback);

        // Bracketed IPv6 and zone index stripping
        IpAddressValue v6Zone = IpAddressValue.Parse("[FE80::1%14]");
        Assert.AreEqual(IpAddressFamily.IPv6, v6Zone.Family);
        Assert.AreEqual("fe80::1", v6Zone.CanonicalString);
        Assert.IsTrue(v6Zone.IsPrivateOrLocal);

        string?[] invalidInputs =
        [
            null,
            "",
            "   ",
            "256.0.0.1",
            "1.2.3",
            "1.2.3.4.5",
            "127.1",
            "01.02.03.04",
            "example.com",
            ":::1",
            "2001:db8::gggg",
            "192.168.1.-1",
        ];

        foreach (string? invalid in invalidInputs)
        {
            Assert.IsFalse(IpAddressValue.TryParse(invalid, out _), $"Expected '{invalid}' to be rejected.");
            if (invalid is not null)
            {
                Assert.ThrowsExactly<FormatException>(() => IpAddressValue.Parse(invalid));
            }
        }
    }

    [TestMethod]
    public void IpAddressValue_LoopbackDetection_CoversEntire127BlockAndIpv6LoopbackOnly()
    {
        Assert.IsTrue(IpAddressValue.Parse("127.0.0.1").IsLoopback);
        Assert.IsTrue(IpAddressValue.Parse("127.0.0.0").IsLoopback);
        Assert.IsTrue(IpAddressValue.Parse("127.255.255.254").IsLoopback);
        Assert.IsTrue(IpAddressValue.Parse("127.255.255.255").IsLoopback);
        Assert.IsTrue(IpAddressValue.Parse("::1").IsLoopback);

        Assert.IsFalse(IpAddressValue.Parse("126.255.255.255").IsLoopback);
        Assert.IsFalse(IpAddressValue.Parse("128.0.0.1").IsLoopback);
        Assert.IsFalse(IpAddressValue.Parse("::2").IsLoopback);
        Assert.IsFalse(IpAddressValue.Parse("::").IsLoopback);
        Assert.IsFalse(IpAddressValue.Parse("10.0.0.1").IsLoopback);
    }

    [TestMethod]
    public void IpAddressValue_PrivateAndLinkLocalDetection_ChecksExactBoundaries()
    {
        // Loopback is also local
        Assert.IsTrue(IpAddressValue.Parse("127.0.0.1").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("::1").IsPrivateOrLocal);

        // 10.0.0.0/8
        Assert.IsFalse(IpAddressValue.Parse("9.255.255.255").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("10.0.0.0").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("10.255.255.255").IsPrivateOrLocal);
        Assert.IsFalse(IpAddressValue.Parse("11.0.0.0").IsPrivateOrLocal);

        // 172.16.0.0/12 (172.16.0.0 - 172.31.255.255)
        Assert.IsFalse(IpAddressValue.Parse("172.15.255.255").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("172.16.0.1").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("172.31.255.254").IsPrivateOrLocal);
        Assert.IsFalse(IpAddressValue.Parse("172.32.0.0").IsPrivateOrLocal);

        // 192.168.0.0/16
        Assert.IsFalse(IpAddressValue.Parse("192.167.255.255").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("192.168.0.1").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("192.168.255.254").IsPrivateOrLocal);
        Assert.IsFalse(IpAddressValue.Parse("192.169.0.0").IsPrivateOrLocal);

        // 169.254.0.0/16 link-local
        Assert.IsFalse(IpAddressValue.Parse("169.253.255.255").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("169.254.0.1").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("169.254.255.254").IsPrivateOrLocal);
        Assert.IsFalse(IpAddressValue.Parse("169.255.0.0").IsPrivateOrLocal);

        // IPv6 Unique Local fc00::/7 (fc00:: .. fdff:ffff:...)
        Assert.IsFalse(IpAddressValue.Parse("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("fc00::1").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("fd12:3456:789a::1").IsPrivateOrLocal);
        Assert.IsFalse(IpAddressValue.Parse("fe00::1").IsPrivateOrLocal);

        // IPv6 Link-Local fe80::/10 (fe80:: .. febf:ffff:...)
        Assert.IsTrue(IpAddressValue.Parse("fe80::1").IsPrivateOrLocal);
        Assert.IsTrue(IpAddressValue.Parse("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff").IsPrivateOrLocal);
        Assert.IsFalse(IpAddressValue.Parse("2001:4860:4860::8888").IsPrivateOrLocal);
        Assert.IsFalse(IpAddressValue.Parse("2606:4700:4700::1111").IsPrivateOrLocal);
    }

    [TestMethod]
    public void IpRangeValue_ParsesCidrAndDashRanges_ComputesWidthAndContainsAndRejectsInvalid()
    {
        // IPv4 /0, /24, /32
        IpRangeValue v4All = IpRangeValue.Parse("0.0.0.0/0");
        Assert.AreEqual(IpAddressFamily.IPv4, v4All.Family);
        Assert.AreEqual((UInt128)0xFFFF_FFFFu, v4All.Width);
        Assert.IsTrue(v4All.Contains(IpAddressValue.Parse("0.0.0.0")));
        Assert.IsTrue(v4All.Contains(IpAddressValue.Parse("255.255.255.255")));
        Assert.IsFalse(v4All.Contains(IpAddressValue.Parse("::1")));

        IpRangeValue v4Sub = IpRangeValue.Parse("10.0.5.99/24");
        Assert.AreEqual((UInt128)255u, v4Sub.Width);
        Assert.IsFalse(v4Sub.Contains(IpAddressValue.Parse("10.0.4.255")));
        Assert.IsTrue(v4Sub.Contains(IpAddressValue.Parse("10.0.5.0")));
        Assert.IsTrue(v4Sub.Contains(IpAddressValue.Parse("10.0.5.255")));
        Assert.IsFalse(v4Sub.Contains(IpAddressValue.Parse("10.0.6.0")));

        IpRangeValue v4Single = IpRangeValue.Parse("10.0.5.42/32");
        Assert.AreEqual(UInt128.Zero, v4Single.Width);
        Assert.IsTrue(v4Single.Contains(IpAddressValue.Parse("10.0.5.42")));
        Assert.IsFalse(v4Single.Contains(IpAddressValue.Parse("10.0.5.43")));

        // IPv6 /0, /64, /128
        IpRangeValue v6All = IpRangeValue.Parse("::/0");
        Assert.AreEqual(IpAddressFamily.IPv6, v6All.Family);
        Assert.AreEqual(UInt128.MaxValue, v6All.Width);
        Assert.IsTrue(v6All.Contains(IpAddressValue.Parse("2001:db8::1")));

        IpRangeValue v664 = IpRangeValue.Parse("2001:db8:abcd:0012::99/64");
        Assert.AreEqual((UInt128)ulong.MaxValue, v664.Width);
        Assert.IsTrue(v664.Contains(IpAddressValue.Parse("2001:db8:abcd:12::1")));
        Assert.IsTrue(v664.Contains(IpAddressValue.Parse("2001:db8:abcd:12:ffff:ffff:ffff:ffff")));
        Assert.IsFalse(v664.Contains(IpAddressValue.Parse("2001:db8:abcd:13::1")));

        IpRangeValue v6128 = IpRangeValue.Parse("2001:db8::1/128");
        Assert.AreEqual(UInt128.Zero, v6128.Width);
        Assert.IsTrue(v6128.Contains(IpAddressValue.Parse("2001:db8::1")));
        Assert.IsFalse(v6128.Contains(IpAddressValue.Parse("2001:db8::2")));

        // Hyphen and en-dash ranges
        IpRangeValue hyphenRange = IpRangeValue.Parse("192.168.1.10 - 192.168.1.20");
        IpRangeValue enDashRange = IpRangeValue.Parse("192.168.1.10–192.168.1.20");
        Assert.AreEqual((UInt128)10u, hyphenRange.Width);
        Assert.AreEqual(hyphenRange.Start, enDashRange.Start);
        Assert.AreEqual(hyphenRange.End, enDashRange.End);
        Assert.IsFalse(hyphenRange.Contains(IpAddressValue.Parse("192.168.1.9")));
        Assert.IsTrue(hyphenRange.Contains(IpAddressValue.Parse("192.168.1.10")));
        Assert.IsTrue(hyphenRange.Contains(IpAddressValue.Parse("192.168.1.15")));
        Assert.IsTrue(hyphenRange.Contains(IpAddressValue.Parse("192.168.1.20")));
        Assert.IsFalse(hyphenRange.Contains(IpAddressValue.Parse("192.168.1.21")));

        IpRangeValue v6EnDash = IpRangeValue.Parse("2001:db8::10–2001:db8::20");
        Assert.AreEqual((UInt128)0x10u, v6EnDash.Width);
        Assert.IsTrue(v6EnDash.Contains(IpAddressValue.Parse("2001:db8::18")));

        // Reversed range, cross-family range, and invalid prefix rejected
        Assert.IsFalse(IpRangeValue.TryParse("10.0.0.20-10.0.0.10", out _));
        Assert.IsFalse(IpRangeValue.TryParse("2001:db8::20–2001:db8::10", out _));
        Assert.IsFalse(IpRangeValue.TryParse("10.0.0.1-2001:db8::1", out _));
        Assert.IsFalse(IpRangeValue.TryParse("10.0.0.0/33", out _));
        Assert.IsFalse(IpRangeValue.TryParse("10.0.0.0/-1", out _));
        Assert.IsFalse(IpRangeValue.TryParse("2001:db8::/129", out _));
        Assert.ThrowsExactly<FormatException>(() => IpRangeValue.Parse("10.0.0.20-10.0.0.10"));
    }

    [TestMethod]
    public void HostNameValue_And_DestinationPattern_MatchingRulesAndBoundaries()
    {
        HostNameValue host = HostNameValue.Parse("  Api.Sub.Example.COM. ");
        Assert.AreEqual("api.sub.example.com", host.Normalized);
        Assert.AreEqual(4, host.LabelCount);

        // Reject IP literals and invalid hostnames
        Assert.IsFalse(HostNameValue.TryParse("127.0.0.1", out _));
        Assert.IsFalse(HostNameValue.TryParse("2001:db8::1", out _));
        Assert.IsFalse(HostNameValue.TryParse("-bad.example.com", out _));
        Assert.IsFalse(HostNameValue.TryParse("bad-.example.com", out _));
        Assert.IsFalse(HostNameValue.TryParse("a..b.example.com", out _));
        Assert.IsFalse(HostNameValue.TryParse("123.456", out _));

        // ExactName: case-insensitive, trailing-dot stripped, never matches subdomains or IP-only
        DestinationPattern exact = DestinationPattern.Parse("Example.COM.");
        Assert.AreEqual(DestinationPatternKind.ExactName, exact.Kind);
        Assert.IsTrue(exact.Matches("example.com", null));
        Assert.IsTrue(exact.Matches("EXAMPLE.COM.", IpAddressValue.Parse("93.184.216.34")));
        Assert.IsFalse(exact.Matches("sub.example.com", null));
        Assert.IsFalse(exact.Matches("notexample.com", null));
        Assert.IsFalse(exact.Matches(null, IpAddressValue.Parse("93.184.216.34")));

        // DomainWithSubdomains (*.domain): matches domain itself AND subdomains, never partial prefix or IP-only
        DestinationPattern wildcard = DestinationPattern.Parse("*.Example.COM.");
        Assert.AreEqual(DestinationPatternKind.DomainWithSubdomains, wildcard.Kind);
        Assert.IsTrue(wildcard.Matches("example.com", null));
        Assert.IsTrue(wildcard.Matches("EXAMPLE.COM.", null));
        Assert.IsTrue(wildcard.Matches("a.example.com", null));
        Assert.IsTrue(wildcard.Matches("a.b.c.Example.COM.", null));
        Assert.IsFalse(wildcard.Matches("notexample.com", null));
        Assert.IsFalse(wildcard.Matches("example.com.other.org", null));
        Assert.IsFalse(wildcard.Matches("other.com", null));
        Assert.IsFalse(wildcard.Matches(null, IpAddressValue.Parse("93.184.216.34")));

        // SingleIp & IpRange: match IP only, never match names when IP is null or different
        DestinationPattern singleIp = DestinationPattern.Parse("93.184.216.34");
        Assert.AreEqual(DestinationPatternKind.SingleIp, singleIp.Kind);
        Assert.IsTrue(singleIp.Matches(null, IpAddressValue.Parse("93.184.216.34")));
        Assert.IsTrue(singleIp.Matches("example.com", IpAddressValue.Parse("93.184.216.34")));
        Assert.IsFalse(singleIp.Matches("93.184.216.34", null));
        Assert.IsFalse(singleIp.Matches("example.com", IpAddressValue.Parse("93.184.216.35")));

        DestinationPattern rangePattern = DestinationPattern.Parse("10.0.0.0/24");
        Assert.AreEqual(DestinationPatternKind.IpRange, rangePattern.Kind);
        Assert.IsTrue(rangePattern.Matches(null, IpAddressValue.Parse("10.0.0.42")));
        Assert.IsFalse(rangePattern.Matches("example.com", null));
        Assert.IsFalse(rangePattern.Matches("example.com", IpAddressValue.Parse("10.0.1.42")));
    }
}
