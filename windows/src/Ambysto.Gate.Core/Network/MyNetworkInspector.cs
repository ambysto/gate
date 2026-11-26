using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Filter;
using Microsoft.Win32;

namespace Ambysto.Gate.Core.Network;

public sealed record LocalInterfaceFacts(
    string Name,
    string KindLabel,
    bool IsVpn,
    IReadOnlyList<IpAddressValue> IPv4Addresses,
    IReadOnlyList<IpAddressValue> IPv6Addresses,
    IReadOnlyList<IpAddressValue> GatewayAddresses);

public sealed record DnsServerFact(
    IpAddressValue Address,
    string InterfaceName,
    bool IsFromVpn);

public sealed record SystemProxyFacts(
    bool IsEnabled,
    string? ProxyServer);

public sealed record LocalNetworkFacts(
    IReadOnlyList<LocalInterfaceFacts> Interfaces,
    IpAddressValue? PrimaryRouterAddress,
    IReadOnlyList<DnsServerFact> DnsServers,
    SystemProxyFacts SystemProxy)
{
    public bool IsVpnActive => Interfaces.Any(i => i.IsVpn);
    public bool IsVpnOrProxyActive => IsVpnActive || SystemProxy.IsEnabled;

    public string? VpnOrProxyNotice => IsVpnOrProxyActive
        ? "These are the addresses the services see (the VPN's or proxy's)."
        : null;
}

/// <summary>
/// SPEC §17: Reads local network facts (interfaces, local IPv4/IPv6 addresses, router address,
/// DNS servers in order with source interface/VPN, and system proxy status). Nothing leaves the machine.
/// </summary>
public static class MyNetworkInspector
{
    public static bool CanAccessMyNetwork(AuthorizationVerdict verdict) =>
        verdict == AuthorizationVerdict.OwnerFullAccess;

    public static LocalNetworkFacts InspectLocalNetwork()
    {
        var interfaces = new List<LocalInterfaceFacts>();
        var dnsServers = new List<DnsServerFact>();
        IpAddressValue? primaryRouter = null;

        try
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                // Filter out Windows WFP / QoS virtual filter sub-interfaces
                if (nic.Name.Contains("-WFP ", StringComparison.OrdinalIgnoreCase) ||
                    nic.Name.Contains("-QoS ", StringComparison.OrdinalIgnoreCase) ||
                    nic.Description.Contains("WFP ", StringComparison.OrdinalIgnoreCase) ||
                    nic.Description.Contains("QoS Packet Scheduler", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                IPInterfaceProperties props = nic.GetIPProperties();
                var v4List = new List<IpAddressValue>();
                var v6List = new List<IpAddressValue>();

                foreach (UnicastIPAddressInformation uni in props.UnicastAddresses)
                {
                    string addrText = uni.Address.ToString();
                    int zoneIdx = addrText.IndexOf('%');
                    if (zoneIdx > 0)
                    {
                        addrText = addrText[..zoneIdx];
                    }

                    if (!IpAddressValue.TryParse(addrText, out IpAddressValue parsed))
                    {
                        continue;
                    }

                    if (parsed.Family == IpAddressFamily.IPv4)
                    {
                        v4List.Add(parsed);
                    }
                    else
                    {
                        v6List.Add(parsed);
                    }
                }

                if (v4List.Count == 0 && v6List.Count == 0)
                {
                    continue;
                }

                var gateways = new List<IpAddressValue>();
                foreach (GatewayIPAddressInformation gw in props.GatewayAddresses)
                {
                    if (IpAddressValue.TryParse(gw.Address.ToString(), out IpAddressValue gwIp) &&
                        gwIp.NumericValue != 0)
                    {
                        gateways.Add(gwIp);
                        primaryRouter ??= gwIp;
                    }
                }

                bool isVpn = IsVpnInterface(nic);
                string kindLabel = ClassifyInterfaceKind(nic, isVpn);

                interfaces.Add(new LocalInterfaceFacts(
                    Name: nic.Name,
                    KindLabel: kindLabel,
                    IsVpn: isVpn,
                    IPv4Addresses: v4List,
                    IPv6Addresses: v6List,
                    GatewayAddresses: gateways));

                foreach (System.Net.IPAddress dns in props.DnsAddresses)
                {
                    string dnsText = dns.ToString();
                    int zoneIdx = dnsText.IndexOf('%');
                    if (zoneIdx > 0)
                    {
                        dnsText = dnsText[..zoneIdx];
                    }

                    if (IpAddressValue.TryParse(dnsText, out IpAddressValue dnsIp))
                    {
                        dnsServers.Add(new DnsServerFact(
                            Address: dnsIp,
                            InterfaceName: kindLabel,
                            IsFromVpn: isVpn));
                    }
                }
            }
        }
        catch
        {
            // Return best-effort local facts if OS network enumeration fails
        }

        SystemProxyFacts proxy = ReadSystemProxy();
        return new LocalNetworkFacts(
            Interfaces: interfaces,
            PrimaryRouterAddress: primaryRouter,
            DnsServers: dnsServers,
            SystemProxy: proxy);
    }

    private static bool IsVpnInterface(NetworkInterface nic) =>
        nic.NetworkInterfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel ||
        nic.Name.Contains("VPN", StringComparison.OrdinalIgnoreCase) ||
        nic.Description.Contains("VPN", StringComparison.OrdinalIgnoreCase) ||
        nic.Description.Contains("WireGuard", StringComparison.OrdinalIgnoreCase) ||
        nic.Description.Contains("Tailscale", StringComparison.OrdinalIgnoreCase) ||
        nic.Description.Contains("TAP-Windows", StringComparison.OrdinalIgnoreCase);

    private static string ClassifyInterfaceKind(NetworkInterface nic, bool isVpn)
    {
        if (isVpn)
        {
            return "VPN";
        }

        return nic.NetworkInterfaceType switch
        {
            NetworkInterfaceType.Wireless80211 => "Wi-Fi",
            NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.FastEthernetT => "Ethernet",
            _ => nic.Name,
        };
    }

    private static SystemProxyFacts ReadSystemProxy()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new SystemProxyFacts(false, null);
        }

        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                writable: false);
            if (key is null)
            {
                return new SystemProxyFacts(false, null);
            }

            int enabled = Convert.ToInt32(key.GetValue("ProxyEnable", 0));
            string? server = key.GetValue("ProxyServer") as string;
            return new SystemProxyFacts(
                IsEnabled: enabled != 0 && !string.IsNullOrWhiteSpace(server),
                ProxyServer: string.IsNullOrWhiteSpace(server) ? null : server.Trim());
        }
        catch
        {
            return new SystemProxyFacts(false, null);
        }
    }
}
