using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Rules;

namespace Ambysto.Gate.Core.Filter;

public sealed record ObservedSocketEndpoint(
    RuleProtocol Protocol,
    IpAddressValue LocalIp,
    ushort LocalPort,
    IpAddressValue RemoteIp,
    ushort RemotePort,
    int ProcessId);

/// <summary>
/// Read-only user-mode observer of live outbound TCP connections via IP Helper API.
/// Choke-point: ONLY file in windows/src allowed to call GetExtendedTcpTable / GetExtendedUdpTable.
/// Zero firewall or WFP mutation APIs are used anywhere.
/// </summary>
public sealed class UserModeConnectionMonitor
{
    private const int AF_INET = 2;
    private const int TCP_TABLE_OWNER_PID_CONNECTIONS = 4;
    private const int UDP_TABLE_OWNER_PID = 1;

    private readonly HashSet<(RuleProtocol, ushort, IpAddressValue, ushort, int)> _activeConnections = new();
    private readonly Dictionary<int, ProcessSnapshot> _processCache = new();
    private readonly int _selfProcessId = Environment.ProcessId;

    public IReadOnlyList<ConnectionAttempt> PollNewOutboundConnections()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Array.Empty<ConnectionAttempt>();
        }

        List<ObservedSocketEndpoint> current = QueryActiveIpv4TcpConnections();
        var currentSet = new HashSet<(RuleProtocol, ushort, IpAddressValue, ushort, int)>();
        var newlyStarted = new List<ConnectionAttempt>();

        foreach (ObservedSocketEndpoint ep in current)
        {
            var key = (ep.Protocol, ep.LocalPort, ep.RemoteIp, ep.RemotePort, ep.ProcessId);
            currentSet.Add(key);

            if (_activeConnections.Add(key))
            {
                ProcessSnapshot proc = ResolveProcessSnapshot(ep.ProcessId);
                newlyStarted.Add(new ConnectionAttempt(
                    id: Guid.NewGuid(),
                    process: proc,
                    remoteIp: ep.RemoteIp,
                    remotePort: ep.RemotePort,
                    protocol: ep.Protocol));
            }
        }

        // Remove closed connections so a later connection reusing an ephemeral port is observed
        _activeConnections.IntersectWith(currentSet);
        return newlyStarted;
    }

    public static List<ObservedSocketEndpoint> QueryActiveIpv4TcpConnections()
    {
        var results = new List<ObservedSocketEndpoint>();
        if (!OperatingSystem.IsWindows())
        {
            return results;
        }

        int bufferSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        if (bufferSize <= 0)
        {
            return results;
        }

        IntPtr tablePtr = Marshal.AllocHGlobal(bufferSize);
        try
        {
            uint ret = GetExtendedTcpTable(tablePtr, ref bufferSize, true, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
            if (ret != 0)
            {
                return results;
            }

            int numEntries = Marshal.ReadInt32(tablePtr);
            IntPtr rowPtr = IntPtr.Add(tablePtr, 4);
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

            for (int i = 0; i < numEntries; i++)
            {
                MIB_TCPROW_OWNER_PID row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);

                ushort remotePort = ConvertNetworkPort(row.dwRemotePort);
                if (remotePort == 0 || row.dwRemoteAddr == 0)
                {
                    continue;
                }

                ushort localPort = ConvertNetworkPort(row.dwLocalPort);
                var localIp = new IpAddressValue(IpAddressFamily.IPv4, ConvertNetworkIpv4(row.dwLocalAddr), new IPAddress(row.dwLocalAddr).ToString());
                var remoteIp = new IpAddressValue(IpAddressFamily.IPv4, ConvertNetworkIpv4(row.dwRemoteAddr), new IPAddress(row.dwRemoteAddr).ToString());

                results.Add(new ObservedSocketEndpoint(
                    Protocol: RuleProtocol.Tcp,
                    LocalIp: localIp,
                    LocalPort: localPort,
                    RemoteIp: remoteIp,
                    RemotePort: remotePort,
                    ProcessId: (int)row.dwOwningPid));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(tablePtr);
        }

        return results;
    }

    public static int QueryActiveIpv4UdpEndpointCount()
    {
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }

        int bufferSize = 0;
        _ = GetExtendedUdpTable(IntPtr.Zero, ref bufferSize, true, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (bufferSize <= 0)
        {
            return 0;
        }

        IntPtr tablePtr = Marshal.AllocHGlobal(bufferSize);
        try
        {
            uint ret = GetExtendedUdpTable(tablePtr, ref bufferSize, true, AF_INET, UDP_TABLE_OWNER_PID, 0);
            return ret == 0 ? Marshal.ReadInt32(tablePtr) : 0;
        }
        finally
        {
            Marshal.FreeHGlobal(tablePtr);
        }
    }

    private ProcessSnapshot ResolveProcessSnapshot(int pid)
    {
        if (pid <= 4)
        {
            return new ProcessSnapshot(
                processId: pid,
                startTimeTicks: 1,
                path: "C:/Windows/System32/ntoskrnl.exe",
                signature: ProgramSignature.Platform("windows.kernel"),
                accountKind: ProcessAccountKind.SystemRoot,
                isAppBundle: false,
                isOnSystemVolume: true,
                isKernel: true);
        }

        if (_processCache.TryGetValue(pid, out ProcessSnapshot? cached))
        {
            return cached;
        }

        try
        {
            using Process proc = Process.GetProcessById(pid);
            string path = proc.MainModule?.FileName ?? $"C:/Windows/System32/pid-{pid}.exe";
            long startTicks = 1;
            try
            {
                startTicks = proc.StartTime.ToUniversalTime().Ticks;
            }
            catch
            {
                // Access denied on protected system processes
            }

            ProgramSignature sig = WindowsSignatureInspector.InspectFile(path);
            bool isSysVol = path.StartsWith("C:\\Windows\\", StringComparison.OrdinalIgnoreCase) ||
                            path.StartsWith("C:/Windows/", StringComparison.OrdinalIgnoreCase);

            var snapshot = new ProcessSnapshot(
                processId: pid,
                startTimeTicks: startTicks,
                path: path,
                signature: sig,
                accountKind: isSysVol ? ProcessAccountKind.SystemDaemon : ProcessAccountKind.Owner,
                isAppBundle: !isSysVol,
                isOnSystemVolume: isSysVol,
                isKernel: false,
                isGateItself: pid == _selfProcessId);

            _processCache[pid] = snapshot;
            return snapshot;
        }
        catch
        {
            return new ProcessSnapshot(
                processId: pid,
                startTimeTicks: 1,
                path: $"C:/Windows/System32/exited-{pid}.exe",
                signature: ProgramSignature.UnsignedBinary(),
                isRunning: false);
        }
    }

    private static ushort ConvertNetworkPort(uint dwPort)
    {
        byte b0 = (byte)(dwPort & 0xFF);
        byte b1 = (byte)((dwPort >> 8) & 0xFF);
        return (ushort)((b0 << 8) | b1);
    }

    private static uint ConvertNetworkIpv4(uint dwAddr)
    {
        byte b0 = (byte)(dwAddr & 0xFF);
        byte b1 = (byte)((dwAddr >> 8) & 0xFF);
        byte b2 = (byte)((dwAddr >> 16) & 0xFF);
        byte b3 = (byte)((dwAddr >> 24) & 0xFF);
        return ((uint)b0 << 24) | ((uint)b1 << 16) | ((uint)b2 << 8) | b3;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);
}
