using System;
using System.IO;
using System.Runtime.InteropServices;
using Ambysto.Gate.Core.AppModel;

namespace Ambysto.Gate.App;

internal sealed unsafe class TrayIconController : IDisposable
{
    private const uint WmUser = 0x0400;
    private const uint WmTrayCallback = WmUser + 42;
    private const uint WmLButtonUp = 0x0202;
    private const uint WmRButtonUp = 0x0205;
    private const uint WmContextMenu = 0x007B;

    private const uint NimAdd = 0x00000000;
    private const uint NimModify = 0x00000001;
    private const uint NimDelete = 0x00000002;
    private const uint NifMessage = 0x00000001;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;
    private const uint ImageIcon = 1;
    private const uint LrLoadFromFile = 0x00000010;
    private static readonly nint HwndMessage = -3;

    private readonly Action _onLeftClick;
    private readonly Action _onRightClick;
    private readonly WndProcDelegate _wndProc;
    private nint _hwnd;
    private nint _hIcon;
    private bool _added;
    private bool _disposed;

    public TrayIconController(Action onLeftClick, Action onRightClick)
    {
        ArgumentNullException.ThrowIfNull(onLeftClick);
        ArgumentNullException.ThrowIfNull(onRightClick);
        _onLeftClick = onLeftClick;
        _onRightClick = onRightClick;
        _wndProc = WndProc;
        InitializeTrayIcon();
    }

    public string CurrentTooltip { get; private set; } = "Ambysto Gate — Watching";

    public void Update(MenuStatusModel status)
    {
        ArgumentNullException.ThrowIfNull(status);
        string extra = status.WaitingAppsLabel is { } w
            ? $" · {w}"
            : status.NeedsReviewLabel is { } r
                ? $" · {r}"
                : string.Empty;

        CurrentTooltip = $"Ambysto Gate — {status.StatusLine}{extra}";
        if (!_added || _hwnd == 0)
        {
            return;
        }

        var data = CreateNotifyData(CurrentTooltip);
        _ = Shell_NotifyIconW(NimModify, ref data);
    }

    private void InitializeTrayIcon()
    {
        try
        {
            string className = $"AmbystoGateTray_{Environment.ProcessId}_{Guid.NewGuid():N}";
            fixed (char* pClass = className)
            {
                var wc = new WndClassExW
                {
                    CbSize = (uint)sizeof(WndClassExW),
                    LpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProc),
                    HInstance = GetModuleHandleW(null),
                    LpszClassName = pClass,
                };
                _ = RegisterClassExW(ref wc);
                _hwnd = CreateWindowExW(0, pClass, pClass, 0, 0, 0, 0, 0, HwndMessage, 0, wc.HInstance, 0);
            }

            string icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "AmbystoGate.ico");
            if (File.Exists(icoPath))
            {
                fixed (char* pIcon = icoPath)
                {
                    _hIcon = LoadImageW(0, pIcon, ImageIcon, 16, 16, LrLoadFromFile);
                }
            }

            if (_hwnd != 0)
            {
                var data = CreateNotifyData(CurrentTooltip);
                _added = Shell_NotifyIconW(NimAdd, ref data);
            }
        }
        catch (Exception)
        {
        }
    }

    private NotifyIconDataW CreateNotifyData(string tooltip)
    {
        var data = new NotifyIconDataW
        {
            CbSize = (uint)sizeof(NotifyIconDataW),
            HWnd = _hwnd,
            UId = 1,
            UFlags = NifMessage | NifTip | (_hIcon != 0 ? NifIcon : 0u),
            UCallbackMessage = WmTrayCallback,
            HIcon = _hIcon,
        };

        int maxChars = Math.Min(tooltip.Length, 127);
        for (int i = 0; i < maxChars; i++)
        {
            data.SzTip[i] = tooltip[i];
        }
        data.SzTip[maxChars] = '\0';
        return data;
    }

    private nint WndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        if (msg == WmTrayCallback)
        {
            uint mouseMsg = (uint)(lParam & 0xFFFF);
            if (mouseMsg == WmLButtonUp)
            {
                _onLeftClick();
                return 0;
            }
            if (mouseMsg is WmRButtonUp or WmContextMenu)
            {
                _onRightClick();
                return 0;
            }
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;

        if (_added && _hwnd != 0)
        {
            var data = CreateNotifyData(string.Empty);
            _ = Shell_NotifyIconW(NimDelete, ref data);
            _added = false;
        }

        if (_hIcon != 0)
        {
            _ = DestroyIcon(_hIcon);
            _hIcon = 0;
        }

        if (_hwnd != 0)
        {
            _ = DestroyWindow(_hwnd);
            _hwnd = 0;
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate nint WndProcDelegate(nint hwnd, uint msg, nuint wParam, nint lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct WndClassExW
    {
        public uint CbSize;
        public uint Style;
        public nint LpfnWndProc;
        public int CbClsExtra;
        public int CbWndExtra;
        public nint HInstance;
        public nint HIcon;
        public nint HCursor;
        public nint HbrBackground;
        public char* LpszMenuName;
        public char* LpszClassName;
        public nint HIconSm;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconDataW
    {
        public uint CbSize;
        public nint HWnd;
        public uint UId;
        public uint UFlags;
        public uint UCallbackMessage;
        public nint HIcon;
        public fixed char SzTip[128];
        public uint DwState;
        public uint DwStateMask;
        public fixed char SzInfo[256];
        public uint UVersion;
        public fixed char SzInfoTitle[64];
        public uint DwInfoFlags;
        public Guid GuidItem;
        public nint HBalloonIcon;
    }

    [DllImport("shell32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, ref NotifyIconDataW lpData);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern ushort RegisterClassExW(ref WndClassExW lpwcx);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern nint CreateWindowExW(
        uint dwExStyle,
        char* lpClassName,
        char* lpWindowName,
        uint dwStyle,
        int x,
        int y,
        int nWidth,
        int nHeight,
        nint hWndParent,
        nint hMenu,
        nint hInstance,
        nint lpParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyWindow(nint hWnd);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern nint LoadImageW(nint hInst, char* name, uint type, int cx, int cy, uint fuLoad);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(nint hIcon);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern nint GetModuleHandleW(char* lpModuleName);
}
