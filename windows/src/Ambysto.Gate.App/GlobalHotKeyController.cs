using System;
using System.Runtime.InteropServices;

namespace Ambysto.Gate.App;

/// <summary>
/// Choke-point: ONLY file in windows/src allowed to call RegisterHotKey / UnregisterHotKey.
/// Registers Gate's prompt focus shortcut Ctrl+Alt+G (SPEC §6 line 114 &amp; §16).
/// </summary>
internal sealed unsafe class GlobalHotKeyController : IDisposable
{
    public const uint ModAlt = 0x0001;
    public const uint ModControl = 0x0002;
    public const uint ModShift = 0x0004;
    public const uint ModNoRepeat = 0x4000;
    public const uint DefaultVirtualKey = 'G';

    private const uint WmHotKey = 0x0312;
    private const int HotKeyId = 0xA073;
    private static readonly nint HwndMessage = -3;

    private readonly Action _onHotKeyPressed;
    private readonly WndProcDelegate _wndProc;
    private nint _hwnd;
    private bool _registered;
    private bool _disposed;

    public GlobalHotKeyController(Action onHotKeyPressed)
    {
        ArgumentNullException.ThrowIfNull(onHotKeyPressed);
        _onHotKeyPressed = onHotKeyPressed;
        _wndProc = WndProc;
        InitializeMessageWindow();
        TryRegister(ModControl | ModAlt, DefaultVirtualKey, "Ctrl+Alt+G");
    }

    public string CurrentGestureDisplay { get; private set; } = "Ctrl+Alt+G";
    public bool IsRegistered => _registered;

    public bool TryRegister(uint modifiers, uint virtualKey, string display)
    {
        if (_hwnd == 0)
        {
            return false;
        }

        if (_registered)
        {
            _ = UnregisterHotKey(_hwnd, HotKeyId);
            _registered = false;
        }

        _registered = RegisterHotKey(_hwnd, HotKeyId, modifiers | ModNoRepeat, virtualKey);
        if (!string.IsNullOrWhiteSpace(display))
        {
            CurrentGestureDisplay = display;
        }

        return _registered;
    }

    private void InitializeMessageWindow()
    {
        try
        {
            string className = $"AmbystoGateHotKey_{Environment.ProcessId}_{Guid.NewGuid():N}";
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
        }
        catch (Exception)
        {
        }
    }

    private nint WndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        if (msg == WmHotKey && (int)wParam == HotKeyId)
        {
            _onHotKeyPressed();
            return 0;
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

        if (_registered && _hwnd != 0)
        {
            _ = UnregisterHotKey(_hwnd, HotKeyId);
            _registered = false;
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

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RegisterHotKey(nint hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnregisterHotKey(nint hWnd, int id);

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

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern nint GetModuleHandleW(char* lpModuleName);
}
