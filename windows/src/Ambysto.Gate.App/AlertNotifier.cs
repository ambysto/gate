using System.Runtime.InteropServices;

namespace Ambysto.Gate.App;

internal static class AlertNotifier
{
    public const string AppUserModelId = "Ambysto.Gate";

    internal static void UseAppId()
    {
        try
        {
            _ = SetCurrentProcessExplicitAppUserModelID(AppUserModelId);
        }
        catch
        {
        }
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int SetCurrentProcessExplicitAppUserModelID(string appID);
}
