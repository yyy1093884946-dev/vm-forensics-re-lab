using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

// Compile (Windows built-in .NET Framework 4.x csc):
//   C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:exe /out:TypeKeys.exe TypeKeys.cs /r:System.Windows.Forms.dll
// Usage:
//   TypeKeys.exe <window_title_substr> <canary_text> <inputX> <inputY> [dismissX dismissY] [logPath]
class TypeKeys
{
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] static extern void mouse_event(uint f, uint x, uint y, uint d, IntPtr e);
    delegate bool EnumProc(IntPtr h, IntPtr l);

    const uint LEFTDOWN = 0x0002, LEFTUP = 0x0004;

    static IntPtr Find(string want)
    {
        if (string.IsNullOrEmpty(want)) return IntPtr.Zero;
        IntPtr r = IntPtr.Zero;
        EnumWindows(delegate (IntPtr h, IntPtr l)
        {
            if (!IsWindowVisible(h)) return true;
            var t = new StringBuilder(512); GetWindowTextW(h, t, 512);
            if (t.ToString().IndexOf(want, StringComparison.OrdinalIgnoreCase) >= 0) { r = h; return false; }
            return true;
        }, IntPtr.Zero);
        return r;
    }

    static void Click(int x, int y)
    {
        SetCursorPos(x, y);
        Thread.Sleep(250);
        mouse_event(LEFTDOWN, 0, 0, 0, IntPtr.Zero);
        Thread.Sleep(90);
        mouse_event(LEFTUP, 0, 0, 0, IntPtr.Zero);
        Thread.Sleep(400);
    }

    static void Main(string[] a)
    {
        string title   = a.Length > 0 ? a[0] : "";
        string text    = a.Length > 1 ? a[1] : "CANARY_TEST_KEY_001";
        int ix         = a.Length > 3 ? int.Parse(a[2]) : 500;
        int iy         = a.Length > 3 ? int.Parse(a[3]) : 505;
        string logPath = a.Length > 6 ? a[6] : @"C:\LabTools\type_log.txt";

        var log = new StringBuilder();
        IntPtr w = Find(title);
        log.AppendLine("window=0x" + w.ToInt64().ToString("x"));
        if (w != IntPtr.Zero)
        {
            ShowWindow(w, 9);
            ShowWindow(w, 3);
            SetForegroundWindow(w);
            Thread.Sleep(1000);
        }
        if (a.Length > 5)
        {
            Click(int.Parse(a[4]), int.Parse(a[5]));
            log.AppendLine("dismiss clicked");
            Thread.Sleep(1200);
            w = Find(title);
            if (w != IntPtr.Zero) { SetForegroundWindow(w); Thread.Sleep(500); }
        }
        Click(ix, iy);
        log.AppendLine("input clicked");
        SendKeys.SendWait("^a");
        Thread.Sleep(250);
        SendKeys.SendWait(text);
        log.AppendLine("typed " + text);
        Thread.Sleep(700);
        SendKeys.SendWait("{ENTER}");
        log.AppendLine("enter sent");
        Thread.Sleep(3000);

        string dir = Path.GetDirectoryName(logPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(logPath, log.ToString());
    }
}
