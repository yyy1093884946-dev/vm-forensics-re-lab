using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

// Compile (Windows built-in .NET Framework 4.x csc):
//   C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:exe /out:Shot.exe Shot.cs /r:System.Drawing.dll /r:System.Windows.Forms.dll
// Usage:
//   Shot.exe [output_png_path] [window_title_substring]
class Shot
{
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr l);
    delegate bool EnumProc(IntPtr h, IntPtr l);

    static void Main(string[] a)
    {
        string outPath = a.Length > 0 ? a[0] : @"C:\LabTools\shot.png";
        string want = a.Length > 1 ? a[1] : "";

        string dir = Path.GetDirectoryName(outPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var winList = new StringBuilder();
        IntPtr target = IntPtr.Zero;
        EnumWindows(delegate (IntPtr h, IntPtr l)
        {
            if (!IsWindowVisible(h)) return true;
            var t = new StringBuilder(512); GetWindowTextW(h, t, 512);
            var c = new StringBuilder(256); GetClassNameW(h, c, 256);
            string ts = t.ToString();
            uint pid; GetWindowThreadProcessId(h, out pid);
            winList.AppendLine(pid + " | " + c + " | " + ts);
            if (want.Length > 0 && ts.IndexOf(want, StringComparison.OrdinalIgnoreCase) >= 0) target = h;
            return true;
        }, IntPtr.Zero);

        if (target != IntPtr.Zero)
        {
            ShowWindow(target, 3); // SW_MAXIMIZE
            ShowWindow(target, 9); // SW_RESTORE
            SetForegroundWindow(target);
        }
        Thread.Sleep(1500);

        Rectangle r = Screen.PrimaryScreen.Bounds;
        using (Bitmap bmp = new Bitmap(r.Width, r.Height))
        {
            using (Graphics g = Graphics.FromImage(bmp))
                g.CopyFromScreen(r.Left, r.Top, 0, 0, bmp.Size);
            bmp.Save(outPath, ImageFormat.Png);
        }
        File.WriteAllText(outPath + ".txt", "target=0x" + target.ToInt64().ToString("x") + "\r\n" + winList.ToString());
    }
}
