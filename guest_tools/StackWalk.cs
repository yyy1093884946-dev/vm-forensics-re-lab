using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

class StackWalk
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenThread(uint access, bool inherit, uint tid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint SuspendThread(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint ResumeThread(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetThreadContext(IntPtr h, IntPtr ctx);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("psapi.dll", SetLastError = true)]
    static extern bool EnumProcessModulesEx(IntPtr h, IntPtr[] mods, int cb, out int needed, uint filter);
    [DllImport("psapi.dll", CharSet = CharSet.Unicode)]
    static extern uint GetModuleBaseNameW(IntPtr h, IntPtr mod, StringBuilder name, int n);
    [DllImport("psapi.dll", SetLastError = true)]
    static extern bool GetModuleInformation(IntPtr h, IntPtr mod, out MODULEINFO mi, int cb);

    [StructLayout(LayoutKind.Sequential)]
    public struct MODULEINFO { public IntPtr lpBaseOfDll; public uint SizeOfImage; public IntPtr EntryPoint; }

    const uint PROCESS_QUERY_INFORMATION = 0x0400;
    const uint PROCESS_VM_READ = 0x0010;
    const uint THREAD_SUSPEND_RESUME = 0x0002;
    const uint THREAD_GET_CONTEXT = 0x0008;
    const uint THREAD_QUERY_INFORMATION = 0x0040;
    const uint LIST_MODULES_ALL = 0x03;
    const uint CONTEXT_AMD64_FULL = 0x0010000B;

    class Mod { public ulong Base, End; public string Name; }
    static List<Mod> mods = new List<Mod>();

    static string ModOf(ulong a)
    {
        for (int i = 0; i < mods.Count; i++)
            if (a >= mods[i].Base && a < mods[i].End)
                return mods[i].Name + "+0x" + (a - mods[i].Base).ToString("x");
        return null;
    }

    static void LoadModules(IntPtr hp)
    {
        IntPtr[] arr = new IntPtr[1024];
        int needed;
        if (!EnumProcessModulesEx(hp, arr, arr.Length * IntPtr.Size, out needed, LIST_MODULES_ALL)) return;
        int n = needed / IntPtr.Size;
        for (int i = 0; i < n; i++)
        {
            MODULEINFO mi;
            if (!GetModuleInformation(hp, arr[i], out mi, Marshal.SizeOf(typeof(MODULEINFO)))) continue;
            StringBuilder sb = new StringBuilder(260);
            GetModuleBaseNameW(hp, arr[i], sb, sb.Capacity);
            Mod m = new Mod();
            m.Base = (ulong)mi.lpBaseOfDll.ToInt64();
            m.End = m.Base + mi.SizeOfImage;
            m.Name = sb.ToString();
            mods.Add(m);
        }
        mods.Sort(delegate (Mod a, Mod b) { return a.Base.CompareTo(b.Base); });
        Console.WriteLine("[modules] " + mods.Count);
    }

    static void Main(string[] args)
    {
        if (args.Length < 1) { Console.WriteLine("usage: StackWalk <pid>"); return; }
        int pid = int.Parse(args[0]);
        IntPtr hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (hp == IntPtr.Zero) { Console.WriteLine("OpenProcess failed " + Marshal.GetLastWin32Error()); return; }
        LoadModules(hp);

        Process p = Process.GetProcessById(pid);
        Console.WriteLine("[proc] " + p.ProcessName + " threads=" + p.Threads.Count + " handles=" + p.HandleCount);

        foreach (ProcessThread pt in p.Threads)
        {
            Console.WriteLine();
            Console.WriteLine("==== TID " + pt.Id + " ====");
            try { Console.WriteLine("  state=" + pt.ThreadState + " wait=" + pt.WaitReason + " prio=" + pt.PriorityLevel); }
            catch (Exception ex) { Console.WriteLine("  state query failed: " + ex.GetType().Name); }
            try { Console.WriteLine("  start=0x" + ((ulong)pt.StartAddress.ToInt64()).ToString("x") + " -> " + (ModOf((ulong)pt.StartAddress.ToInt64()) ?? "?")); }
            catch (Exception) { }

            IntPtr ht = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, false, (uint)pt.Id);
            if (ht == IntPtr.Zero) { Console.WriteLine("  OpenThread failed " + Marshal.GetLastWin32Error()); continue; }
            try
            {
                SuspendThread(ht);
                IntPtr ctx = Marshal.AllocHGlobal(1232);
                for (int i = 0; i < 1232; i++) Marshal.WriteByte(ctx, i, 0);
                Marshal.WriteInt32(ctx, 0x30, unchecked((int)CONTEXT_AMD64_FULL));
                if (!GetThreadContext(ht, ctx)) { Console.WriteLine("  GetThreadContext failed " + Marshal.GetLastWin32Error()); }
                else
                {
                    ulong rip = (ulong)Marshal.ReadInt64(ctx, 0xf8);
                    ulong rsp = (ulong)Marshal.ReadInt64(ctx, 0x98);
                    ulong rbp = (ulong)Marshal.ReadInt64(ctx, 0xa0);
                    Console.WriteLine("  RIP=0x" + rip.ToString("x") + " -> " + (ModOf(rip) ?? "?"));
                    Console.WriteLine("  RSP=0x" + rsp.ToString("x") + "  RBP=0x" + rbp.ToString("x") + " -> " + (ModOf(rbp) ?? "?"));

                    // scan stack for plausible return addresses
                    int scanLen = 0x4000;
                    byte[] buf = new byte[scanLen];
                    IntPtr got;
                    if (ReadProcessMemory(hp, (IntPtr)(long)rsp, buf, (IntPtr)scanLen, out got))
                    {
                        List<string> frames = new List<string>();
                        for (int o = 0; o + 8 <= scanLen; o += 8)
                        {
                            ulong v = BitConverter.ToUInt64(buf, o);
                            if (v < 0x10000) continue;
                            string m = ModOf(v);
                            if (m == null) continue;
                            frames.Add("    +0x" + (o).ToString("x4") + "  " + m);
                            if (frames.Count >= 40) break;
                        }
                        Console.WriteLine("  stack-scan frames=" + frames.Count);
                        foreach (string f in frames) Console.WriteLine(f);
                    }
                    else Console.WriteLine("  RPM stack failed " + Marshal.GetLastWin32Error());
                }
                Marshal.FreeHGlobal(ctx);
            }
            finally { ResumeThread(ht); CloseHandle(ht); }
        }
        CloseHandle(hp);
    }
}
