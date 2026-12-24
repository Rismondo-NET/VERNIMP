# Runs a script with the window of the setup on a Windows desktop of its own, in a child process of the same PowerShell.
# A window there can have the keyboard focus like any other and never comes in front of the person at this computer.
if (!('Vernimp.Test.OwnDesktop' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
namespace Vernimp.Test {
public static class OwnDesktop {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Startup { public int Size; public string Reserved, Desktop, Title; public int X, Y, Width, Height, Columns, Rows, Fill, Flags; public short Show, More; public IntPtr MoreData, Input, Output, Error; }
    [StructLayout(LayoutKind.Sequential)]
    struct Started { public IntPtr Process, Thread; public int ProcessId, ThreadId; }
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateDesktop(string name, IntPtr device, IntPtr mode, int flags, uint access, IntPtr security);
    [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcess(string file, StringBuilder command, IntPtr process, IntPtr thread, bool inherit, uint flags, IntPtr environment, string folder, ref Startup startup, out Started started);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    public static void Run(string file, string arguments, int seconds) {
        string name = "vernimp-test-" + Guid.NewGuid().ToString("N");
        IntPtr desktop = CreateDesktop(name, IntPtr.Zero, IntPtr.Zero, 0, 0x10000000, IntPtr.Zero);
        if (desktop == IntPtr.Zero) throw new InvalidOperationException("This session can't create a Windows desktop for the window tests: " + new Win32Exception().Message);
        try {
            Startup startup = new Startup(); startup.Size = Marshal.SizeOf(typeof(Startup)); startup.Desktop = name;
            Started started;
            if (!CreateProcess(file, new StringBuilder("\"" + file + "\" " + arguments), IntPtr.Zero, IntPtr.Zero, false, 0x08000000, IntPtr.Zero, null, ref startup, out started)) throw new Win32Exception();
            try {
                if (WaitForSingleObject(started.Process, (uint)seconds * 1000) == 0) return;
                // It can also have ended by itself just now. Only its end counts, and the desktop stays until then.
                bool asked = TerminateProcess(started.Process, 1); int error = Marshal.GetLastWin32Error();
                string what = "The window did not finish in " + seconds + " seconds, and process " + started.ProcessId;
                if (WaitForSingleObject(started.Process, asked ? 60000u : 1000u) == 0) throw new TimeoutException(what + " was stopped.");
                throw new InvalidOperationException(what + " still runs: " + (asked ? "it did not end in a minute." : new Win32Exception(error).Message));
            } finally { CloseHandle(started.Thread); CloseHandle(started.Process); }
        } finally { CloseDesktop(desktop); }
    }
}
}
'@
}
# The script is a file. Everything that it writes comes back as text.
function Invoke-OnOwnDesktop([string] $Script, [int] $Seconds = 240) {
    $run = "$Script.run.ps1"; $out = "$Script.out.txt"
    $inside = { param($file, $to) $text = try { & $file *>&1 | Out-String } catch { "FAILED: $_ $($_.ScriptStackTrace)" }; [IO.File]::WriteAllText($to, $text) }
    [IO.File]::WriteAllText($run, "& {$inside} '$($Script.Replace("'", "''"))' '$($out.Replace("'", "''"))'")
    [Vernimp.Test.OwnDesktop]::Run((Get-Process -Id $PID).Path, "-NoProfile -NonInteractive -STA -ExecutionPolicy Bypass -File `"$run`"", $Seconds)
    return [IO.File]::ReadAllText($out).Trim()
}
