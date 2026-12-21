// CptNative.dll: the small native helpers of the Customized Patching Tool, compiled once and shipped
// (signed) with the tool, so PowerShell never compiles C# while the tool runs (Add-Type -TypeDefinition).
//   SptSqlite   - reads the winget catalog index with Windows' own winsqlite3.dll (CatalogCore.ps1)
//   CptDpi.W    - whether this process is DPI aware (Branding.ps1)
//   CptShell.App - the tool's taskbar identity (ToolHost.ps1)
// Build: src\Build-Binaries.ps1
using System.Reflection;
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
[assembly: AssemblyTitle("Customized Patching Tool native helpers")]
[assembly: AssemblyProduct("Customized Patching Tool")]
[assembly: AssemblyCompany("Mostafa Adel Amin")]
[assembly: AssemblyCopyright("Developed by Mostafa Adel Amin")]
[assembly: AssemblyVersion("1.1.0.0")]
[assembly: AssemblyFileVersion("1.1.0.0")]

namespace CptDpi {
    public static class W {
        [System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool IsProcessDPIAware();
    }
}

namespace CptShell {
    // The tool's own taskbar identity (otherwise its windows are grouped with powershell.exe, with PowerShell's icon).
    public static class App {
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] public static extern int SetCurrentProcessExplicitAppUserModelID(string appId);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int GetCurrentProcessExplicitAppUserModelID(out IntPtr appId);
        [DllImport("ole32.dll")] static extern void CoTaskMemFree(IntPtr p);
        public static string CurrentAppId() {
            IntPtr p; if (GetCurrentProcessExplicitAppUserModelID(out p) != 0) return null;
            try { return Marshal.PtrToStringUni(p); } finally { CoTaskMemFree(p); }
        }
    }
}

public static class SptSqlite {
    [DllImport("winsqlite3.dll")] static extern int sqlite3_open_v2(byte[] filename, out IntPtr db, int flags, IntPtr vfs);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_close(IntPtr db);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int n, out IntPtr stmt, IntPtr tail);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_bind_text(IntPtr stmt, int i, byte[] v, int n, IntPtr destructor);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_step(IntPtr stmt);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_column_count(IntPtr stmt);
    [DllImport("winsqlite3.dll")] static extern IntPtr sqlite3_column_text(IntPtr stmt, int i);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_column_bytes(IntPtr stmt, int i);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_finalize(IntPtr stmt);
    [DllImport("winsqlite3.dll")] static extern IntPtr sqlite3_errmsg(IntPtr db);
    static byte[] Z(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }
    static string Err(IntPtr db) { return Marshal.PtrToStringAnsi(sqlite3_errmsg(db)); }
    public static List<string[]> Query(string file, string sql, string[] args) {
        IntPtr db; var rows = new List<string[]>();
        if (sqlite3_open_v2(Z(file), out db, 1, IntPtr.Zero) != 0) throw new Exception("Cannot open winget index: " + Err(db));
        try {
            IntPtr st;
            if (sqlite3_prepare_v2(db, Z(sql), -1, out st, IntPtr.Zero) != 0) throw new Exception("winget index query failed: " + Err(db));
            try {
                for (int i = 0; args != null && i < args.Length; i++) sqlite3_bind_text(st, i + 1, Z(args[i]), -1, new IntPtr(-1));
                int cols = sqlite3_column_count(st);
                while (sqlite3_step(st) == 100) {
                    var r = new string[cols];
                    for (int c = 0; c < cols; c++) {
                        IntPtr p = sqlite3_column_text(st, c); int n = sqlite3_column_bytes(st, c);
                        if (p == IntPtr.Zero) { r[c] = null; continue; }
                        var b = new byte[n]; Marshal.Copy(p, b, 0, n); r[c] = Encoding.UTF8.GetString(b);
                    }
                    rows.Add(r);
                }
            } finally { sqlite3_finalize(st); }
        } finally { sqlite3_close(db); }
        return rows;
    }
}
