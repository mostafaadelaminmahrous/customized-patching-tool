// Customized Patching Tool launcher (CustomizedPatchingTool.exe, CustomizedPatchingTool-SCCM.exe).
// Starts one of the tool's windows (a .ps1 in the same folder) in Windows PowerShell 5.1, with no console.
//
//   CustomizedPatchingTool.exe                  main window
//   CustomizedPatchingTool.exe /window:sccm     Publish to SCCM        (also CustomizedPatchingTool-SCCM.exe)
//   CustomizedPatchingTool.exe /window:health   SCCM agent health
//   CustomizedPatchingTool.exe /window:sccmports SCCM to agent port checker
//   CustomizedPatchingTool.exe /window:agentports SCCM port checker (agent to SCCM)
//   SccmPortChecker.exe, SccmToAgentPortChecker.exe (/define:AGENTPORTS, SCCMPORTS): the portable port checkers
//   Any other arguments are passed to the window's script (e.g. -Classic, -Page Tenable).
//
// Launch mode, %ProgramData%\CustomizedPatchingTool\launch-mode.txt (Auto when missing):
//   Auto   - the script is signed with a valid signature and the execution policy runs signed scripts:
//            no -ExecutionPolicy Bypass. Otherwise Bypass, as unsigned copies always needed.
//   Signed - never Bypass; refuses to start when the scripts are not signed.
//   Bypass - always Bypass.
// A script that carries a signature which is no longer valid (changed after signing) is not started,
// except in Bypass mode.
// Build: src\Build-Binaries.ps1 (csc.exe of the .NET Framework 4, no SDK needed).
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("Customized Patching Tool")]
[assembly: AssemblyProduct("Customized Patching Tool")]
[assembly: AssemblyCompany("Mostafa Adel Amin")]
[assembly: AssemblyDescription("Starts the Customized Patching Tool windows (download, SCCM publishing, agent health, vulnerabilities).")]
[assembly: AssemblyCopyright("Developed by Mostafa Adel Amin")]
[assembly: AssemblyVersion("1.1.0.0")]
[assembly: AssemblyFileVersion("1.1.0.0")]

static class Launcher {
#if AGENTPORTS
    const string Title = "SCCM Port Checker";
#elif SCCMPORTS
    const string Title = "SCCM to Agent Port Checker";
#else
    const string Title = "Customized Patching Tool";
#endif

    [STAThread]
    static int Main(string[] args) {
        string dir = AppDomain.CurrentDomain.BaseDirectory;
#if SCCM
        string window = "sccm";
#elif AGENTPORTS
        string window = "agentports";
#elif SCCMPORTS
        string window = "sccmports";
#else
        string window = "main";
#endif
        StringBuilder extra = new StringBuilder();
        foreach (string a in args) {
            if (a.StartsWith("/window:", StringComparison.OrdinalIgnoreCase)) { window = a.Substring(8).ToLowerInvariant(); continue; }
            extra.Append(' ').Append(Quote(a));
        }
        string script, fixedArgs = "";
        switch (window) {
            case "main": script = "PatchingTool-GUI.ps1"; break;
            case "sccm": script = "SccmPublisher-GUI.ps1"; break;
            case "health": script = "ClientHealth-GUI.ps1"; break;
            case "sccmports": script = "ClientHealth-GUI.ps1"; fixedArgs = " -PortsOnly"; break;
            case "agentports": script = "SccmPortChecker.ps1"; break;
            default:
                Say("Unknown window: " + window + "\n\nUse /window:main, sccm, health, sccmports or agentports.", Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 2;
        }
        string file = Path.Combine(dir, script);
        if (!File.Exists(file)) {
            Say("The tool file is missing:\n" + file + "\n\nKeep the .exe in the same folder as the tool's .ps1 files.", Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 2;
        }

        string mode = ReadMode();
        bool hasSignature = HasSignatureBlock(file);
        bool valid = hasSignature && SignatureIsValid(file);
        if (hasSignature && !valid && mode != "Bypass") {
            Say("The tool's files were changed after they were signed, so they are not started:\n" + file +
                "\n\nInstall the tool again from the signed MSI. (For a lab copy, set the launch mode to Bypass: Sign-Tool.ps1 -LaunchMode Bypass.)",
                Title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return 3;
        }
        if (mode == "Signed" && !valid) {
            Say("The launch mode is Signed, but this file is not signed:\n" + file +
                "\n\nSign the tool (Sign-Tool.ps1) or set the launch mode to Auto: Sign-Tool.ps1 -LaunchMode Auto.",
                Title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return 3;
        }
        bool bypass = mode == "Bypass" || (mode == "Auto" && !(valid && PolicyRunsSignedScripts()));

        string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
        try {
            // Unsigned copies are often unzipped from a download, so Windows marks them as blocked; in
            // Bypass mode they are unblocked first, as the .cmd launchers do. Signed installs never need it.
            if (bypass) Run(ps, "-NoProfile -ExecutionPolicy Bypass -Command \"Get-ChildItem -LiteralPath '" + dir.TrimEnd('\\') + "' -File | Unblock-File -ErrorAction SilentlyContinue\"", null);
            string arguments = "-NoProfile " + (bypass ? "-ExecutionPolicy Bypass " : "") + "-STA -File " + Quote(file) + fixedArgs + extra.ToString();
            int code = Run(ps, arguments, bypass ? "Bypass" : "Signed");
            if (code != 0) {
                string log = Path.Combine(DataFolder(), "startup-error.log");
                if (!File.Exists(log)) log = Path.Combine(dir, "startup-error.log");
                string details = File.Exists(log) ? Tail(log) : "No details were written.";
                Say("The window could not start.\n\n" + details + "\n\nDetails: " + log, Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            return code;
        } catch (Exception e) {
            Say("Could not start PowerShell: " + e.Message, Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    // Messages go to a box; tests set CPT_LAUNCHER_NOUI to a file name to get them there instead.
    static void Say(string text, string title, MessageBoxButtons b, MessageBoxIcon i) {
        string f = Environment.GetEnvironmentVariable("CPT_LAUNCHER_NOUI");
        if (!string.IsNullOrEmpty(f)) { try { File.AppendAllText(f, text + "\r\n"); } catch { } return; }
        MessageBox.Show(text, title, b, i);
    }

    static int Run(string exe, string arguments, string launchMode) {
        ProcessStartInfo psi = new ProcessStartInfo(exe, arguments);
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;   // the windows are WPF / Windows Forms; no console behind them
        if (launchMode != null) psi.EnvironmentVariables["CPT_LAUNCH_MODE"] = launchMode;
        using (Process p = Process.Start(psi)) { p.WaitForExit(); return p.ExitCode; }
    }

    static string Quote(string s) {
        if (s.Length > 0 && s.IndexOfAny(new char[] { ' ', '\t', '"' }) < 0) return s;
        return "\"" + s.Replace("\"", "\\\"") + "\"";
    }

    static string Tail(string file) {
        string[] lines = File.ReadAllLines(file);
        int start = Math.Max(0, lines.Length - 8);
        return string.Join("\n", lines, start, lines.Length - start);
    }

    static string DataFolder() {
        string d = Environment.GetEnvironmentVariable("CPT_DATA");
        if (!string.IsNullOrEmpty(d)) return d;
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CustomizedPatchingTool");
    }

    static string ReadMode() {
        try {
            string f = Path.Combine(DataFolder(), "launch-mode.txt");
            if (File.Exists(f)) {
                string m = File.ReadAllText(f).Trim().ToLowerInvariant();
                if (m == "signed") return "Signed";
                if (m == "bypass") return "Bypass";
            }
        } catch { }
        return "Auto";
    }

    static bool HasSignatureBlock(string file) {
        try { return File.ReadAllText(file).Contains("# SIG # Begin signature block"); } catch { return false; }
    }

    // The execution policy a new powershell.exe gets: group policy (computer, user), then the user's and
    // the computer's own setting. Nothing set = Restricted (Windows client default).
    static bool PolicyRunsSignedScripts() {
        string p = PolicyValue(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\PowerShell", true)
            ?? PolicyValue(Registry.CurrentUser, @"SOFTWARE\Policies\Microsoft\Windows\PowerShell", true)
            ?? PolicyValue(Registry.CurrentUser, @"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", false)
            ?? PolicyValue(Registry.LocalMachine, @"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", false)
            ?? "Restricted";
        p = p.ToLowerInvariant();
        return p == "allsigned" || p == "remotesigned" || p == "unrestricted" || p == "bypass";
    }
    static string PolicyValue(RegistryKey hive, string path, bool gpo) {
        try {
            using (RegistryKey k = hive.OpenSubKey(path)) {
                if (k == null) return null;
                if (gpo) { object en = k.GetValue("EnableScripts"); if (en == null || Convert.ToInt32(en) == 0) return null; }
                string v = k.GetValue("ExecutionPolicy") as string;
                return string.IsNullOrEmpty(v) ? null : v;
            }
        } catch { return null; }
    }

    // ------------------------------------------------------------ Authenticode check (WinVerifyTrust)
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WINTRUST_FILE_INFO { public uint cbStruct; public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }
    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_DATA {
        public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData; public uint dwUIChoice; public uint fdwRevocationChecks;
        public uint dwUnionChoice; public IntPtr pFile; public uint dwStateAction; public IntPtr hWVTStateData; public IntPtr pwszURLReference;
        public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings;
    }
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, ref WINTRUST_DATA data);
    static readonly Guid GenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    static bool SignatureIsValid(string file) {
        WINTRUST_FILE_INFO fi = new WINTRUST_FILE_INFO();
        fi.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)); fi.pcwszFilePath = file;
        IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
        try {
            Marshal.StructureToPtr(fi, pFile, false);
            WINTRUST_DATA d = new WINTRUST_DATA();
            d.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
            d.dwUIChoice = 2;            // WTD_UI_NONE
            d.fdwRevocationChecks = 0;   // WTD_REVOKE_NONE (no network wait at start)
            d.dwUnionChoice = 1;         // WTD_CHOICE_FILE
            d.pFile = pFile;
            d.dwStateAction = 1;         // WTD_STATEACTION_VERIFY
            d.dwProvFlags = 0x1000;      // WTD_CACHE_ONLY_URL_RETRIEVAL
            bool ok = WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, ref d) == 0;
            d.dwStateAction = 2;         // WTD_STATEACTION_CLOSE
            WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, ref d);
            return ok;
        } catch { return false; }
        finally { Marshal.FreeHGlobal(pFile); }
    }
}
