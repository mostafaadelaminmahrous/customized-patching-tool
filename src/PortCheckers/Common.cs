// Shared code of the two portable SCCM port checkers (SccmPortChecker.exe, SccmToAgentPortChecker.exe).
// Real compiled programs: no PowerShell, no script, nothing compiled or unpacked at run time, nothing
// written to TEMP. Reports go to a Reports folder next to the .exe, or to the Desktop when that folder
// is not writable (Program Files, a read-only share).
// Port lists: Microsoft Learn, "Ports used in Configuration Manager".
// Build: src\Build-Binaries.ps1 (csc.exe of the .NET Framework 4, C# 5, no SDK needed).
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using System.Xml;

namespace Cpt.Ports {

// ------------------------------------------------------------------ ports
public enum PortKind { Tcp, Icmp, Wmi }

public sealed class PortDef {
    public string Key, Label, Name, Role, Purpose;
    public PortKind Kind;
    public int Port;
    public bool Default = true;
    public PortDef(string key, PortKind kind, int port, string label, string name, string role, string purpose, bool def) {
        Key = key; Kind = kind; Port = port; Label = label; Name = name; Role = role; Purpose = purpose; Default = def;
    }
    public string Chip { get { return Kind == PortKind.Icmp ? "Ping" : (Kind == PortKind.Wmi ? "RPC 49152-65535" : Label); } }
}

public sealed class Probe {
    public string Status = "Unknown";   // Open, Closed, Unknown
    public string Detail = "";
    public Probe() { }
    public Probe(string s, string d) { Status = s; Detail = d; }
}

// ------------------------------------------------------------------ host lists
public static class HostList {
    static readonly Regex Valid = new Regex(@"^[A-Za-z0-9][A-Za-z0-9\.\-_]{0,253}$");
    static readonly string[] HeaderNames = { "server", "servers", "name", "host", "hostname", "host name", "computer", "computer name", "computername",
        "device", "device name", "dns name", "fqdn", "netbios name", "ip", "ip address", "ipaddress", "address", "agent", "agents", "client", "machine" };

    // Names, FQDNs, DOMAIN\name, \\name, URLs and IPs; one per line or separated by , ; or spaces. # = comment.
    public static List<string> Parse(string text) {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();
        foreach (string raw in (text ?? "").Split('\n')) {
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("#")) continue;
            foreach (string tok0 in Regex.Split(line, @"[,;\s]+")) {
                string t = tok0.Trim().Trim('"', '\'').TrimStart('\\').TrimEnd('$');
                Match m = Regex.Match(t, @"^https?://([^/:]+)", RegexOptions.IgnoreCase);
                if (m.Success) t = m.Groups[1].Value;
                if (t.Contains("\\")) t = t.Substring(t.LastIndexOf('\\') + 1);
                if (t.Length == 0 || !Valid.IsMatch(t)) continue;
                if (seen.Add(t)) list.Add(t);
            }
        }
        return list;
    }

    // .txt, .csv (column named like Server/Name/Host/IP, else the first) or .xlsx (first sheet, same rule).
    public static List<string> Import(string path) {
        string ext = Path.GetExtension(path).ToLowerInvariant();
        List<List<string>> rows;
        if (ext == ".xlsx") rows = ReadXlsx(path);
        else if (ext == ".csv") rows = ReadCsv(File.ReadAllText(path));
        else return Parse(File.ReadAllText(path));
        if (rows.Count == 0) return new List<string>();
        int col = -1;
        for (int i = 0; i < rows[0].Count; i++) if (HeaderNames.Contains((rows[0][i] ?? "").Trim().ToLowerInvariant())) { col = i; break; }
        int start = 1;
        if (col < 0) { col = 0; start = 0; }   // no header: the first row is a host too
        var sb = new StringBuilder();
        for (int r = start; r < rows.Count; r++) if (col < rows[r].Count) sb.AppendLine(rows[r][col]);
        return Parse(sb.ToString());
    }

    public static List<List<string>> ReadCsv(string text) {
        var rows = new List<List<string>>();
        var row = new List<string>(); var cell = new StringBuilder(); bool q = false;
        char sep = ',';
        string first = text.Split('\n')[0];
        if (first.Count(c => c == ';') > first.Count(c => c == ',')) sep = ';';
        for (int i = 0; i < text.Length; i++) {
            char c = text[i];
            if (q) {
                if (c == '"') { if (i + 1 < text.Length && text[i + 1] == '"') { cell.Append('"'); i++; } else q = false; }
                else cell.Append(c);
            } else if (c == '"') q = true;
            else if (c == sep) { row.Add(cell.ToString()); cell.Clear(); }
            else if (c == '\n') { row.Add(cell.ToString().TrimEnd('\r')); cell.Clear(); if (row.Any(x => x.Length > 0)) rows.Add(row); row = new List<string>(); }
            else cell.Append(c);
        }
        row.Add(cell.ToString().TrimEnd('\r'));
        if (row.Any(x => x.Length > 0)) rows.Add(row);
        if (rows.Count > 0 && rows[0].Count > 0) rows[0][0] = rows[0][0].TrimStart('\uFEFF');
        return rows;
    }

    // Minimal .xlsx reader (first worksheet), no Excel needed.
    static List<List<string>> ReadXlsx(string path) {
        var rows = new List<List<string>>();
        using (ZipArchive zip = ZipFile.OpenRead(path)) {
            var strings = new List<string>();
            XmlDocument ss = LoadEntry(zip, "xl/sharedStrings.xml");
            if (ss != null) foreach (XmlElement si in ss.GetElementsByTagName("si")) {
                var sb = new StringBuilder(); foreach (XmlElement t in si.GetElementsByTagName("t")) sb.Append(t.InnerText); strings.Add(sb.ToString());
            }
            var sheetEntry = zip.Entries.Where(e => e.FullName.StartsWith("xl/worksheets/sheet", StringComparison.OrdinalIgnoreCase) && e.FullName.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
                .OrderBy(e => { int n; int.TryParse(Regex.Replace(e.Name, @"\D", ""), out n); return n; }).FirstOrDefault();
            if (sheetEntry == null) throw new InvalidDataException("The workbook has no worksheet.");
            XmlDocument sheet = LoadEntry(zip, sheetEntry.FullName);
            foreach (XmlElement r in sheet.GetElementsByTagName("row")) {
                var cells = new SortedDictionary<int, string>();
                foreach (XmlElement c in r.GetElementsByTagName("c")) {
                    string reference = Regex.Replace(c.GetAttribute("r"), @"\d", "");
                    int ci = 0; foreach (char ch in reference.ToUpperInvariant()) ci = ci * 26 + (ch - 'A' + 1);
                    XmlElement v = c.GetElementsByTagName("v").Cast<XmlElement>().FirstOrDefault();
                    XmlElement isT = c.GetElementsByTagName("t").Cast<XmlElement>().FirstOrDefault();
                    string val = "";
                    string type = c.GetAttribute("t");
                    if (type == "s" && v != null) { int k; if (int.TryParse(v.InnerText, out k) && k < strings.Count) val = strings[k]; }
                    else if (type == "inlineStr" && isT != null) val = isT.InnerText;
                    else if (v != null) val = v.InnerText;
                    cells[Math.Max(0, ci - 1)] = val;
                }
                var list = new List<string>();
                int max = cells.Count == 0 ? -1 : cells.Keys.Max();
                for (int i = 0; i <= max; i++) { string s; list.Add(cells.TryGetValue(i, out s) ? s : ""); }
                if (list.Any(x => x.Length > 0)) rows.Add(list);
            }
        }
        return rows;
    }

    static XmlDocument LoadEntry(ZipArchive zip, string name) {
        ZipArchiveEntry e = zip.GetEntry(name);
        if (e == null) return null;
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        using (Stream s = e.Open()) using (XmlReader xr = XmlReader.Create(s, settings)) { var x = new XmlDocument(); x.XmlResolver = null; x.Load(xr); return x; }
    }
}

// ------------------------------------------------------------------ network checks
public sealed class LocalInfo {
    public string Name = Environment.MachineName, IP = "", Domain = "", DomainController = "", Account = "";
    public static LocalInfo Get(bool findDc) {
        var li = new LocalInfo();
        try { li.Account = Environment.UserDomainName + "\\" + Environment.UserName; } catch { }
        try {
            // The address used to reach the network (the one a firewall rule needs). UDP: nothing is sent.
            using (var u = new UdpClient()) { u.Connect("10.255.255.255", 9); li.IP = ((IPEndPoint)u.Client.LocalEndPoint).Address.ToString(); }
        } catch { }
        if (li.IP.Length == 0 || li.IP == "0.0.0.0") {
            try { var a = Dns.GetHostAddresses(li.Name).FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(x)); if (a != null) li.IP = a.ToString(); } catch { }
        }
        try { li.Domain = IPGlobalProperties.GetIPGlobalProperties().DomainName ?? ""; } catch { }
        if (findDc) {
            string ls = Environment.GetEnvironmentVariable("LOGONSERVER") ?? "";
            ls = ls.TrimStart('\\');
            if (ls.Length > 0 && !ls.Equals(li.Name, StringComparison.OrdinalIgnoreCase)) li.DomainController = li.Domain.Length > 0 ? ls + "." + li.Domain : ls;
        }
        return li;
    }
}

public sealed class Resolved {
    public string Host, Name, IP = "", Problem = "";
    public bool Ok;
}

public static class NetCheck {
    public static bool IsIPv4(string s) { IPAddress a; return Regex.IsMatch(s, @"^\d{1,3}(\.\d{1,3}){3}$") && IPAddress.TryParse(s, out a); }

    // Name -> IPv4 (async, so a bad name does not hold up the others). An IP gets its name back when DNS has one.
    public static async Task<Resolved> ResolveAsync(string host, int timeoutMs, bool reverse) {
        var r = new Resolved { Host = host, Name = host };
        if (IsIPv4(host)) {
            r.IP = host; r.Ok = true;
            if (reverse) {
                try {
                    Task<IPHostEntry> t = Dns.GetHostEntryAsync(host);
                    if (await Task.WhenAny(t, Task.Delay(timeoutMs)) == t && t.Status == TaskStatus.RanToCompletion && !string.IsNullOrEmpty(t.Result.HostName) && t.Result.HostName != host)
                        r.Name = t.Result.HostName.Split('.')[0].ToUpperInvariant();
                } catch { }
            }
            return r;
        }
        try {
            Task<IPAddress[]> t = Dns.GetHostAddressesAsync(host);
            if (await Task.WhenAny(t, Task.Delay(Math.Max(3000, timeoutMs * 2))) != t) { r.Problem = "DNS lookup timed out"; return r; }
            IPAddress a = t.Result.FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork);
            if (a == null) { r.Problem = "No IPv4 address in DNS"; return r; }
            r.IP = a.ToString(); r.Ok = true;
        } catch { r.Problem = "Name not found in DNS"; }
        return r;
    }

    public static async Task<Probe> TcpAsync(string ip, int port, int timeoutMs) {
        var c = new TcpClient();
        try {
            Task t = c.ConnectAsync(ip, port);
            if (await Task.WhenAny(t, Task.Delay(timeoutMs)) != t) {
                t.ContinueWith(x => { var e = x.Exception; }, TaskContinuationOptions.OnlyOnFaulted).Wait(0);
                return new Probe("Closed", "No answer: blocked by a firewall (or the machine is off)");
            }
            if (t.IsFaulted) {
                Exception e = t.Exception; while (e.InnerException != null) e = e.InnerException;
                var se = e as SocketException;
                if (se != null && se.SocketErrorCode == SocketError.ConnectionRefused) return new Probe("Closed", "Refused: nothing listens on this port (role not on this server), or a firewall rejects it");
                return new Probe("Closed", e.Message);
            }
            return new Probe("Open", "Connected");
        } catch (Exception e) {
            return new Probe("Closed", e.Message);
        } finally { try { c.Close(); } catch { } }
    }

    public static async Task<Probe> PingAsync(string ip, int timeoutMs) {
        using (var p = new Ping()) {
            try {
                PingReply r = await p.SendPingAsync(ip, timeoutMs);
                if (r.Status == IPStatus.Success) return new Probe("Open", "Reply in " + r.RoundtripTime + " ms");
                return new Probe("Closed", "No reply to ping");
            } catch { return new Probe("Closed", "No reply to ping"); }
        }
    }

    // Dynamic RPC ports (49152-65535) cannot be tested one by one: a real WMI call over DCOM tests them.
    // "Access denied" still proves the ports are open (the account has no rights there).
    public static async Task<Probe> WmiAsync(string ip, int timeoutMs) {
        Task<Probe> t = Task.Run(() => {
            try {
                var opt = new ConnectionOptions { Timeout = TimeSpan.FromMilliseconds(timeoutMs), Impersonation = ImpersonationLevel.Impersonate, Authentication = AuthenticationLevel.PacketPrivacy };
                var scope = new ManagementScope("\\\\" + ip + "\\root\\cimv2", opt);
                scope.Connect();
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Caption FROM Win32_OperatingSystem"), new EnumerationOptions { Timeout = TimeSpan.FromMilliseconds(timeoutMs) }))
                using (var res = s.Get()) { foreach (var o in res) { o.Dispose(); } }
                return new Probe("Open", "WMI answered");
            } catch (UnauthorizedAccessException) {
                return new Probe("Open", "Ports open (WMI answered \"access denied\": the account has no rights there)");
            } catch (ManagementException e) {
                if (e.ErrorCode == ManagementStatus.AccessDenied) return new Probe("Open", "Ports open (WMI answered \"access denied\": the account has no rights there)");
                return new Probe("Closed", e.Message.Trim());
            } catch (COMException e) {
                if ((uint)e.ErrorCode == 0x80070005) return new Probe("Open", "Ports open (WMI answered \"access denied\": the account has no rights there)");
                if ((uint)e.ErrorCode == 0x800706BA) return new Probe("Closed", "RPC server unavailable: dynamic RPC ports blocked");
                return new Probe("Closed", e.Message.Trim());
            } catch (Exception e) { return new Probe("Closed", e.Message.Trim()); }
        });
        if (await Task.WhenAny(t, Task.Delay(timeoutMs + 3000)) != t) return new Probe("Closed", "No answer from WMI: dynamic RPC ports blocked");
        return t.Result;
    }
}

// ------------------------------------------------------------------ branding, reports, files
public sealed class Brand {
    public string Company = "", Color = "#1F4E79";
    // branding.json next to the .exe, else the tool's data folder (%ProgramData%\CustomizedPatchingTool).
    public static Brand Load() {
        var b = new Brand();
        foreach (string f in new[] { Path.Combine(Files.ExeFolder, "branding.json"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CustomizedPatchingTool", "branding.json") }) {
            try {
                if (!File.Exists(f)) continue;
                string j = File.ReadAllText(f);
                Match m = Regex.Match(j, "\"Company\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"", RegexOptions.IgnoreCase);
                if (m.Success) b.Company = Regex.Unescape(m.Groups[1].Value);
                m = Regex.Match(j, "\"Color\"\\s*:\\s*\"(#[0-9A-Fa-f]{6})\"", RegexOptions.IgnoreCase);
                if (m.Success) b.Color = m.Groups[1].Value;
                break;
            } catch { }
        }
        return b;
    }
}

public static class Files {
    public static string ExeFolder { get { return Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location); } }

    // Reports next to the checker; where that is not writable, the Desktop. Never the TEMP folder.
    public static string ReportFolder() {
        string r = Path.Combine(ExeFolder, "Reports");
        try {
            Directory.CreateDirectory(r);
            string t = Path.Combine(r, ".write-test");
            File.WriteAllText(t, ""); File.Delete(t);
            return r;
        } catch { }
        string d = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        return string.IsNullOrEmpty(d) ? ExeFolder : d;
    }

    public static void WriteUtf8(string path, string text) { File.WriteAllText(path, text, new UTF8Encoding(true)); }

    public static string Csv(IEnumerable<string[]> rows) {
        var sb = new StringBuilder();
        foreach (string[] r in rows) sb.AppendLine(string.Join(",", r.Select(v => "\"" + (v ?? "").Replace("\"", "\"\"") + "\"")));
        return sb.ToString();
    }

    public static string H(string s) { return WebUtility.HtmlEncode(s ?? ""); }

    public static string SafeName(string s) { return Regex.Replace(s ?? "", @"[^A-Za-z0-9\-_\.]", "_"); }

    public static string ReportCss(string color) {
        return "body{font-family:'Segoe UI',Arial,sans-serif;font-size:13px;color:#1B1F24;margin:32px}h1{color:" + color + ";font-size:22px;margin:0}h2{font-size:15px;margin:22px 0 8px}h3{font-size:14px;margin:16px 0 6px}" +
            ".sub{color:#5F6B7A}.bar{border-bottom:3px solid " + color + ";padding-bottom:10px;margin-bottom:16px}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #E3E6EB;vertical-align:top}" +
            "th{background:#F5F7FA;color:#5F6B7A}.bad{background:#FDE7E5}.c{background:#C42B1C;color:#fff;font-weight:700;border-radius:4px;padding:1px 6px}.o{color:#0F7B3F;font-weight:600}.u{color:#8A95A3}.foot{margin-top:24px;color:#8A95A3;font-size:11.5px}";
    }

    public static bool SetClipboard(string text) {
        for (int i = 0; i < 6; i++) { try { Clipboard.SetText(text); return true; } catch { Thread.Sleep(150); } }
        return false;
    }
}

// ------------------------------------------------------------------ command line
public sealed class Args {
    readonly Dictionary<string, string> d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public Args(string[] a) {
        foreach (string s in a) {
            string x = s.TrimStart('/', '-');
            int i = x.IndexOfAny(new[] { ':', '=' });
            if (i > 0) d[x.Substring(0, i)] = x.Substring(i + 1).Trim('"'); else d[x] = "";
        }
    }
    public bool Has(string k) { return d.ContainsKey(k); }
    public string Get(string k, string def) { string v; return d.TryGetValue(k, out v) ? v : def; }
    public int Int(string k, int def) { int v; return int.TryParse(Get(k, ""), out v) ? v : def; }
}

public static class ConsoleOut {
    [DllImport("kernel32.dll")] static extern bool AttachConsole(int pid);
    [DllImport("kernel32.dll")] static extern bool AllocConsole();
    static bool on;
    // A window program has no console: write to the one it was started from (cmd, PowerShell, SCCM's log).
    public static void Attach() {
        if (on) return; on = true;
        if (!AttachConsole(-1)) return;
        try { var w = new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true }; Console.SetOut(w); } catch { }
        Console.WriteLine();
    }
    public static void Line(string s) { Console.WriteLine(s); }
}

// ------------------------------------------------------------------ window helpers: theme, motion, pictures
public static class Ui {
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int SetCurrentProcessExplicitAppUserModelID(string id);

    // Its own taskbar group and icon (not the main tool's, not a script host's).
    public static void SetAppId(string suffix) { try { SetCurrentProcessExplicitAppUserModelID("MostafaAdelAmin.CustomizedPatchingTool." + suffix); } catch { } }

    // Any error that would end the program: shown in a message (or, in tests, written to the test folder).
    public static void Crash(Exception ex, Args a, string name) {
        string text = name + " stopped: " + ex.GetBaseException().Message + "\n\n" + ex;
        if (a.Has("test")) { try { File.WriteAllText(Path.Combine(a.Get("test", "."), "crash-" + name + ".txt"), text); } catch { } return; }
        try { MessageBox.Show(text, name, MessageBoxButton.OK, MessageBoxImage.Error); } catch { }
    }

    public static bool Motion = true;   // off when Windows "Show animations" is off, or for pictures in tests

    public static Color C(string hex) { return (Color)ColorConverter.ConvertFromString(hex); }
    public static SolidColorBrush B(string hex) { var b = new SolidColorBrush(C(hex)); b.Freeze(); return b; }
    public static SolidColorBrush B(Color c) { var b = new SolidColorBrush(c); b.Freeze(); return b; }
    public static Color Mix(Color a, Color b, double t) { return Color.FromRgb((byte)(a.R + (b.R - a.R) * t), (byte)(a.G + (b.G - a.G) * t), (byte)(a.B + (b.B - a.B) * t)); }

    public static ImageSource AppIcon() {
        try {
            using (var ico = System.Drawing.Icon.ExtractAssociatedIcon(System.Reflection.Assembly.GetExecutingAssembly().Location)) {
                var src = Imaging.CreateBitmapSourceFromHIcon(ico.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions()); src.Freeze(); return src;
            }
        } catch { return null; }
    }

    // Colors, fonts and control styles shared by both checkers. Accent brushes follow branding.json.
    public static ResourceDictionary Theme(Brand brand) {
        var rd = (ResourceDictionary)XamlReader.Parse(ThemeXaml);
        Color acc = C(Regex.IsMatch(brand.Color ?? "", "^#[0-9A-Fa-f]{6}$") ? brand.Color : "#1F4E79");
        double lum = (0.299 * acc.R + 0.587 * acc.G + 0.114 * acc.B) / 255;
        rd["Accent"] = B(acc);
        rd["AccentHover"] = B(Mix(acc, Colors.White, 0.14));
        rd["AccentSoft"] = B(Mix(acc, Colors.White, 0.89));
        rd["AccentMid"] = B(Mix(acc, Colors.White, 0.35));
        rd["AccentText"] = B(lum > 0.6 ? C("#1B2430") : Colors.White);
        rd["Header"] = B(Mix(acc, Colors.Black, 0.36));
        rd["HeaderTile"] = B(Mix(acc, Colors.White, 0.12));
        rd["HeaderSub"] = B(Mix(Mix(acc, Colors.Black, 0.36), Colors.White, 0.62));
        rd["AccentColor"] = acc;
        return rd;
    }

    // ---- motion
    static readonly IEasingFunction Ease = new CubicEase { EasingMode = EasingMode.EaseOut };

    // Cards rise into place when the window opens.
    public static void Rise(UIElement e, int delayMs) {
        if (!Motion) return;
        var tt = new TranslateTransform(0, 14);
        e.RenderTransform = tt; e.Opacity = 0.25;
        var dy = new DoubleAnimation(14, 0, TimeSpan.FromMilliseconds(520)) { BeginTime = TimeSpan.FromMilliseconds(delayMs), EasingFunction = Ease };
        var op = new DoubleAnimation(0.25, 1, TimeSpan.FromMilliseconds(520)) { BeginTime = TimeSpan.FromMilliseconds(delayMs), EasingFunction = Ease };
        dy.Completed += (s, a) => { e.RenderTransform = null; };
        tt.BeginAnimation(TranslateTransform.YProperty, dy);
        e.BeginAnimation(UIElement.OpacityProperty, op);
    }

    public static void Pop(UIElement e, int delayMs) {
        if (!Motion) return;
        var st = new ScaleTransform(0.6, 0.6);
        e.RenderTransformOrigin = new Point(0.5, 0.5); e.RenderTransform = st;
        var a = new DoubleAnimation(0.6, 1, TimeSpan.FromMilliseconds(420)) { BeginTime = TimeSpan.FromMilliseconds(delayMs), EasingFunction = new BackEase { EasingMode = EasingMode.EaseOut, Amplitude = 0.4 } };
        st.BeginAnimation(ScaleTransform.ScaleXProperty, a); st.BeginAnimation(ScaleTransform.ScaleYProperty, a);
    }

    // Numbers on the tiles count up to their value.
    public static void CountTo(TextBlock t, int to, string suffix) {
        int from = 0; int.TryParse((t.Tag as string) ?? "0", out from);
        t.Tag = to.ToString(CultureInfo.InvariantCulture);
        if (!Motion || from == to) { t.Text = to + suffix; return; }
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var timer = new DispatcherTimer(DispatcherPriority.Render) { Interval = TimeSpan.FromMilliseconds(16) };
        timer.Tick += (s, a) => {
            double p = Math.Min(1, sw.ElapsedMilliseconds / 650.0);
            p = 1 - Math.Pow(1 - p, 3);
            t.Text = ((int)Math.Round(from + (to - from) * p)) + suffix;
            if (p >= 1) timer.Stop();
        };
        timer.Start();
    }

    public static void FadeIn(UIElement e, int ms) {
        e.Visibility = Visibility.Visible;
        if (!Motion) { e.Opacity = 1; return; }
        e.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(ms)) { EasingFunction = Ease });
    }

    // A ring that grows and fades, again and again (the "checking" pulse).
    public static void Pulse(UIElement ring, bool on) {
        var st = ring.RenderTransform as ScaleTransform;
        if (st == null) { st = new ScaleTransform(1, 1); ring.RenderTransformOrigin = new Point(0.5, 0.5); ring.RenderTransform = st; }
        if (!on || !Motion) {
            st.BeginAnimation(ScaleTransform.ScaleXProperty, null); st.BeginAnimation(ScaleTransform.ScaleYProperty, null); ring.BeginAnimation(UIElement.OpacityProperty, null);
            ring.Opacity = 0; return;
        }
        var g = new DoubleAnimation(1, 1.9, TimeSpan.FromMilliseconds(1600)) { RepeatBehavior = RepeatBehavior.Forever, EasingFunction = Ease };
        var o = new DoubleAnimation(0.55, 0, TimeSpan.FromMilliseconds(1600)) { RepeatBehavior = RepeatBehavior.Forever };
        st.BeginAnimation(ScaleTransform.ScaleXProperty, g); st.BeginAnimation(ScaleTransform.ScaleYProperty, g); ring.BeginAnimation(UIElement.OpacityProperty, o);
    }

    // Dashes that run along a line (traffic flowing).
    public static void Flow(System.Windows.Shapes.Shape s, bool on, double speedMs) {
        if (!on || !Motion) { s.BeginAnimation(System.Windows.Shapes.Shape.StrokeDashOffsetProperty, null); return; }
        s.BeginAnimation(System.Windows.Shapes.Shape.StrokeDashOffsetProperty, new DoubleAnimation(0, -14, TimeSpan.FromMilliseconds(speedMs)) { RepeatBehavior = RepeatBehavior.Forever });
    }

    // A soft bar that sweeps across while a check runs.
    public static void Sweep(FrameworkElement beam, FrameworkElement track, bool on) {
        var tt = beam.RenderTransform as TranslateTransform;
        if (tt == null) { tt = new TranslateTransform(); beam.RenderTransform = tt; }
        if (!on || !Motion) { tt.BeginAnimation(TranslateTransform.XProperty, null); beam.Visibility = Visibility.Collapsed; return; }
        beam.Visibility = Visibility.Visible;
        double w = Math.Max(80, track.ActualWidth - beam.Width);
        tt.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(0, w, TimeSpan.FromMilliseconds(1300)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut } });
    }

    public static void Spin(UIElement e, bool on) {
        var rt = e.RenderTransform as RotateTransform;
        if (rt == null) { rt = new RotateTransform(); e.RenderTransformOrigin = new Point(0.5, 0.5); e.RenderTransform = rt; }
        if (!on || !Motion) { rt.BeginAnimation(RotateTransform.AngleProperty, null); rt.Angle = 0; return; }
        rt.BeginAnimation(RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromMilliseconds(900)) { RepeatBehavior = RepeatBehavior.Forever });
    }

    public static void SmoothValue(System.Windows.Controls.Primitives.RangeBase bar, double v) {
        if (!Motion) { bar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, null); bar.Value = v; return; }
        bar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, new DoubleAnimation(bar.Value, v, TimeSpan.FromMilliseconds(350)) { EasingFunction = Ease });
    }

    // A PNG of the window's content at the screen's scale (tests, and pictures for the user guide).
    public static void Shot(Window w, string path) {
        var c = (FrameworkElement)w.Content;
        w.UpdateLayout();
        DpiScale dpi = VisualTreeHelper.GetDpi(c);
        var rtb = new RenderTargetBitmap((int)Math.Ceiling(c.ActualWidth * dpi.DpiScaleX), (int)Math.Ceiling(c.ActualHeight * dpi.DpiScaleY), 96 * dpi.DpiScaleX, 96 * dpi.DpiScaleY, PixelFormats.Pbgra32);
        rtb.Render(c);
        var enc = new PngBitmapEncoder(); enc.Frames.Add(BitmapFrame.Create(rtb));
        using (FileStream fs = File.Create(path)) enc.Save(fs);
    }

    // Lets queued work and layout run (tests wait for a check like this, without blocking the window).
    public static void DoEvents() {
        var f = new DispatcherFrame();
        Dispatcher.CurrentDispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() => f.Continue = false));
        Dispatcher.PushFrame(f);
    }

    public static void FitToScreen(Window w) {
        Rect wa = SystemParameters.WorkArea;
        if (w.Height > wa.Height) { w.MinHeight = Math.Min(w.MinHeight, wa.Height); w.Height = wa.Height; }
        if (w.Width > wa.Width) { w.MinWidth = Math.Min(w.MinWidth, wa.Width); w.Width = wa.Width; }
    }

    public static T Find<T>(FrameworkElement root, string name) where T : class {
        var t = root.FindName(name) as T;
        if (t == null) throw new InvalidOperationException("Missing element " + name);
        return t;
    }

    // Line icons (Fluent-style strokes), drawn, no picture files.
    public const string IconClient = "M3,4 H21 V16 H3 Z M8,20 H16 M12,16 V20";
    public const string IconServers = "M3,3 H11 V9 H3 Z M13,15 H21 V21 H13 Z M7,9 V13 H17 V15";
    public const string IconCheck = "M5,12.5 L10,17 L19,7";
    public const string IconCopy = "M8,8 H19 V19 H8 Z M5,15 V5 H15";
    public const string IconSave = "M5,4 H16 L20,8 V20 H5 Z M8,4 V9 H15 V4 M8,20 V14 H17 V20";
    public const string IconOpen = "M4,7 H10 L12,9 H20 V19 H4 Z";
    public const string IconImport = "M12,4 V15 M7.5,10.5 L12,15 L16.5,10.5 M5,19 H19";
    public const string IconPlay = "M8,5 L19,12 L8,19 Z";
    public const string IconStop = "M7,7 H17 V17 H7 Z";
    public const string IconMerge = "M6,4 V10 C6,14 12,14 12,18 V20 M18,4 V10 C18,14 12,14 12,18";
    public const string IconRadar = "M12,12 L19,5 M12,3 A9,9 0 1 0 21,12 M12,7 A5,5 0 1 0 17,12";

    const string ThemeXaml = @"
<ResourceDictionary xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'>
  <SolidColorBrush x:Key='Accent' Color='#1F4E79'/>
  <SolidColorBrush x:Key='AccentHover' Color='#2F6FAE'/>
  <SolidColorBrush x:Key='AccentSoft' Color='#E8F0F8'/>
  <SolidColorBrush x:Key='AccentMid' Color='#7FA1C2'/>
  <SolidColorBrush x:Key='AccentText' Color='#FFFFFF'/>
  <SolidColorBrush x:Key='Header' Color='#14304D'/>
  <SolidColorBrush x:Key='HeaderTile' Color='#2F6FAE'/>
  <SolidColorBrush x:Key='HeaderSub' Color='#A9BCD3'/>
  <SolidColorBrush x:Key='Page' Color='#F4F6F9'/>
  <SolidColorBrush x:Key='Ink' Color='#1B2430'/>
  <SolidColorBrush x:Key='Sub' Color='#5B6675'/>
  <SolidColorBrush x:Key='Line' Color='#E3E8EF'/>
  <SolidColorBrush x:Key='Field' Color='#C9D3E0'/>
  <SolidColorBrush x:Key='OkFg' Color='#1E7A3E'/>
  <SolidColorBrush x:Key='OkBg' Color='#E6F4EA'/>
  <SolidColorBrush x:Key='BadFg' Color='#B42318'/>
  <SolidColorBrush x:Key='BadBg' Color='#FDECEA'/>
  <SolidColorBrush x:Key='WarnFg' Color='#B54708'/>
  <SolidColorBrush x:Key='WarnBg' Color='#FDEBD0'/>
  <FontFamily x:Key='Ui'>Segoe UI Variable Text, Segoe UI</FontFamily>
  <FontFamily x:Key='Mono'>Cascadia Mono, Consolas</FontFamily>

  <Style x:Key='Card' TargetType='Border'>
    <Setter Property='Background' Value='White'/><Setter Property='BorderBrush' Value='{DynamicResource Line}'/>
    <Setter Property='BorderThickness' Value='1'/><Setter Property='CornerRadius' Value='14'/><Setter Property='Padding' Value='16,14'/>
    <Setter Property='Effect'><Setter.Value><DropShadowEffect BlurRadius='18' ShadowDepth='2' Direction='270' Opacity='0.06' Color='#0B1F33'/></Setter.Value></Setter>
  </Style>
  <Style x:Key='H2' TargetType='TextBlock'><Setter Property='FontSize' Value='14'/><Setter Property='FontWeight' Value='SemiBold'/><Setter Property='Foreground' Value='{DynamicResource Ink}'/></Style>
  <Style x:Key='SubText' TargetType='TextBlock'><Setter Property='FontSize' Value='12'/><Setter Property='Foreground' Value='{DynamicResource Sub}'/><Setter Property='TextWrapping' Value='Wrap'/></Style>
  <Style x:Key='Glyph' TargetType='Path'>
    <Setter Property='Width' Value='16'/><Setter Property='Height' Value='16'/><Setter Property='Stretch' Value='Uniform'/>
    <Setter Property='StrokeThickness' Value='1.8'/><Setter Property='StrokeStartLineCap' Value='Round'/><Setter Property='StrokeEndLineCap' Value='Round'/><Setter Property='StrokeLineJoin' Value='Round'/>
    <Setter Property='Stroke' Value='{Binding Foreground, RelativeSource={RelativeSource AncestorType=Control}}'/><Setter Property='Margin' Value='0,0,8,0'/><Setter Property='VerticalAlignment' Value='Center'/>
  </Style>

  <Style TargetType='Button'>
    <Setter Property='Background' Value='White'/><Setter Property='Foreground' Value='{DynamicResource Ink}'/>
    <Setter Property='BorderBrush' Value='{DynamicResource Field}'/><Setter Property='BorderThickness' Value='1'/>
    <Setter Property='Height' Value='36'/><Setter Property='Padding' Value='12,0'/><Setter Property='FontSize' Value='13'/><Setter Property='Cursor' Value='Hand'/>
    <Setter Property='FocusVisualStyle' Value='{x:Null}'/>
    <Setter Property='Template'><Setter.Value>
      <ControlTemplate TargetType='Button'>
        <Border x:Name='b' Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' BorderThickness='{TemplateBinding BorderThickness}' CornerRadius='8' Padding='{TemplateBinding Padding}' RenderTransformOrigin='0.5,0.5'>
          <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Background' Value='{DynamicResource AccentSoft}'/><Setter TargetName='b' Property='BorderBrush' Value='{DynamicResource AccentMid}'/></Trigger>
          <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='b' Property='BorderBrush' Value='{DynamicResource Accent}'/><Setter TargetName='b' Property='BorderThickness' Value='2'/></Trigger>
          <Trigger Property='IsPressed' Value='True'><Setter TargetName='b' Property='RenderTransform'><Setter.Value><ScaleTransform ScaleX='0.97' ScaleY='0.97'/></Setter.Value></Setter></Trigger>
          <Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.45'/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate>
    </Setter.Value></Setter>
  </Style>
  <Style x:Key='Primary' TargetType='Button' BasedOn='{StaticResource {x:Type Button}}'>
    <Setter Property='Background' Value='{DynamicResource Accent}'/><Setter Property='Foreground' Value='{DynamicResource AccentText}'/>
    <Setter Property='BorderThickness' Value='0'/><Setter Property='Height' Value='52'/><Setter Property='FontSize' Value='15'/><Setter Property='FontWeight' Value='SemiBold'/>
    <Setter Property='Template'><Setter.Value>
      <ControlTemplate TargetType='Button'>
        <Border x:Name='b' Background='{TemplateBinding Background}' CornerRadius='10' Padding='{TemplateBinding Padding}' RenderTransformOrigin='0.5,0.5'>
          <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Background' Value='{DynamicResource AccentHover}'/></Trigger>
          <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='b' Property='Background' Value='{DynamicResource AccentHover}'/></Trigger>
          <Trigger Property='IsPressed' Value='True'><Setter TargetName='b' Property='RenderTransform'><Setter.Value><ScaleTransform ScaleX='0.98' ScaleY='0.98'/></Setter.Value></Setter></Trigger>
          <Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.55'/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate>
    </Setter.Value></Setter>
  </Style>
  <Style x:Key='Ghost' TargetType='Button' BasedOn='{StaticResource {x:Type Button}}'>
    <Setter Property='Background' Value='Transparent'/><Setter Property='Foreground' Value='{DynamicResource Accent}'/><Setter Property='BorderBrush' Value='Transparent'/>
  </Style>

  <!-- a port is a chip: ticked = accent colors and a check mark -->
  <Style x:Key='Chip' TargetType='CheckBox'>
    <Setter Property='Margin' Value='0,0,6,6'/><Setter Property='Cursor' Value='Hand'/><Setter Property='FontSize' Value='12'/><Setter Property='FocusVisualStyle' Value='{x:Null}'/>
    <Setter Property='Template'><Setter.Value>
      <ControlTemplate TargetType='CheckBox'>
        <Border x:Name='b' BorderThickness='1' BorderBrush='{DynamicResource Field}' Background='White' CornerRadius='14' Padding='9,5,11,5' MinHeight='28'>
          <StackPanel Orientation='Horizontal'>
            <Path x:Name='m' Data='M1,5 L4.5,8.5 L11,1.5' Stroke='{DynamicResource Accent}' StrokeThickness='1.8' StrokeStartLineCap='Round' StrokeEndLineCap='Round' Width='12' Height='10' Stretch='Uniform' Margin='0,0,6,0' VerticalAlignment='Center' Visibility='Collapsed'/>
            <ContentPresenter x:Name='t' VerticalAlignment='Center' TextElement.Foreground='{DynamicResource Sub}' TextElement.FontWeight='SemiBold'/>
          </StackPanel>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property='IsChecked' Value='True'>
            <Setter TargetName='b' Property='Background' Value='{DynamicResource AccentSoft}'/><Setter TargetName='b' Property='BorderBrush' Value='{DynamicResource AccentSoft}'/>
            <Setter TargetName='m' Property='Visibility' Value='Visible'/><Setter TargetName='t' Property='TextElement.Foreground' Value='{DynamicResource Accent}'/>
          </Trigger>
          <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='BorderBrush' Value='{DynamicResource AccentMid}'/></Trigger>
          <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='b' Property='BorderBrush' Value='{DynamicResource Accent}'/></Trigger>
          <Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.5'/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate>
    </Setter.Value></Setter>
  </Style>
  <!-- a plain tick box with a round-cornered box -->
  <Style x:Key='Tick' TargetType='CheckBox'>
    <Setter Property='Cursor' Value='Hand'/><Setter Property='Foreground' Value='{DynamicResource Ink}'/><Setter Property='FontSize' Value='12.5'/><Setter Property='FocusVisualStyle' Value='{x:Null}'/>
    <Setter Property='Template'><Setter.Value>
      <ControlTemplate TargetType='CheckBox'>
        <Grid Background='Transparent'>
          <Grid.ColumnDefinitions><ColumnDefinition Width='Auto'/><ColumnDefinition Width='*'/></Grid.ColumnDefinitions>
          <Border x:Name='box' Width='18' Height='18' CornerRadius='5' BorderThickness='1.5' BorderBrush='{DynamicResource Field}' Background='White' VerticalAlignment='Top' Margin='0,1,8,0'>
            <Path x:Name='m' Data='M1,5 L4.5,8.5 L11,1.5' Stroke='White' StrokeThickness='2' StrokeStartLineCap='Round' StrokeEndLineCap='Round' Width='11' Height='9' Stretch='Uniform' Visibility='Collapsed'/>
          </Border>
          <ContentPresenter Grid.Column='1' VerticalAlignment='Center'/>
        </Grid>
        <ControlTemplate.Triggers>
          <Trigger Property='IsChecked' Value='True'><Setter TargetName='box' Property='Background' Value='{DynamicResource Accent}'/><Setter TargetName='box' Property='BorderBrush' Value='{DynamicResource Accent}'/><Setter TargetName='m' Property='Visibility' Value='Visible'/></Trigger>
          <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='box' Property='BorderBrush' Value='{DynamicResource Accent}'/></Trigger>
          <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='box' Property='BorderBrush' Value='{DynamicResource Accent}'/></Trigger>
          <Trigger Property='IsEnabled' Value='False'><Setter Property='Opacity' Value='0.5'/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate>
    </Setter.Value></Setter>
  </Style>
  <Style x:Key='FieldBox' TargetType='TextBox'>
    <Setter Property='BorderBrush' Value='{DynamicResource Field}'/><Setter Property='BorderThickness' Value='1'/><Setter Property='Background' Value='White'/>
    <Setter Property='Padding' Value='6,5'/><Setter Property='FontFamily' Value='{DynamicResource Mono}'/><Setter Property='FontSize' Value='13'/>
    <Setter Property='Template'><Setter.Value>
      <ControlTemplate TargetType='TextBox'>
        <Border x:Name='b' Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' BorderThickness='{TemplateBinding BorderThickness}' CornerRadius='8'>
          <ScrollViewer x:Name='PART_ContentHost' Margin='{TemplateBinding Padding}'/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='BorderBrush' Value='{DynamicResource AccentMid}'/></Trigger>
          <Trigger Property='IsKeyboardFocusWithin' Value='True'><Setter TargetName='b' Property='BorderBrush' Value='{DynamicResource Accent}'/><Setter TargetName='b' Property='BorderThickness' Value='2'/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate>
    </Setter.Value></Setter>
  </Style>
  <Style x:Key='Radio' TargetType='RadioButton'>
    <Setter Property='Cursor' Value='Hand'/><Setter Property='FontSize' Value='12.5'/><Setter Property='Foreground' Value='{DynamicResource Ink}'/><Setter Property='FocusVisualStyle' Value='{x:Null}'/>
    <Setter Property='Template'><Setter.Value>
      <ControlTemplate TargetType='RadioButton'>
        <Grid Background='Transparent'>
          <Grid.ColumnDefinitions><ColumnDefinition Width='Auto'/><ColumnDefinition Width='*'/></Grid.ColumnDefinitions>
          <Grid Width='18' Height='18' Margin='0,1,8,0' VerticalAlignment='Top'>
            <Ellipse x:Name='o' Stroke='{DynamicResource Field}' StrokeThickness='1.5' Fill='White'/>
            <Ellipse x:Name='d' Width='8' Height='8' Fill='{DynamicResource Accent}' Visibility='Collapsed'/>
          </Grid>
          <ContentPresenter Grid.Column='1' VerticalAlignment='Center'/>
        </Grid>
        <ControlTemplate.Triggers>
          <Trigger Property='IsChecked' Value='True'><Setter TargetName='o' Property='Stroke' Value='{DynamicResource Accent}'/><Setter TargetName='d' Property='Visibility' Value='Visible'/></Trigger>
          <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='o' Property='Stroke' Value='{DynamicResource Accent}'/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate>
    </Setter.Value></Setter>
  </Style>
  <Style x:Key='Thin' TargetType='ProgressBar'>
    <Setter Property='Height' Value='4'/><Setter Property='Foreground' Value='{DynamicResource Accent}'/><Setter Property='Background' Value='{DynamicResource Line}'/><Setter Property='BorderThickness' Value='0'/>
    <Setter Property='Template'><Setter.Value>
      <ControlTemplate TargetType='ProgressBar'>
        <Grid>
          <Border x:Name='PART_Track' Background='{TemplateBinding Background}' CornerRadius='2'/>
          <Border x:Name='PART_Indicator' Background='{TemplateBinding Foreground}' CornerRadius='2' HorizontalAlignment='Left'/>
        </Grid>
      </ControlTemplate>
    </Setter.Value></Setter>
  </Style>
  <Style TargetType='ToolTip'>
    <Setter Property='Background' Value='#1B2430'/><Setter Property='Foreground' Value='White'/><Setter Property='BorderThickness' Value='0'/><Setter Property='Padding' Value='10,6'/><Setter Property='MaxWidth' Value='440'/>
    <Setter Property='ContentTemplate'><Setter.Value><DataTemplate><TextBlock Text='{Binding}' TextWrapping='Wrap'/></DataTemplate></Setter.Value></Setter>
  </Style>
  <!-- thin modern scroll bars -->
  <Style x:Key='SbPage' TargetType='RepeatButton'>
    <Setter Property='Focusable' Value='False'/><Setter Property='IsTabStop' Value='False'/>
    <Setter Property='Template'><Setter.Value><ControlTemplate TargetType='RepeatButton'><Border Background='Transparent'/></ControlTemplate></Setter.Value></Setter>
  </Style>
  <Style x:Key='SbThumb' TargetType='Thumb'>
    <Setter Property='Focusable' Value='False'/><Setter Property='IsTabStop' Value='False'/>
    <Setter Property='Template'><Setter.Value>
      <ControlTemplate TargetType='Thumb'>
        <Border x:Name='t' CornerRadius='4' Background='#C3CCD8' Margin='2'/>
        <ControlTemplate.Triggers>
          <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='t' Property='Background' Value='#97A6B8'/></Trigger>
          <Trigger Property='IsDragging' Value='True'><Setter TargetName='t' Property='Background' Value='#7F8FA3'/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate>
    </Setter.Value></Setter>
  </Style>
  <ControlTemplate x:Key='VSb' TargetType='ScrollBar'>
    <Track x:Name='PART_Track' IsDirectionReversed='True'>
      <Track.DecreaseRepeatButton><RepeatButton Style='{StaticResource SbPage}' Command='ScrollBar.PageUpCommand'/></Track.DecreaseRepeatButton>
      <Track.IncreaseRepeatButton><RepeatButton Style='{StaticResource SbPage}' Command='ScrollBar.PageDownCommand'/></Track.IncreaseRepeatButton>
      <Track.Thumb><Thumb Style='{StaticResource SbThumb}'/></Track.Thumb>
    </Track>
  </ControlTemplate>
  <ControlTemplate x:Key='HSb' TargetType='ScrollBar'>
    <Track x:Name='PART_Track' IsDirectionReversed='False'>
      <Track.DecreaseRepeatButton><RepeatButton Style='{StaticResource SbPage}' Command='ScrollBar.PageLeftCommand'/></Track.DecreaseRepeatButton>
      <Track.IncreaseRepeatButton><RepeatButton Style='{StaticResource SbPage}' Command='ScrollBar.PageRightCommand'/></Track.IncreaseRepeatButton>
      <Track.Thumb><Thumb Style='{StaticResource SbThumb}'/></Track.Thumb>
    </Track>
  </ControlTemplate>
  <Style TargetType='ScrollBar'>
    <Setter Property='Background' Value='Transparent'/><Setter Property='Width' Value='10'/><Setter Property='MinWidth' Value='10'/><Setter Property='Template' Value='{StaticResource VSb}'/>
    <Style.Triggers>
      <Trigger Property='Orientation' Value='Horizontal'><Setter Property='Width' Value='Auto'/><Setter Property='MinWidth' Value='0'/><Setter Property='Height' Value='10'/><Setter Property='MinHeight' Value='10'/><Setter Property='Template' Value='{StaticResource HSb}'/></Trigger>
    </Style.Triggers>
  </Style>
</ResourceDictionary>";
}
}
