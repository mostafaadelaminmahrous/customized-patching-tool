// SCCM to Agent Port Checker (SccmToAgentPortChecker.exe): run it ON THE SCCM SERVER (site server, MP, DP).
// Enter or import the agents (names or IPs); it checks, from this server, every port SCCM needs to reach
// each agent: 445, 135, the dynamic RPC range (a real WMI call), 2701, 3389, 5985, ping, optionally 80/443.
// Closed ports are red, with an HTML/CSV report and ticket text for the security team.
// Several SCCM servers: run it on each one, then "Add results from another server" merges their CSV
// reports, so one ticket covers every server.
//
//   SccmToAgentPortChecker.exe                                     window
//   SccmToAgentPortChecker.exe /agents:WS01,10.20.5.22             window, with these agents filled in
//   SccmToAgentPortChecker.exe /nogui /agents:WS01,WS02 [/agentfile:list.xlsx] [/out:folder] [/timeout:2000] [/ports:445,135,RPC]
//       checks and saves the report; exit code 0 all open, 1 something closed, 2 error
// One file, no install, no PowerShell, no remoting: everything is tested from the computer it runs on.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Shapes;
using Cpt.Ports;
using Path = System.Windows.Shapes.Path;

[assembly: AssemblyTitle("SCCM to Agent Port Checker")]
[assembly: AssemblyProduct("Customized Patching Tool")]
[assembly: AssemblyCompany("Mostafa Adel Amin")]
[assembly: AssemblyDescription("Checks, from the SCCM server, the ports SCCM needs to reach each agent, and writes a report for a firewall ticket.")]
[assembly: AssemblyCopyright("Developed by Mostafa Adel Amin")]
[assembly: AssemblyVersion("2.0.0.0")]
[assembly: AssemblyFileVersion("2.0.0.0")]

namespace Cpt.Ports.Sccm {

public sealed class HostRow {
    public string Host, Name, IP = "", Problem = "", From, FromIP;
    public bool Resolved;
    public Dictionary<string, Probe> Ports = new Dictionary<string, Probe>();
}

public sealed class Verdict { public string Text, Level; public List<PortDef> Closed = new List<PortDef>(); }

public static class Engine {
    public static readonly List<PortDef> Ports = new List<PortDef> {
        new PortDef("445", PortKind.Tcp, 445, "TCP 445", "SMB", "", "SMB: client push installation (copies ccmsetup to ADMIN$) and file copy to the client", true),
        new PortDef("135", PortKind.Tcp, 135, "TCP 135", "RPC", "", "RPC endpoint mapper: client push installation, WMI, remote tools", true),
        new PortDef("RPC", PortKind.Wmi, 0, "TCP 49152-65535", "RPC dyn.", "", "RPC dynamic ports: WMI and DCOM after the endpoint mapper (client push, client health checks)", true),
        new PortDef("2701", PortKind.Tcp, 2701, "TCP 2701", "Remote Control", "", "SCCM Remote Control (console Start > Remote Control)", true),
        new PortDef("3389", PortKind.Tcp, 3389, "TCP 3389", "RDP", "", "Remote Desktop and Remote Assistance started from the SCCM console", true),
        new PortDef("5985", PortKind.Tcp, 5985, "TCP 5985", "WinRM", "", "WinRM (PowerShell remoting): remote checks and repairs from the SCCM server", true),
        new PortDef("80", PortKind.Tcp, 80, "TCP 80", "HTTP", "", "HTTP on the client: peer cache source and BranchCache (only if you use them)", false),
        new PortDef("443", PortKind.Tcp, 443, "TCP 443", "HTTPS", "", "HTTPS on the client: peer cache source (only if you use it)", false),
        new PortDef("Ping", PortKind.Icmp, 0, "ICMP", "Ping", "", "Ping: the console and client push check that the client is online", true),
    };

    public static List<PortDef> Pick(string keys) {
        if (string.IsNullOrEmpty(keys)) return Ports.Where(p => p.Default).ToList();
        var k = new HashSet<string>(keys.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries), StringComparer.OrdinalIgnoreCase);
        return Ports.Where(p => k.Contains(p.Key)).ToList();
    }

    // One batch: names first, then every TCP connect and ping at once, then the WMI calls (only where 135 answered).
    public static async Task<List<HostRow>> Check(List<string> hosts, List<PortDef> ports, int timeoutMs, LocalInfo li) {
        var res = await Task.WhenAll(hosts.Select(h => NetCheck.ResolveAsync(h, timeoutMs, true)));
        var rows = res.Select(r => new HostRow { Host = r.Host, Name = r.Name, IP = r.IP, Resolved = r.Ok, Problem = r.Problem, From = li.Name, FromIP = li.IP }).ToList();
        var work = new List<Task>();
        foreach (HostRow h in rows.Where(x => x.Resolved)) {
            HostRow hr = h;
            foreach (PortDef p in ports.Where(x => x.Kind != PortKind.Wmi)) {
                PortDef pp = p;
                Task<Probe> t = p.Kind == PortKind.Icmp ? NetCheck.PingAsync(h.IP, timeoutMs) : NetCheck.TcpAsync(h.IP, p.Port, timeoutMs);
                work.Add(t.ContinueWith(x => { lock (hr.Ports) hr.Ports[pp.Key] = x.Result; }));
            }
        }
        await Task.WhenAll(work);
        if (ports.Any(p => p.Kind == PortKind.Wmi)) {
            var wmi = new List<Task>();
            foreach (HostRow h in rows.Where(x => x.Resolved)) {
                HostRow hr = h;
                Probe epm;
                if (h.Ports.TryGetValue("135", out epm) && epm.Status != "Open") { h.Ports["RPC"] = new Probe("Closed", "Not tested: TCP 135 is closed"); continue; }
                wmi.Add(NetCheck.WmiAsync(h.IP, Math.Max(8000, timeoutMs * 4)).ContinueWith(x => { lock (hr.Ports) hr.Ports["RPC"] = x.Result; }));
            }
            await Task.WhenAll(wmi);
        }
        foreach (HostRow h in rows.Where(x => !x.Resolved)) foreach (PortDef p in ports) h.Ports[p.Key] = new Probe("Unknown", h.Problem);
        return rows;
    }

    public static Verdict Judge(HostRow r, List<PortDef> ports) {
        if (!r.Resolved) return new Verdict { Text = r.Problem.Length > 0 ? r.Problem : "Name not found", Level = "Unknown" };
        var tested = ports.Where(p => r.Ports.ContainsKey(p.Key)).ToList();
        var closed = tested.Where(p => r.Ports[p.Key].Status == "Closed").ToList();
        if (tested.Count > 0 && closed.Count == tested.Count) return new Verdict { Text = "Offline (nothing answers)", Level = "Offline", Closed = closed };
        if (closed.Count > 0) return new Verdict { Text = closed.Count + " closed", Level = "Bad", Closed = closed };
        return new Verdict { Text = "All open", Level = "Ok" };
    }

    public sealed class Line { public string Source, SourceIP, Destination, DestinationIP, Port, Purpose, Detail; }

    // One line per closed port (offline machines are left out: there is nothing for the firewall team to open).
    public static List<Line> TicketLines(List<HostRow> rows, List<PortDef> ports) {
        var l = new List<Line>();
        foreach (HostRow r in rows) {
            Verdict v = Judge(r, ports);
            if (v.Level != "Bad") continue;
            foreach (PortDef p in v.Closed) l.Add(new Line { Source = r.From, SourceIP = r.FromIP, Destination = r.Name, DestinationIP = r.IP, Port = p.Label, Purpose = p.Purpose, Detail = r.Ports[p.Key].Detail });
        }
        return l;
    }

    public static string Ticket(List<HostRow> rows, List<PortDef> ports) {
        var lines = TicketLines(rows, ports);
        if (lines.Count == 0) return "All tested SCCM ports are open. Nothing to request." + Environment.NewLine;
        var sb = new StringBuilder();
        if (lines.Select(x => x.Source).Distinct().Count() > 1) {
            sb.AppendLine("Please open the following ports from the SCCM servers to the clients below. They are needed by Microsoft Configuration Manager (SCCM).");
            sb.AppendLine();
            sb.AppendLine(string.Format("{0,-20} {1,-16} {2,-22} {3,-16} {4,-18} {5}", "Source", "Source IP", "Destination", "Destination IP", "Port", "Used by SCCM for"));
            foreach (Line x in lines) sb.AppendLine(string.Format("{0,-20} {1,-16} {2,-22} {3,-16} {4,-18} {5}", x.Source, x.SourceIP, x.Destination, x.DestinationIP, x.Port, x.Purpose));
        } else {
            sb.AppendLine("Please open the following ports from the SCCM server " + lines[0].Source + " (" + lines[0].SourceIP + ") to the clients below. They are needed by Microsoft Configuration Manager (SCCM).");
            sb.AppendLine();
            sb.AppendLine(string.Format("{0,-22} {1,-16} {2,-18} {3}", "Destination", "Destination IP", "Port", "Used by SCCM for"));
            foreach (Line x in lines) sb.AppendLine(string.Format("{0,-22} {1,-16} {2,-18} {3}", x.Destination, x.DestinationIP, x.Port, x.Purpose));
        }
        sb.AppendLine();
        sb.AppendLine("Port list: Microsoft Learn, \"Ports used in Configuration Manager\".");
        return sb.ToString();
    }

    public static string Html(List<HostRow> rows, List<PortDef> ports, Brand b) {
        Func<string, string> e = Files.H;
        var lines = TicketLines(rows, ports);
        int bad = rows.Count(r => Judge(r, ports).Level == "Bad");
        var froms = rows.Select(r => "<b>" + e(r.From) + "</b> &middot; " + e(r.FromIP)).Distinct().ToList();
        bool multi = froms.Count > 1;
        var sb = new StringBuilder();
        sb.Append("<!doctype html><html><head><meta charset='utf-8'><title>SCCM port check report</title><style>" + Files.ReportCss(b.Color) + "</style></head><body>");
        sb.Append("<div class='bar'><h1>SCCM port check report</h1><div class='sub'>" + e(b.Company) + (b.Company.Length > 0 ? " &middot; " : "") + DateTime.Now.ToString("d MMM yyyy HH:mm") + " &middot; SCCM server to clients</div></div>");
        sb.Append("<table style='width:auto'><tr><td class='u'>Tested from</td><td>" + string.Join("<br>", froms) + "</td></tr><tr><td class='u'>Clients</td><td>" + rows.Select(r => r.Name).Distinct().Count() + "</td></tr><tr><td class='u'>Result</td><td>");
        sb.Append(bad > 0 ? "<b style='color:#C42B1C'>" + bad + " client(s) with closed ports</b>, " + lines.Count + " rule(s) to open" : "<b class='o'>All tested ports are open</b>");
        sb.Append("</td></tr></table>");
        if (lines.Count > 0) {
            sb.Append("<h2>Ports to open (SCCM server &rarr; client)</h2><table><tr><th>Source</th><th>Source IP</th><th>Destination</th><th>Destination IP</th><th>Port</th><th>Used by SCCM for</th><th>What happened</th></tr>");
            foreach (Line x in lines) sb.Append("<tr class='bad'><td>" + e(x.Source) + "</td><td>" + e(x.SourceIP) + "</td><td>" + e(x.Destination) + "</td><td>" + e(x.DestinationIP) + "</td><td><b>" + e(x.Port) + "</b></td><td>" + e(x.Purpose) + "</td><td class='u'>" + e(x.Detail) + "</td></tr>");
            sb.Append("</table>");
        }
        sb.Append("<h2>All clients</h2><table><tr>" + (multi ? "<th>From</th>" : "") + "<th>Client</th><th>IP</th>");
        foreach (PortDef p in ports) sb.Append("<th>" + e(p.Label) + "</th>");
        sb.Append("<th>Result</th></tr>");
        foreach (HostRow r in rows) {
            Verdict v = Judge(r, ports);
            sb.Append("<tr>" + (multi ? "<td>" + e(r.From) + "</td>" : "") + "<td><b>" + e(r.Name) + "</b></td><td>" + e(r.IP) + "</td>");
            foreach (PortDef p in ports) {
                Probe s;
                string cell = !r.Ports.TryGetValue(p.Key, out s) ? "<span class='u'>-</span>" : s.Status == "Open" ? "<span class='o'>Open</span>" : s.Status == "Closed" ? "<span class='c' title='" + e(s.Detail) + "'>Closed</span>" : "<span class='u'>?</span>";
                sb.Append("<td>" + cell + "</td>");
            }
            sb.Append("<td>" + e(v.Text) + "</td></tr>");
        }
        sb.Append("</table><h2>What each port is for</h2><table><tr><th>Port</th><th>Used by SCCM for</th></tr>");
        foreach (PortDef p in ports) sb.Append("<tr><td><b>" + e(p.Label) + "</b></td><td>" + e(p.Purpose) + "</td></tr>");
        sb.Append("</table><div class='foot'>Port list based on Microsoft Learn &quot;Ports used in Configuration Manager&quot;. Generated by SCCM to Agent Port Checker (Customized Patching Tool) &middot; Developed by Mostafa Adel Amin</div></body></html>");
        return sb.ToString();
    }

    public static readonly string[] CsvHeader = { "Source", "SourceIP", "Destination", "DestinationIP", "Port", "Status", "Detail", "UsedFor" };

    public static string Save(List<HostRow> rows, List<PortDef> ports, Brand b, string folder, LocalInfo li) {
        if (string.IsNullOrEmpty(folder)) folder = Files.ReportFolder();
        Directory.CreateDirectory(folder);
        string bas = System.IO.Path.Combine(folder, "SCCM-to-Agent-Ports-" + Files.SafeName(li.Name) + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
        Files.WriteUtf8(bas + ".html", Html(rows, ports, b));
        var csv = new List<string[]> { CsvHeader };
        foreach (HostRow r in rows) foreach (PortDef p in ports) {
            Probe s; bool has = r.Ports.TryGetValue(p.Key, out s);
            csv.Add(new[] { r.From, r.FromIP, r.Name, r.IP, p.Label, has ? s.Status : "Not tested", has ? s.Detail : "", p.Purpose });
        }
        Files.WriteUtf8(bas + ".csv", Files.Csv(csv));
        Files.WriteUtf8(bas + ".txt", Ticket(rows, ports));
        return bas + ".html";
    }

    // Reads a CSV report this checker saved on another SCCM server.
    public static List<HostRow> LoadCsv(string path) {
        var t = HostList.ReadCsv(File.ReadAllText(path));
        if (t.Count < 2) throw new InvalidDataException("The file has no results.");
        var h = t[0].Select(x => x.Trim()).ToList();
        Func<string, int> col = n => h.FindIndex(x => x.Equals(n, StringComparison.OrdinalIgnoreCase));
        int cS = col("Source"), cSI = col("SourceIP"), cD = col("Destination"), cDI = col("DestinationIP"), cP = col("Port"), cSt = col("Status"), cDe = col("Detail");
        if (cS < 0 || cD < 0 || cP < 0 || cSt < 0) throw new InvalidDataException("This is not a CSV report of the SCCM to Agent Port Checker (columns Source, Destination, Port, Status).");
        var byLabel = Ports.ToDictionary(p => p.Label, p => p, StringComparer.OrdinalIgnoreCase);
        var map = new Dictionary<string, HostRow>(StringComparer.OrdinalIgnoreCase); var order = new List<HostRow>();
        Func<List<string>, int, string> g = (r, i) => i >= 0 && i < r.Count ? r[i] : "";
        for (int i = 1; i < t.Count; i++) {
            var r = t[i]; PortDef p;
            if (!byLabel.TryGetValue(g(r, cP), out p)) continue;
            string key = g(r, cS) + "|" + g(r, cD);
            HostRow hr;
            if (!map.TryGetValue(key, out hr)) {
                hr = new HostRow { From = g(r, cS), FromIP = g(r, cSI), Host = g(r, cD), Name = g(r, cD), IP = g(r, cDI) };
                hr.Resolved = hr.IP.Length > 0;
                map[key] = hr; order.Add(hr);
            }
            string st = g(r, cSt);
            if (st == "Open" || st == "Closed" || st == "Unknown") hr.Ports[p.Key] = new Probe(st, g(r, cDe));
            if (!hr.Resolved && hr.Problem.Length == 0) hr.Problem = g(r, cDe);
        }
        return order;
    }
}

public sealed class Cell {
    public string T { get; set; }
    public Brush Fg { get; set; }
    public Brush Bg { get; set; }
    public string Tip { get; set; }
    public bool Fresh { get; set; }
}

public sealed class AgentItem {
    public string Name { get; set; }
    public string Sub { get; set; }
    public List<Cell> Cells { get; set; }
    public string Verdict { get; set; }
    public Brush VFg { get; set; }
    public Brush VBg { get; set; }
    public string Tip { get; set; }
}

public static class Program {
    [STAThread]
    public static int Main(string[] argv) {
        var a = new Args(argv);
        var hosts = HostList.Parse(a.Get("agents", "").Replace(',', '\n'));
        try { if (a.Has("agentfile")) hosts.AddRange(HostList.Import(a.Get("agentfile", ""))); } catch (Exception ex) { if (a.Has("nogui")) { ConsoleOut.Attach(); ConsoleOut.Line("Could not read the agent file: " + ex.Message); return 2; } }
        hosts = HostList.Parse(string.Join("\n", hosts));
        if (a.Has("nogui")) return Cli(a, hosts);
        Ui.SetAppId("SccmPorts");
        Ui.Motion = SystemParameters.ClientAreaAnimation && (!a.Has("test") || a.Has("motion"));
        var app = new Application { ShutdownMode = ShutdownMode.OnMainWindowClose };
        app.DispatcherUnhandledException += (s, e) => { e.Handled = true; Ui.Crash(e.Exception, a, "SccmToAgentPortChecker"); app.Shutdown(4); };
        try {
            var w = new MainWindow(a, hosts);
            app.Run(w);
            return w.ExitCode;
        } catch (Exception ex) { Ui.Crash(ex, a, "SccmToAgentPortChecker"); return 4; }
    }

    static int Cli(Args a, List<string> hosts) {
        ConsoleOut.Attach();
        try {
            if (hosts.Count == 0) { ConsoleOut.Line("Give at least one agent: /agents:WS01,10.20.5.22 or /agentfile:agents.txt"); return 2; }
            var li = LocalInfo.Get(false);
            var ports = Engine.Pick(a.Get("ports", ""));
            ConsoleOut.Line("SCCM to Agent Port Checker - checking " + hosts.Count + " agent(s) from " + li.Name + " (" + li.IP + ")...");
            var rows = new List<HostRow>();
            for (int i = 0; i < hosts.Count; i += 25) rows.AddRange(Engine.Check(hosts.Skip(i).Take(25).ToList(), ports, a.Int("timeout", 2000), li).Result);
            foreach (HostRow r in rows) ConsoleOut.Line(string.Format("{0,-24} {1,-16} {2}", r.Name, r.IP, Engine.Judge(r, ports).Text));
            string f = Engine.Save(rows, ports, Brand.Load(), a.Get("out", ""), li);
            ConsoleOut.Line("Report: " + f);
            return Engine.TicketLines(rows, ports).Count > 0 ? 1 : 0;
        } catch (Exception ex) { ConsoleOut.Line("Error: " + ex.GetBaseException().Message); return 2; }
    }
}

public sealed class MainWindow : Window {
    public int ExitCode;
    readonly Args args;
    readonly Brand brand = Brand.Load();
    readonly LocalInfo local;
    readonly FrameworkElement root;
    readonly Dictionary<string, CheckBox> chips = new Dictionary<string, CheckBox>();
    List<HostRow> rows = new List<HostRow>(), imported = new List<HostRow>();
    List<PortDef> ports = Engine.Ports.Where(p => p.Default).ToList();
    string saved;
    bool busy, cancel;
    TextBox hostBox, ticketBox; WrapPanel portPanel; ComboBox cmbTimeout; CheckBox chkClosed;
    Button btnRun, btnCopy, btnSave, btnOpen, btnFolder, btnMerge, btnUnmerge;
    TextBlock runText, countText, sumText, savedText, numAgents, numOk, numBad, numOff, fromName, fromMore, footLeft, mergeText, emptyText;
    Border sumBox; Grid gridHead; ListBox list; ProgressBar progress; Ellipse headRing; Path runIcon; Rectangle beam; FrameworkElement gridArea;

    public MainWindow(Args a, List<string> hosts) {
        args = a;
        local = LocalInfo.Get(false);
        Title = "SCCM to Agent Port Checker";
        Width = 1280; Height = 820; MinWidth = 1000; MinHeight = 640;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        UseLayoutRounding = true;
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display);
        Resources.MergedDictionaries.Add(Ui.Theme(brand));
        FontFamily = (FontFamily)Resources["Ui"]; FontSize = 13;
        Background = (Brush)Resources["Page"]; Foreground = (Brush)Resources["Ink"];
        ImageSource ico = Ui.AppIcon(); if (ico != null) Icon = ico;
        root = (FrameworkElement)XamlReader.Parse(Xaml);
        Content = root;
        Bind();
        hostBox.Text = string.Join("\r\n", hosts);
        string only = a.Get("ports", "");
        var start = only.Length > 0 ? Engine.Pick(only).Select(p => p.Key).ToList() : null;
        foreach (PortDef p in Engine.Ports) {
            var cb = new CheckBox { Content = p.Kind == PortKind.Tcp ? p.Port + " " + p.Name : (p.Kind == PortKind.Wmi ? "RPC dynamic" : "Ping"), IsChecked = start != null ? start.Contains(p.Key) : p.Default, ToolTip = p.Label + ": " + p.Purpose };
            cb.SetResourceReference(StyleProperty, "Chip");
            portPanel.Children.Add(cb); chips[p.Key] = cb;
        }
        foreach (string t in new[] { "1 s", "2 s", "3 s", "5 s", "10 s" }) cmbTimeout.Items.Add(t);
        int to = a.Int("timeout", 2000);
        cmbTimeout.SelectedIndex = to <= 1000 ? 0 : to <= 2000 ? 1 : to <= 3000 ? 2 : to <= 5000 ? 3 : 4;
        fromName.Text = local.Name + (local.IP.Length > 0 ? "  ·  " + local.IP : "");
        fromMore.Text = local.Account;
        if (brand.Company.Length > 0) footLeft.Text = brand.Company;
        Ui.FitToScreen(this);
        UpdateCount();
        BuildHead();
        Loaded += (s, e) => {
            int i = 0;
            foreach (string n in new[] { "CardAgents", "CardPorts", "CardMerge", "BtnRun", "Tiles", "CardGrid", "CardTicket" }) Ui.Rise(Ui.Find<UIElement>(root, n), 60 * i++);
        };
        if (a.Has("test")) {
            WindowStartupLocation = WindowStartupLocation.Manual; Left = -6000; Top = 0; ShowInTaskbar = false;
            string size = a.Get("size", ""); if (size.Contains("x")) { Width = double.Parse(size.Split('x')[0]); Height = double.Parse(size.Split('x')[1]); }
            ContentRendered += async (s, e) => await RunTest();
        }
    }

    void Bind() {
        Func<string, object> f = n => { object o = root.FindName(n); if (o == null) throw new InvalidOperationException("Missing " + n); return o; };
        hostBox = (TextBox)f("HostBox"); ticketBox = (TextBox)f("TicketBox"); portPanel = (WrapPanel)f("PortPanel"); cmbTimeout = (ComboBox)f("CmbTimeout"); chkClosed = (CheckBox)f("ChkClosed");
        btnRun = (Button)f("BtnRun"); btnCopy = (Button)f("BtnCopy"); btnSave = (Button)f("BtnSave"); btnOpen = (Button)f("BtnOpen"); btnFolder = (Button)f("BtnFolder");
        btnMerge = (Button)f("BtnMerge"); btnUnmerge = (Button)f("BtnUnmerge");
        runText = (TextBlock)f("RunText"); countText = (TextBlock)f("CountText"); sumText = (TextBlock)f("SumText"); savedText = (TextBlock)f("SavedText");
        numAgents = (TextBlock)f("NumAgents"); numOk = (TextBlock)f("NumOk"); numBad = (TextBlock)f("NumBad"); numOff = (TextBlock)f("NumOff");
        fromName = (TextBlock)f("FromName"); fromMore = (TextBlock)f("FromMore"); footLeft = (TextBlock)f("FootLeft"); mergeText = (TextBlock)f("MergeText"); emptyText = (TextBlock)f("EmptyText");
        sumBox = (Border)f("SumBox"); gridHead = (Grid)f("GridHead"); list = (ListBox)f("Agents"); progress = (ProgressBar)f("Progress");
        headRing = (Ellipse)f("HeadRing"); runIcon = (Path)f("RunIcon"); beam = (Rectangle)f("Beam"); gridArea = (FrameworkElement)f("GridArea");
        hostBox.TextChanged += (s, e) => UpdateCount();
        ((Button)f("BtnImport")).Click += (s, e) => Import();
        ((Button)f("BtnClear")).Click += (s, e) => { hostBox.Clear(); hostBox.Focus(); };
        btnRun.Click += async (s, e) => { if (busy) { cancel = true; runText.Text = "Stopping..."; return; } await Run(); };
        chkClosed.Click += (s, e) => ShowRows(false);
        btnMerge.Click += (s, e) => Merge();
        btnUnmerge.Click += (s, e) => { imported.Clear(); UpdateMerge(); ShowAll(false); };
        btnCopy.Click += (s, e) => {
            bool ok = Files.SetClipboard(ticketBox.Text);
            if (ok) savedText.Text = "Ticket text copied. Paste it into the ticket for the security team.";
            else { ticketBox.Focus(); ticketBox.SelectAll(); savedText.Text = "Another program holds the clipboard: the text is selected, press Ctrl+C."; }
        };
        btnSave.Click += (s, e) => {
            var d = new System.Windows.Forms.FolderBrowserDialog { Description = "Save the report (HTML, CSV and ticket text) to this folder" };
            if (d.ShowDialog() != System.Windows.Forms.DialogResult.OK) return;
            try { saved = Engine.Save(AllRows(), ports, brand, d.SelectedPath, local); savedText.Text = "Report saved: " + saved; btnOpen.IsEnabled = btnFolder.IsEnabled = true; }
            catch (Exception ex) { savedText.Text = "Not saved: " + ex.Message; }
        };
        btnOpen.Click += (s, e) => { if (saved != null) try { Process.Start(saved); } catch { } };
        btnFolder.Click += (s, e) => { if (saved != null) try { Process.Start("explorer.exe", "/select,\"" + saved + "\""); } catch { } };
        root.PreviewKeyDown += async (s, e) => { if (!busy && (e.Key == Key.F5 || (e.Key == Key.Enter && Keyboard.Modifiers == ModifierKeys.Control))) { e.Handled = true; await Run(); } };
    }

    int Timeout() { return new[] { 1000, 2000, 3000, 5000, 10000 }[Math.Max(0, cmbTimeout.SelectedIndex)]; }
    void UpdateCount() { int n = HostList.Parse(hostBox.Text).Count; countText.Text = n == 1 ? "1 agent" : n + " agents"; }
    List<HostRow> AllRows() { return rows.Concat(imported).ToList(); }

    void Import() {
        var d = new Microsoft.Win32.OpenFileDialog { Filter = "Machine lists (*.txt;*.csv;*.xlsx)|*.txt;*.csv;*.xlsx|All files (*.*)|*.*", Title = "Import a list of agents" };
        if (d.ShowDialog(this) != true) return;
        try {
            var l = HostList.Import(d.FileName);
            hostBox.Text = string.Join("\r\n", HostList.Parse(hostBox.Text + "\n" + string.Join("\n", l)));
            Summary("Imported " + l.Count + " agent(s) from " + System.IO.Path.GetFileName(d.FileName) + ".", "");
        } catch (Exception ex) { Summary("Could not read the file: " + ex.Message, "Bad"); }
    }

    void Merge() {
        var d = new Microsoft.Win32.OpenFileDialog { Filter = "CSV reports of this checker (*.csv)|*.csv", Title = "Add the CSV report saved by this checker on another SCCM server", Multiselect = true };
        if (d.ShowDialog(this) != true) return;
        try {
            int n = 0;
            foreach (string f in d.FileNames) { var r = Engine.LoadCsv(f); n += r.Count; imported.AddRange(r); }
            // ports of the merged reports join this window's port list
            if (rows.Count == 0) {
                var keys = new HashSet<string>(imported.SelectMany(h => h.Ports.Keys));
                ports = Engine.Ports.Where(p => keys.Contains(p.Key)).ToList();
                foreach (var kv in chips) kv.Value.IsChecked = keys.Contains(kv.Key);
                BuildHead();
            }
            UpdateMerge();
            ShowAll(true);
            Summary("Added " + n + " agent result(s) from " + d.FileNames.Length + " report(s). The ticket now covers every server.", "Ok");
        } catch (Exception ex) { Summary("Could not add the report: " + ex.Message, "Bad"); }
    }

    void UpdateMerge() {
        var src = imported.Select(h => h.From).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        mergeText.Text = src.Count == 0 ? "Run it on each SCCM server, then add their CSV reports: one ticket for all." : "Added: " + string.Join(", ", src);
        btnUnmerge.Visibility = src.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    void Summary(string text, string kind) {
        string bg = kind == "Bad" ? "BadBg" : (kind == "Ok" ? "OkBg" : (kind == "Busy" ? "AccentSoft" : "Line"));
        string fg = kind == "Bad" ? "BadFg" : (kind == "Ok" ? "OkFg" : (kind == "Busy" ? "Accent" : "Sub"));
        sumBox.Background = (Brush)Resources[bg]; sumText.Foreground = (Brush)Resources[fg]; sumText.Text = text;
        Ui.FadeIn(sumBox, 250);
    }

    void SetBusy(bool on) {
        busy = on; cancel = false;
        runText.Text = on ? "Stop" : "Check agents";
        runIcon.Data = Geometry.Parse(on ? Ui.IconStop : Ui.IconPlay);
        Ui.Pulse(headRing, on);
        progress.Visibility = on ? Visibility.Visible : Visibility.Hidden;
        if (on) { progress.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, null); progress.Value = 0; }
        gridArea.UpdateLayout();
        Ui.Sweep(beam, gridArea, on);
        Cursor = on ? Cursors.AppStarting : null;
    }

    // Columns of the grid: agent, one per port, result.
    void BuildHead() {
        gridHead.Children.Clear(); gridHead.ColumnDefinitions.Clear();
        gridHead.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(190) });
        gridHead.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        gridHead.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
        var a = new TextBlock { Text = "Agent", FontWeight = FontWeights.SemiBold, FontSize = 12, Foreground = (Brush)Resources["Sub"] };
        gridHead.Children.Add(a);
        var ug = new UniformGrid { Rows = 1, Columns = Math.Max(1, ports.Count) };
        foreach (PortDef p in ports) ug.Children.Add(new TextBlock { Text = p.Kind == PortKind.Tcp ? p.Port + " " + p.Name : p.Name, FontWeight = FontWeights.SemiBold, FontSize = 12, Foreground = (Brush)Resources["Sub"], TextAlignment = TextAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis, ToolTip = p.Label + ": " + p.Purpose, Margin = new Thickness(3, 0, 3, 0) });
        Grid.SetColumn(ug, 1); gridHead.Children.Add(ug);
        var v = new TextBlock { Text = "Result", FontWeight = FontWeights.SemiBold, FontSize = 12, Foreground = (Brush)Resources["Sub"], Margin = new Thickness(10, 0, 0, 0) };
        Grid.SetColumn(v, 2); gridHead.Children.Add(v);
        list.ItemTemplate = (DataTemplate)XamlReader.Parse(RowTemplate.Replace("{COLS}", Math.Max(1, ports.Count).ToString()).Replace("{ANIM}", Ui.Motion ? CellAnim : ""));
    }

    async Task Run() {
        if (busy) return;
        var hosts = HostList.Parse(hostBox.Text);
        if (hosts.Count == 0) { Summary("Enter or import at least one agent on the left.", "Bad"); hostBox.Focus(); return; }
        var sel = Engine.Ports.Where(p => chips[p.Key].IsChecked == true).ToList();
        if (sel.Count == 0) { Summary("Tick at least one port.", "Bad"); return; }
        ports = sel; rows = new List<HostRow>(); BuildHead(); ShowAll(false);
        SetBusy(true);
        var sw = Stopwatch.StartNew();
        int timeout = Timeout();
        try {
            for (int i = 0; i < hosts.Count && !cancel; i += 25) {
                Summary("Checking from " + local.Name + ": " + i + " of " + hosts.Count + " agent(s) done (" + (int)sw.Elapsed.TotalSeconds + " s)...", "Busy");
                var batch = await Engine.Check(hosts.Skip(i).Take(25).ToList(), ports, timeout, local);
                rows.AddRange(batch);
                Ui.SmoothValue(progress, 100.0 * Math.Min(hosts.Count, i + 25) / hosts.Count);
                ShowAll(true);
            }
            Done(sw.Elapsed.TotalSeconds, cancel);
        } catch (Exception ex) { Summary("Port check stopped: " + ex.GetBaseException().Message, "Bad"); }
        finally { SetBusy(false); }
    }

    void Done(double sec, bool stopped) {
        var all = AllRows();
        var lines = Engine.TicketLines(all, ports);
        int bad = all.Count(r => Engine.Judge(r, ports).Level == "Bad");
        string t = (stopped ? "Stopped. " : "") + rows.Count + " agent(s) checked from " + local.Name + " in " + sec.ToString("0.0") + " s: ";
        t += bad > 0 ? bad + " need a firewall rule (" + lines.Count + " port(s) to open)." : "nothing to open.";
        int off = all.Count(r => { var l = Engine.Judge(r, ports).Level; return l == "Offline" || l == "Unknown"; });
        if (off > 0) t += "  " + off + " offline or not found.";
        Summary(t, bad > 0 ? "Bad" : "Ok");
        try { saved = Engine.Save(all, ports, brand, args.Get("out", ""), local); savedText.Text = "Report saved: " + saved; savedText.ToolTip = saved; }
        catch (Exception ex) { saved = null; savedText.Text = "The report could not be saved: " + ex.Message; }
        btnOpen.IsEnabled = btnFolder.IsEnabled = saved != null;
    }

    void ShowAll(bool fresh) {
        var all = AllRows();
        var v = all.Select(r => Engine.Judge(r, ports).Level).ToList();
        Ui.CountTo(numAgents, all.Count, ""); Ui.CountTo(numOk, v.Count(x => x == "Ok"), ""); Ui.CountTo(numBad, v.Count(x => x == "Bad"), ""); Ui.CountTo(numOff, v.Count(x => x == "Offline" || x == "Unknown"), "");
        ShowRows(fresh);
        ticketBox.Text = all.Count > 0 ? Engine.Ticket(all, ports) : "";
        btnCopy.IsEnabled = btnSave.IsEnabled = all.Count > 0;
    }

    void ShowRows(bool fresh) {
        var all = AllRows();
        bool multi = all.Select(r => r.From).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1;
        var items = new List<AgentItem>();
        Brush okF = (Brush)Resources["OkFg"], okB = (Brush)Resources["OkBg"], badF = Brushes.White, badB = (Brush)Resources["BadFg"], wF = (Brush)Resources["WarnFg"], wB = (Brush)Resources["WarnBg"], nF = (Brush)Resources["Sub"], nB = (Brush)Resources["Line"];
        foreach (HostRow r in all) {
            Verdict vd = Engine.Judge(r, ports);
            if (chkClosed.IsChecked == true && vd.Level != "Bad") continue;
            bool off = vd.Level == "Offline";
            var cells = new List<Cell>();
            foreach (PortDef p in ports) {
                Probe s;
                if (!r.Ports.TryGetValue(p.Key, out s) || s.Status == "Unknown") cells.Add(new Cell { T = "–", Fg = nF, Bg = nB, Tip = p.Label + ": " + (s != null ? s.Detail : "not tested"), Fresh = fresh });
                else if (s.Status == "Open") cells.Add(new Cell { T = "Open", Fg = okF, Bg = okB, Tip = p.Label + ": " + s.Detail, Fresh = fresh });
                else if (off) cells.Add(new Cell { T = "No reply", Fg = wF, Bg = wB, Tip = p.Label + ": " + s.Detail, Fresh = fresh });
                else cells.Add(new Cell { T = "Closed", Fg = badF, Bg = badB, Tip = p.Label + " closed: " + s.Detail + "\nUsed by SCCM for: " + p.Purpose, Fresh = fresh });
            }
            items.Add(new AgentItem {
                Name = r.Name, Sub = (r.IP.Length > 0 ? r.IP : "-") + (multi ? "  ·  from " + r.From : ""), Cells = cells, Verdict = vd.Text,
                VFg = vd.Level == "Ok" ? okF : vd.Level == "Bad" ? (Brush)Resources["BadFg"] : vd.Level == "Offline" ? wF : nF,
                VBg = vd.Level == "Ok" ? okB : vd.Level == "Bad" ? (Brush)Resources["BadBg"] : vd.Level == "Offline" ? wB : nB,
                Tip = r.Name + " (" + r.IP + ") from " + r.From + ": " + vd.Text
            });
        }
        list.ItemsSource = items;
        emptyText.Visibility = items.Count == 0 && !busy ? Visibility.Visible : Visibility.Collapsed;
        if (fresh) {
            // only the cells drawn now pop in; rows scrolled to later just appear
            var t = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1200) };
            t.Tick += (s, e) => { t.Stop(); foreach (AgentItem i in items) foreach (Cell c in i.Cells) c.Fresh = false; };
            t.Start();
        }
    }

    // ---------------------------------------------------------------- tests
    async Task RunTest() {
        string dir = args.Get("test", ""); string tag = args.Get("tag", "");
        var log = new StringBuilder();
        try {
            Directory.CreateDirectory(dir);
            if (args.Has("demo")) { Demo(); Ui.DoEvents(); await Task.Delay(300); Ui.Shot(this, System.IO.Path.Combine(dir, "sccm-demo" + tag + ".png")); }
            else { await Run(); await Task.Delay(900); Ui.DoEvents(); Ui.Shot(this, System.IO.Path.Combine(dir, "sccm-result" + tag + ".png")); }
            var items = (list.ItemsSource as List<AgentItem>) ?? new List<AgentItem>();
            log.AppendLine("rows=" + rows.Count);
            log.AppendLine("items=" + items.Count);
            log.AppendLine("closedred=" + items.Sum(i => i.Cells.Count(c => c.T == "Closed" && ((SolidColorBrush)c.Bg).Color == Ui.C("#B42318"))));
            log.AppendLine("ticketlines=" + Engine.TicketLines(AllRows(), ports).Count);
            log.AppendLine("saved=" + saved);
            log.AppendLine("summary=" + sumText.Text);
            foreach (HostRow r in AllRows()) log.AppendLine("row=" + r.From + "|" + r.Name + "|" + r.IP + "|" + Engine.Judge(r, ports).Text + "|" + string.Join(",", r.Ports.Select(kv => kv.Key + ":" + kv.Value.Status)));
            if (!args.Has("demo") && saved != null) {
                // merge check: the CSV just saved reads back as the same results
                var back = Engine.LoadCsv(System.IO.Path.ChangeExtension(saved, ".csv"));
                log.AppendLine("csvback=" + back.Count + "|" + string.Join(";", back.Select(b => b.Name + ":" + b.Ports.Count)));
            }
        } catch (Exception ex) { log.AppendLine("error=" + ex); ExitCode = 3; }
        try { File.WriteAllText(System.IO.Path.Combine(dir, "sccm" + (args.Has("demo") ? "-demo" : "") + tag + ".txt"), log.ToString()); } catch { }
        Close();
    }

    void Demo() {
        local.Name = "CM01"; local.IP = "10.10.1.20"; local.Account = "CONTOSO\\sccm-admin";
        fromName.Text = "CM01  ·  10.10.1.20"; fromMore.Text = local.Account;
        hostBox.Text = "WS-FIN-014\r\nWS-HR-022\r\nWS-SAL-031\r\nSRV-APP-07\r\nWS-IT-101\r\nWS-OPS-044";
        ports = Engine.Ports.Where(p => p.Default).ToList(); BuildHead();
        Func<string, string, string, string, string, HostRow> mk = (from, fip, name, ip, closed) => {
            var h = new HostRow { From = from, FromIP = fip, Host = name, Name = name, IP = ip, Resolved = true };
            foreach (PortDef p in ports) h.Ports[p.Key] = closed == "*" ? new Probe("Closed", "No answer") : closed.Split(',').Contains(p.Key) ? new Probe("Closed", "No answer: blocked by a firewall") : new Probe("Open", "Connected");
            return h;
        };
        rows = new List<HostRow> {
            mk("CM01", "10.10.1.20", "WS-FIN-014", "10.20.4.14", ""),
            mk("CM01", "10.10.1.20", "WS-HR-022", "10.20.5.22", "445,135,RPC,5985"),
            mk("CM01", "10.10.1.20", "WS-SAL-031", "10.20.3.31", "*"),
            mk("CM01", "10.10.1.20", "SRV-APP-07", "10.30.1.7", "3389"),
            mk("CM01", "10.10.1.20", "WS-IT-101", "10.20.9.101", ""),
        };
        imported = new List<HostRow> { mk("DP02", "10.10.1.22", "WS-OPS-044", "10.40.2.44", "2701") };
        UpdateMerge();
        ShowAll(true);
        Summary("6 agent(s) from CM01 and DP02: 3 need a firewall rule (6 port(s) to open).  1 offline or not found.", "Bad");
        saved = "x"; btnOpen.IsEnabled = btnFolder.IsEnabled = true; savedText.Text = "Report saved next to the checker: Reports\\SCCM-to-Agent-Ports-CM01.html";
    }

    // ---------------------------------------------------------------- layout
    const string CellAnim = @"
        <DataTemplate.Triggers>
          <DataTrigger Binding='{Binding Fresh}' Value='True'>
            <DataTrigger.EnterActions><BeginStoryboard><Storyboard>
              <DoubleAnimation Storyboard.TargetName='cb' Storyboard.TargetProperty='(UIElement.RenderTransform).(ScaleTransform.ScaleX)' From='0.55' To='1' Duration='0:0:0.42'><DoubleAnimation.EasingFunction><BackEase EasingMode='EaseOut' Amplitude='0.4'/></DoubleAnimation.EasingFunction></DoubleAnimation>
              <DoubleAnimation Storyboard.TargetName='cb' Storyboard.TargetProperty='(UIElement.RenderTransform).(ScaleTransform.ScaleY)' From='0.55' To='1' Duration='0:0:0.42'><DoubleAnimation.EasingFunction><BackEase EasingMode='EaseOut' Amplitude='0.4'/></DoubleAnimation.EasingFunction></DoubleAnimation>
              <DoubleAnimation Storyboard.TargetName='cb' Storyboard.TargetProperty='Opacity' From='0' To='1' Duration='0:0:0.3'/>
            </Storyboard></BeginStoryboard></DataTrigger.EnterActions>
          </DataTrigger>
        </DataTemplate.Triggers>";

    const string RowTemplate = @"
<DataTemplate xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'>
  <Grid Height='42' ToolTip='{Binding Tip}'>
    <Grid.ColumnDefinitions><ColumnDefinition Width='190'/><ColumnDefinition Width='*'/><ColumnDefinition Width='150'/></Grid.ColumnDefinitions>
    <StackPanel VerticalAlignment='Center'>
      <TextBlock Text='{Binding Name}' FontSize='13' FontWeight='SemiBold' TextTrimming='CharacterEllipsis'/>
      <TextBlock Text='{Binding Sub}' FontSize='11' Foreground='{DynamicResource Sub}' TextTrimming='CharacterEllipsis'/>
    </StackPanel>
    <ItemsControl Grid.Column='1' ItemsSource='{Binding Cells}' Focusable='False'>
      <ItemsControl.ItemsPanel><ItemsPanelTemplate><UniformGrid Rows='1' Columns='{COLS}'/></ItemsPanelTemplate></ItemsControl.ItemsPanel>
      <ItemsControl.ItemTemplate>
        <DataTemplate>
          <Border x:Name='cb' Height='34' Margin='3,0' CornerRadius='8' Background='{Binding Bg}' ToolTip='{Binding Tip}' RenderTransformOrigin='0.5,0.5'>
            <Border.RenderTransform><ScaleTransform/></Border.RenderTransform>
            <TextBlock Text='{Binding T}' Foreground='{Binding Fg}' FontSize='12' FontWeight='SemiBold' HorizontalAlignment='Center' VerticalAlignment='Center'/>
          </Border>{ANIM}
        </DataTemplate>
      </ItemsControl.ItemTemplate>
    </ItemsControl>
    <Border Grid.Column='2' Margin='10,0,0,0' CornerRadius='12' Padding='10,3' HorizontalAlignment='Left' VerticalAlignment='Center' Background='{Binding VBg}'>
      <TextBlock Text='{Binding Verdict}' Foreground='{Binding VFg}' FontSize='12' FontWeight='SemiBold' TextTrimming='CharacterEllipsis' MaxWidth='122'/>
    </Border>
  </Grid>
</DataTemplate>";

    const string Xaml = @"
<Grid xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'>
  <Grid.Resources>
    <Style x:Key='TileNum' TargetType='TextBlock'><Setter Property='FontSize' Value='26'/><Setter Property='FontWeight' Value='SemiBold'/></Style>
    <Style x:Key='TileLbl' TargetType='TextBlock'><Setter Property='FontSize' Value='12'/><Setter Property='Foreground' Value='{DynamicResource Sub}'/><Setter Property='TextTrimming' Value='CharacterEllipsis'/></Style>
    <Style x:Key='Row' TargetType='ListBoxItem'>
      <Setter Property='Padding' Value='8,0'/><Setter Property='HorizontalContentAlignment' Value='Stretch'/><Setter Property='FocusVisualStyle' Value='{x:Null}'/>
      <Setter Property='Template'><Setter.Value>
        <ControlTemplate TargetType='ListBoxItem'>
          <Border x:Name='b' Background='Transparent' CornerRadius='8' Padding='{TemplateBinding Padding}' Margin='0,1'><ContentPresenter/></Border>
          <ControlTemplate.Triggers>
            <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Background' Value='#F6F8FB'/></Trigger>
            <Trigger Property='IsSelected' Value='True'><Setter TargetName='b' Property='Background' Value='{DynamicResource AccentSoft}'/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value></Setter>
    </Style>
  </Grid.Resources>
  <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='*'/><RowDefinition Height='Auto'/></Grid.RowDefinitions>

  <!-- header -->
  <Border Background='{DynamicResource Header}' Padding='28,12'>
    <Grid>
      <Grid.ColumnDefinitions><ColumnDefinition Width='Auto'/><ColumnDefinition Width='*'/><ColumnDefinition Width='Auto'/></Grid.ColumnDefinitions>
      <Grid Width='44' Height='44' VerticalAlignment='Center'>
        <Ellipse x:Name='HeadRing' Stroke='White' StrokeThickness='2' Opacity='0'/>
        <Border CornerRadius='11' Background='{DynamicResource HeaderTile}'>
          <Path Data='M3,3 H11 V9 H3 Z M13,15 H21 V21 H13 Z M7,9 V13 H17 V15' Stroke='White' StrokeThickness='2' Width='22' Height='22' Stretch='Uniform' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round'/>
        </Border>
      </Grid>
      <StackPanel Grid.Column='1' Margin='14,0,16,0' VerticalAlignment='Center'>
        <TextBlock Text='SCCM to Agent Port Checker' FontSize='20' FontWeight='SemiBold' Foreground='White' TextTrimming='CharacterEllipsis'/>
        <TextBlock Text='Run on the SCCM server: checks the ports SCCM needs to reach every agent. Portable, no install.' FontSize='13' Foreground='{DynamicResource HeaderSub}' TextTrimming='CharacterEllipsis'/>
      </StackPanel>
      <StackPanel Grid.Column='2' VerticalAlignment='Center'>
        <TextBlock Text='TESTING FROM' FontSize='11' FontWeight='SemiBold' Foreground='{DynamicResource HeaderSub}' HorizontalAlignment='Right'/>
        <TextBlock x:Name='FromName' FontSize='14' FontWeight='SemiBold' Foreground='White' HorizontalAlignment='Right' MaxWidth='340' TextTrimming='CharacterEllipsis'/>
        <TextBlock x:Name='FromMore' FontSize='12' Foreground='{DynamicResource HeaderSub}' HorizontalAlignment='Right' MaxWidth='340' TextTrimming='CharacterEllipsis'/>
      </StackPanel>
    </Grid>
  </Border>

  <!-- body -->
  <!-- the body fills the window; on a small screen (150% on a laptop) it keeps a usable size and scrolls -->
  <ScrollViewer Grid.Row='1' x:Name='BodyScroll' VerticalScrollBarVisibility='Auto' HorizontalScrollBarVisibility='Disabled' Focusable='False'>
  <Border Padding='24,16,24,12' MinHeight='650' Height='{Binding ViewportHeight, ElementName=BodyScroll}'>
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width='300'/><ColumnDefinition Width='18'/><ColumnDefinition Width='*'/></Grid.ColumnDefinitions>
    <Grid>
      <Grid.RowDefinitions><RowDefinition Height='*' MinHeight='190'/><RowDefinition Height='Auto'/><RowDefinition Height='Auto'/><RowDefinition Height='Auto'/></Grid.RowDefinitions>
      <Border x:Name='CardAgents' Style='{DynamicResource Card}'>
        <DockPanel>
          <StackPanel DockPanel.Dock='Top' Margin='0,0,0,8'>
            <TextBlock Text='Agents to check' Style='{DynamicResource H2}'/>
            <TextBlock Text='Names or IPs, one per line, or import a .txt, .csv or .xlsx list.' Style='{DynamicResource SubText}' Margin='0,2,0,0'/>
          </StackPanel>
          <Grid DockPanel.Dock='Bottom' Margin='0,10,0,0'>
            <Grid.ColumnDefinitions><ColumnDefinition Width='Auto'/><ColumnDefinition Width='Auto'/><ColumnDefinition Width='*'/></Grid.ColumnDefinitions>
            <Button x:Name='BtnImport'>
              <StackPanel Orientation='Horizontal'><Path Style='{DynamicResource Glyph}' Data='M12,4 V15 M7.5,10.5 L12,15 L16.5,10.5 M5,19 H19'/><TextBlock Text='Import...'/></StackPanel>
            </Button>
            <Button x:Name='BtnClear' Grid.Column='1' Content='Clear' Margin='8,0,0,0'/>
            <TextBlock x:Name='CountText' Grid.Column='2' Style='{DynamicResource SubText}' TextWrapping='NoWrap' HorizontalAlignment='Right' VerticalAlignment='Center'/>
          </Grid>
          <TextBox x:Name='HostBox' MinHeight='64' Style='{DynamicResource FieldBox}' AcceptsReturn='True' TextWrapping='NoWrap' VerticalScrollBarVisibility='Auto' HorizontalScrollBarVisibility='Auto'/>
        </DockPanel>
      </Border>
      <Border x:Name='CardPorts' Grid.Row='1' Style='{DynamicResource Card}' Margin='0,14,0,0'>
        <StackPanel>
          <Grid Margin='0,0,0,10'>
            <TextBlock Text='Ports' Style='{DynamicResource H2}' VerticalAlignment='Center'/>
            <StackPanel Orientation='Horizontal' HorizontalAlignment='Right'>
              <TextBlock Text='Wait' Style='{DynamicResource SubText}' VerticalAlignment='Center' Margin='0,0,6,0'/>
              <ComboBox x:Name='CmbTimeout' Width='64' Height='28' VerticalContentAlignment='Center' ToolTip='How long to wait for each port to answer'/>
            </StackPanel>
          </Grid>
          <WrapPanel x:Name='PortPanel'/>
        </StackPanel>
      </Border>
      <Border x:Name='CardMerge' Grid.Row='2' Style='{DynamicResource Card}' Margin='0,12,0,0' Padding='16,10'>
        <StackPanel>
          <TextBlock Text='Other SCCM servers' Style='{DynamicResource H2}'/>
          <TextBlock x:Name='MergeText' Style='{DynamicResource SubText}' Margin='0,2,0,8'/>
          <StackPanel Orientation='Horizontal'>
            <Button x:Name='BtnMerge' ToolTip='The CSV report this checker saved on another SCCM server (Reports folder next to it)'>
              <StackPanel Orientation='Horizontal'><Path Style='{DynamicResource Glyph}' Data='M6,4 V10 C6,14 12,14 12,18 V20 M18,4 V10 C18,14 12,14 12,18'/><TextBlock Text='Add results...'/></StackPanel>
            </Button>
            <Button x:Name='BtnUnmerge' Style='{DynamicResource Ghost}' Content='Remove' Margin='6,0,0,0' Visibility='Collapsed'/>
          </StackPanel>
        </StackPanel>
      </Border>
      <Button x:Name='BtnRun' Grid.Row='3' Style='{DynamicResource Primary}' Margin='0,14,0,0' ToolTip='F5 or Ctrl+Enter'>
        <StackPanel Orientation='Horizontal'>
          <Path x:Name='RunIcon' Data='M8,5 L19,12 L8,19 Z' Stroke='{DynamicResource AccentText}' StrokeThickness='2' Width='16' Height='16' Stretch='Uniform' Margin='0,0,10,0' StrokeLineJoin='Round'/>
          <TextBlock x:Name='RunText' Text='Check agents'/>
        </StackPanel>
      </Button>
    </Grid>

    <Grid Grid.Column='2'>
      <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='Auto'/><RowDefinition Height='*' MinHeight='150'/><RowDefinition Height='190'/></Grid.RowDefinitions>
      <UniformGrid x:Name='Tiles' Columns='4'>
        <Border Style='{DynamicResource Card}' Padding='16,10' Margin='0,0,6,0'><StackPanel><TextBlock x:Name='NumAgents' Text='-' Style='{StaticResource TileNum}'/><TextBlock Text='Agents' Style='{StaticResource TileLbl}'/></StackPanel></Border>
        <Border Style='{DynamicResource Card}' Padding='16,10' Margin='6,0,6,0'><StackPanel><TextBlock x:Name='NumOk' Text='-' Style='{StaticResource TileNum}' Foreground='{DynamicResource OkFg}'/><TextBlock Text='All open' Style='{StaticResource TileLbl}'/></StackPanel></Border>
        <Border Style='{DynamicResource Card}' Padding='16,10' Margin='6,0,6,0'><StackPanel><TextBlock x:Name='NumBad' Text='-' Style='{StaticResource TileNum}' Foreground='{DynamicResource BadFg}'/><TextBlock Text='Need a firewall rule' Style='{StaticResource TileLbl}'/></StackPanel></Border>
        <Border Style='{DynamicResource Card}' Padding='16,10' Margin='6,0,0,0'><StackPanel><TextBlock x:Name='NumOff' Text='-' Style='{StaticResource TileNum}' Foreground='{DynamicResource WarnFg}'/><TextBlock Text='Offline or not found' Style='{StaticResource TileLbl}'/></StackPanel></Border>
      </UniformGrid>
      <StackPanel Grid.Row='1' Margin='0,12,0,0'>
        <Border x:Name='SumBox' CornerRadius='8' Padding='12,7' Background='{DynamicResource Line}'>
          <TextBlock x:Name='SumText' Text='Enter the agents and click &quot;Check agents&quot;. Red = closed: needs a firewall rule. Amber = the agent does not answer at all.' Foreground='{DynamicResource Sub}' FontWeight='SemiBold' TextWrapping='Wrap'/>
        </Border>
        <ProgressBar x:Name='Progress' Style='{DynamicResource Thin}' Margin='0,6,0,0' Visibility='Hidden' Maximum='100'/>
      </StackPanel>
      <Border x:Name='CardGrid' Grid.Row='2' Style='{DynamicResource Card}' Padding='10,12,10,8' Margin='0,8,0,0'>
        <DockPanel>
          <Grid x:Name='GridHead' DockPanel.Dock='Top' Margin='8,0,26,8'/>
          <Grid x:Name='GridArea' ClipToBounds='True'>
            <ListBox x:Name='Agents' BorderThickness='0' Background='Transparent' ItemContainerStyle='{StaticResource Row}'
                     VirtualizingPanel.IsVirtualizing='True' VirtualizingPanel.VirtualizationMode='Recycling' ScrollViewer.HorizontalScrollBarVisibility='Disabled'/>
            <TextBlock x:Name='EmptyText' Text='Each agent appears here with one colored box per port.' Style='{DynamicResource SubText}' HorizontalAlignment='Center' VerticalAlignment='Center' FontSize='13'/>
            <Rectangle x:Name='Beam' Width='70' HorizontalAlignment='Left' IsHitTestVisible='False' Visibility='Collapsed' RadiusX='6' RadiusY='6'>
              <Rectangle.Fill><LinearGradientBrush StartPoint='0,0' EndPoint='1,0'><GradientStop Color='#002F6FAE' Offset='0'/><GradientStop Color='#552F6FAE' Offset='0.5'/><GradientStop Color='#002F6FAE' Offset='1'/></LinearGradientBrush></Rectangle.Fill>
            </Rectangle>
          </Grid>
        </DockPanel>
      </Border>
      <Border x:Name='CardTicket' Grid.Row='3' Style='{DynamicResource Card}' Padding='16,12' Margin='0,14,0,0'>
        <DockPanel>
          <TextBlock DockPanel.Dock='Top' Text='Ticket text for the security team' Style='{DynamicResource H2}' Margin='0,0,0,8'/>
          <Grid DockPanel.Dock='Bottom' Margin='0,10,0,0'>
            <Grid.ColumnDefinitions><ColumnDefinition Width='Auto'/><ColumnDefinition Width='Auto'/><ColumnDefinition Width='*'/></Grid.ColumnDefinitions>
            <CheckBox x:Name='ChkClosed' Style='{DynamicResource Tick}' Content='Problems only' VerticalAlignment='Center' Margin='0,0,16,0'/>
            <StackPanel Grid.Column='1' Orientation='Horizontal'>
              <Button x:Name='BtnCopy' IsEnabled='False' Margin='0,0,8,0'>
                <StackPanel Orientation='Horizontal'><Path Style='{DynamicResource Glyph}' Data='M8,8 H19 V19 H8 Z M5,15 V5 H15'/><TextBlock Text='Copy ticket text'/></StackPanel>
              </Button>
              <Button x:Name='BtnSave' IsEnabled='False' Margin='0,0,8,0'>
                <StackPanel Orientation='Horizontal'><Path Style='{DynamicResource Glyph}' Data='M5,4 H16 L20,8 V20 H5 Z M8,4 V9 H15 V4 M8,20 V14 H17 V20'/><TextBlock Text='Save report to...'/></StackPanel>
              </Button>
              <Button x:Name='BtnOpen' IsEnabled='False' Margin='0,0,8,0' Content='Open report'/>
              <Button x:Name='BtnFolder' IsEnabled='False' Margin='0,0,8,0'>
                <StackPanel Orientation='Horizontal'><Path Style='{DynamicResource Glyph}' Data='M4,7 H10 L12,9 H20 V19 H4 Z'/><TextBlock Text='Folder'/></StackPanel>
              </Button>
            </StackPanel>
            <TextBlock x:Name='SavedText' Grid.Column='2' Style='{DynamicResource SubText}' TextWrapping='NoWrap' TextTrimming='CharacterEllipsis' VerticalAlignment='Center' Margin='4,0,0,0'
                       Text='Reports are saved in a Reports folder next to the checker (or on the Desktop).'/>
          </Grid>
          <TextBox x:Name='TicketBox' Style='{DynamicResource FieldBox}' IsReadOnly='True' FontSize='12' Background='#F8FAFC' TextWrapping='NoWrap' VerticalScrollBarVisibility='Auto' HorizontalScrollBarVisibility='Auto'/>
        </DockPanel>
      </Border>
    </Grid>
  </Grid>
  </Border>
  </ScrollViewer>

  <!-- footer -->
  <Border Grid.Row='2' Background='White' BorderBrush='{DynamicResource Line}' BorderThickness='0,1,0,0' Padding='16,6'>
    <Grid>
      <TextBlock x:Name='FootLeft' Text='Customized Patching Tool' Style='{DynamicResource SubText}' HorizontalAlignment='Left' TextWrapping='NoWrap' MaxWidth='360' TextTrimming='CharacterEllipsis'/>
      <TextBlock Text='Developed by Mostafa Adel Amin' FontWeight='SemiBold' FontSize='12' HorizontalAlignment='Center'/>
      <TextBlock Text='Port list: Microsoft Learn' Style='{DynamicResource SubText}' HorizontalAlignment='Right' TextWrapping='NoWrap'/>
    </Grid>
  </Border>
</Grid>";
}
}
