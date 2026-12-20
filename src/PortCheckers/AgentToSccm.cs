// SCCM Port Checker (SccmPortChecker.exe), client side: run it ON A CLIENT. Enter one or many SCCM servers
// (management point, distribution point, software update point) by name or IP; it checks every port the
// client needs to reach them. Closed ports are red. The report (HTML, CSV and ticket text) lists, for each
// server, its name, its IP, each closed port and what SCCM uses that port for, ready for a firewall ticket.
//
//   SccmPortChecker.exe                                   window
//   SccmPortChecker.exe /servers:CM01,10.10.1.21          window, with these servers filled in
//   SccmPortChecker.exe /nogui /servers:CM01,DP02 [/serverfile:list.txt] [/out:folder] [/timeout:2000] [/ports:80,443] [/nodc]
//       checks and saves the report; exit code 0 all open, 1 something closed, 2 error
// One file, no install, no admin rights, no PowerShell.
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
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Shapes;
using Path = System.Windows.Shapes.Path;
using Cpt.Ports;

[assembly: AssemblyTitle("SCCM Port Checker")]
[assembly: AssemblyProduct("Customized Patching Tool")]
[assembly: AssemblyCompany("Mostafa Adel Amin")]
[assembly: AssemblyDescription("Checks the ports a client needs to reach its SCCM servers and writes a report for a firewall ticket.")]
[assembly: AssemblyCopyright("Developed by Mostafa Adel Amin")]
[assembly: AssemblyVersion("2.0.0.0")]
[assembly: AssemblyFileVersion("2.0.0.0")]

namespace Cpt.Ports.Agent {

public sealed class Row {
    public string Server, ServerIP, Group, Key, Port, Role, Purpose, Status = "Unknown", Detail = "";
}

public sealed class Target { public string Name, Group; public List<PortDef> Ports; }

public static class Engine {
    public static readonly List<PortDef> ClientPorts = new List<PortDef> {
        new PortDef("80", PortKind.Tcp, 80, "TCP 80", "HTTP", "Management point / distribution point (HTTP)", "Client gets policy, sends inventory and status, downloads content over HTTP", true),
        new PortDef("443", PortKind.Tcp, 443, "TCP 443", "HTTPS", "Management point / distribution point (HTTPS)", "Same as TCP 80 when the site uses HTTPS or Enhanced HTTP; also cloud management gateway", true),
        new PortDef("10123", PortKind.Tcp, 10123, "TCP 10123", "Client notification", "Management point (client notification)", "Client notification: \"Download computer policy\" from the console, run scripts, CMPivot, restart notifications", true),
        new PortDef("8530", PortKind.Tcp, 8530, "TCP 8530", "WSUS HTTP", "Software update point (WSUS HTTP)", "Windows Update scan against WSUS: software updates do not work without it", true),
        new PortDef("8531", PortKind.Tcp, 8531, "TCP 8531", "WSUS HTTPS", "Software update point (WSUS HTTPS)", "Windows Update scan against WSUS over HTTPS (when WSUS uses SSL)", true),
        new PortDef("445", PortKind.Tcp, 445, "TCP 445", "SMB", "Distribution point / site server (SMB)", "Package content over SMB (packages run from the DP share), client installation files", true),
        new PortDef("135", PortKind.Tcp, 135, "TCP 135", "RPC", "Site server (RPC endpoint mapper)", "RPC endpoint mapper: client installation and remote tools", true),
        new PortDef("Ping", PortKind.Icmp, 0, "ICMP", "Ping", "Ping", "The server is reachable on the network (some sites block ping on purpose)", true),
    };
    public static readonly List<PortDef> DcPorts = new List<PortDef> {
        new PortDef("389", PortKind.Tcp, 389, "TCP 389", "LDAP", "Domain controller (LDAP)", "The client finds its site and management point in Active Directory", true),
        new PortDef("3268", PortKind.Tcp, 3268, "TCP 3268", "Global catalog", "Global catalog", "Site and management point lookup in the global catalog", true),
        new PortDef("Ping", PortKind.Icmp, 0, "ICMP", "Ping", "Ping", "The domain controller is reachable on the network", true),
    };

    public static List<Target> Targets(IEnumerable<string> servers, List<PortDef> ports, bool withDc, LocalInfo li) {
        var t = servers.Select(s => new Target { Name = s, Group = "SCCM server", Ports = ports }).ToList();
        if (withDc && li.DomainController.Length > 0 && !t.Any(x => x.Name.Equals(li.DomainController, StringComparison.OrdinalIgnoreCase)))
            t.Add(new Target { Name = li.DomainController, Group = "Domain controller", Ports = DcPorts });
        return t;
    }

    // Every name lookup, connect and ping starts at once, so many servers take about one timeout.
    public static async Task<List<Row>> Check(List<Target> targets, int timeoutMs) {
        var names = targets.Select(t => t.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var res = await Task.WhenAll(names.Select(n => NetCheck.ResolveAsync(n, timeoutMs, false)));
        var ip = res.ToDictionary(r => r.Host, r => r, StringComparer.OrdinalIgnoreCase);
        var rows = new List<Row>(); var work = new List<Task>();
        foreach (Target t in targets) {
            Resolved r = ip[t.Name];
            foreach (PortDef p in t.Ports) {
                var row = new Row { Server = t.Name, ServerIP = r.IP, Group = t.Group, Key = p.Key, Port = p.Label, Role = p.Role, Purpose = p.Purpose };
                rows.Add(row);
                if (!r.Ok) { row.Status = "Unknown"; row.Detail = r.Problem; continue; }
                Task<Probe> pr = p.Kind == PortKind.Icmp ? NetCheck.PingAsync(r.IP, timeoutMs) : NetCheck.TcpAsync(r.IP, p.Port, timeoutMs);
                work.Add(pr.ContinueWith(x => { row.Status = x.Result.Status; row.Detail = x.Result.Detail; }));
            }
        }
        await Task.WhenAll(work);
        return rows;
    }

    public static string Ticket(List<Row> rows, LocalInfo li) {
        var closed = rows.Where(r => r.Status == "Closed").ToList();
        var unknown = rows.Where(r => r.Status == "Unknown").Select(r => r.Server).Distinct().ToList();
        var sb = new StringBuilder();
        if (closed.Count == 0) sb.AppendLine("All tested SCCM ports are open from " + li.Name + " (" + li.IP + "). Nothing to request.");
        else {
            sb.AppendLine("Please open the following ports from the client " + li.Name + " (" + li.IP + ") to the servers below. They are needed by Microsoft Configuration Manager (SCCM).");
            sb.AppendLine();
            sb.AppendLine(string.Format("{0,-16} {1,-16} {2,-28} {3,-16} {4,-11} {5}", "Source", "Source IP", "Destination server", "Destination IP", "Port", "Used by SCCM for"));
            foreach (Row r in closed) sb.AppendLine(string.Format("{0,-16} {1,-16} {2,-28} {3,-16} {4,-11} {5}", li.Name, li.IP, r.Server, r.ServerIP, r.Port, r.Purpose));
        }
        if (unknown.Count > 0) { sb.AppendLine(); sb.AppendLine("Not tested (name not found): " + string.Join(", ", unknown)); }
        sb.AppendLine();
        sb.AppendLine("Port list: Microsoft Learn, \"Ports used in Configuration Manager\".");
        return sb.ToString();
    }

    public static string Html(List<Row> rows, LocalInfo li, Brand b) {
        Func<string, string> e = Files.H;
        var closed = rows.Where(r => r.Status == "Closed").ToList();
        var servers = rows.Select(r => r.Server).Distinct().ToList();
        var sb = new StringBuilder();
        sb.Append("<!doctype html><html><head><meta charset='utf-8'><title>SCCM port check report - " + e(li.Name) + "</title><style>" + Files.ReportCss(b.Color) + "</style></head><body>");
        sb.Append("<div class='bar'><h1>SCCM port check report</h1><div class='sub'>" + e(b.Company) + (b.Company.Length > 0 ? " &middot; " : "") + DateTime.Now.ToString("d MMM yyyy HH:mm") + " &middot; client to SCCM servers &middot; request for firewall change</div></div>");
        sb.Append("<table style='width:auto'><tr><td class='u'>Source (client)</td><td><b>" + e(li.Name) + "</b> &middot; " + e(li.IP) + (li.Domain.Length > 0 ? " &middot; " + e(li.Domain) : "") + "</td></tr>");
        sb.Append("<tr><td class='u'>Servers tested</td><td>" + servers.Count + "</td></tr><tr><td class='u'>Result</td><td>");
        sb.Append(closed.Count > 0 ? "<b style='color:#C42B1C'>" + closed.Count + " port(s) closed</b> on " + closed.Select(r => r.Server).Distinct().Count() + " server(s)" : "<b class='o'>All tested ports are open</b>");
        sb.Append("</td></tr></table>");
        if (closed.Count > 0) {
            sb.Append("<h2>Ports to open (client &rarr; server)</h2><table><tr><th>Source</th><th>Source IP</th><th>Destination server</th><th>Destination IP</th><th>Port</th><th>Used by SCCM for</th><th>What happened</th></tr>");
            foreach (Row r in closed) sb.Append("<tr class='bad'><td>" + e(li.Name) + "</td><td>" + e(li.IP) + "</td><td><b>" + e(r.Server) + "</b></td><td>" + e(r.ServerIP) + "</td><td><b>" + e(r.Port) + "</b></td><td>" + e(r.Purpose) + "</td><td class='u'>" + e(r.Detail) + "</td></tr>");
            sb.Append("</table>");
        }
        sb.Append("<h2>Every server</h2>");
        foreach (string s in servers) {
            var sr = rows.Where(r => r.Server == s).ToList();
            int nc = sr.Count(r => r.Status == "Closed");
            sb.Append("<h3>" + e(s) + " &middot; " + e(sr[0].ServerIP) + " <span class='u'>(" + e(sr[0].Group) + ")</span> &mdash; ");
            sb.Append(sr[0].Status == "Unknown" ? "<span class='u'>" + e(sr[0].Detail) + "</span>" : (nc > 0 ? "<span style='color:#C42B1C'>" + nc + " closed</span>" : "<span class='o'>all open</span>"));
            sb.Append("</h3><table><tr><th>Port</th><th>To role</th><th>Used by SCCM for</th><th>Status</th><th>Detail</th></tr>");
            foreach (Row r in sr) {
                string st = r.Status == "Open" ? "<span class='o'>Open</span>" : (r.Status == "Closed" ? "<span class='c'>Closed</span>" : "<span class='u'>Not tested</span>");
                sb.Append("<tr" + (r.Status == "Closed" ? " class='bad'" : "") + "><td><b>" + e(r.Port) + "</b></td><td>" + e(r.Role) + "</td><td>" + e(r.Purpose) + "</td><td>" + st + "</td><td class='u'>" + e(r.Detail) + "</td></tr>");
            }
            sb.Append("</table>");
        }
        sb.Append("<p class='u'>Not tested here: UDP ports (PXE 67/68/69/4011, Wake on LAN 9, multicast 63000-64000) cannot be checked with a connection test. A port that answers &quot;Refused&quot; usually means that SCCM role is not installed on that server, so check which roles each server has before asking to open it.</p>");
        sb.Append("<div class='foot'>Port list based on Microsoft Learn &quot;Ports used in Configuration Manager&quot;. Generated by SCCM Port Checker (Customized Patching Tool) &middot; Developed by Mostafa Adel Amin</div></body></html>");
        return sb.ToString();
    }

    // Saves .html, .csv and .txt (ticket) and returns the .html path.
    public static string Save(List<Row> rows, LocalInfo li, Brand b, string folder) {
        if (string.IsNullOrEmpty(folder)) folder = Files.ReportFolder();
        Directory.CreateDirectory(folder);
        string bas = System.IO.Path.Combine(folder, "SCCM-Ports-" + Files.SafeName(li.Name) + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
        Files.WriteUtf8(bas + ".html", Html(rows, li, b));
        var csv = new List<string[]> { new[] { "Source", "SourceIP", "Destination", "DestinationIP", "Group", "Port", "Role", "Status", "Detail", "UsedFor" } };
        csv.AddRange(rows.Select(r => new[] { li.Name, li.IP, r.Server, r.ServerIP, r.Group, r.Port, r.Role, r.Status, r.Detail, r.Purpose }));
        Files.WriteUtf8(bas + ".csv", Files.Csv(csv));
        Files.WriteUtf8(bas + ".txt", Ticket(rows, li));
        return bas + ".html";
    }

    public static List<PortDef> Pick(string keys) {
        if (string.IsNullOrEmpty(keys)) return ClientPorts.ToList();
        var k = new HashSet<string>(keys.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries), StringComparer.OrdinalIgnoreCase);
        return ClientPorts.Where(p => k.Contains(p.Key)).ToList();
    }
}

// One line of the results table.
public sealed class GridRow {
    public string Server { get; set; }
    public string IP { get; set; }
    public string Port { get; set; }
    public string Pill { get; set; }
    public Brush PillBg { get; set; }
    public Brush PillFg { get; set; }
    public Brush RowBg { get; set; }
    public string Role { get; set; }
    public string Purpose { get; set; }
    public string Detail { get; set; }
    public string Tip { get; set; }
}

public static class Program {
    [STAThread]
    public static int Main(string[] argv) {
        var a = new Args(argv);
        var servers = HostList.Parse(a.Get("servers", "").Replace(',', '\n'));
        try { if (a.Has("serverfile")) servers.AddRange(HostList.Import(a.Get("serverfile", ""))); } catch (Exception ex) { if (a.Has("nogui")) { ConsoleOut.Attach(); ConsoleOut.Line("Could not read the server file: " + ex.Message); return 2; } }
        servers = HostList.Parse(string.Join("\n", servers));
        if (a.Has("nogui")) return Cli(a, servers);
        Ui.SetAppId("AgentPorts");
        Ui.Motion = SystemParameters.ClientAreaAnimation && (!a.Has("test") || a.Has("motion"));
        var app = new Application { ShutdownMode = ShutdownMode.OnMainWindowClose };
        app.DispatcherUnhandledException += (s, e) => { e.Handled = true; Ui.Crash(e.Exception, a, "SccmPortChecker"); app.Shutdown(4); };
        try {
            var w = new MainWindow(a, servers);
            app.Run(w);
            return w.ExitCode;
        } catch (Exception ex) { Ui.Crash(ex, a, "SccmPortChecker"); return 4; }
    }

    static int Cli(Args a, List<string> servers) {
        ConsoleOut.Attach();
        try {
            if (servers.Count == 0) { ConsoleOut.Line("Give at least one server: /servers:CM01,10.10.1.20 or /serverfile:servers.txt"); return 2; }
            var li = LocalInfo.Get(!a.Has("nodc"));
            ConsoleOut.Line("SCCM Port Checker - checking " + servers.Count + " server(s) from " + li.Name + " (" + li.IP + ")...");
            var rows = Engine.Check(Engine.Targets(servers, Engine.Pick(a.Get("ports", "")), !a.Has("nodc"), li), a.Int("timeout", 2000)).Result;
            foreach (Row r in rows) ConsoleOut.Line(string.Format("{0,-28} {1,-16} {2,-10} {3,-7} {4}", r.Server, r.ServerIP, r.Port, r.Status, r.Detail));
            string f = Engine.Save(rows, li, Brand.Load(), a.Get("out", ""));
            ConsoleOut.Line("Report: " + f);
            return rows.Any(r => r.Status == "Closed") ? 1 : 0;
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
    List<Row> rows = new List<Row>();
    string saved;
    bool busy;
    TextBox serverBox; WrapPanel portPanel; CheckBox chkDc, chkClosed; Button btnRun, btnCopy, btnSave, btnOpen, btnFolder;
    TextBlock runText, countText, sumText, savedText, numServers, numOpen, numClosed, numTook, clientName, clientMore, footLeft;
    Border sumBox, mapHost; Canvas map; DataGrid grid; ProgressBar progress; Ellipse headRing; Path runIcon;

    public MainWindow(Args a, List<string> servers) {
        args = a;
        local = LocalInfo.Get(true);
        Title = "SCCM Port Checker";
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
        serverBox.Text = string.Join("\r\n", servers);
        foreach (PortDef p in Engine.ClientPorts) {
            var cb = new CheckBox { Content = p.Kind == PortKind.Icmp ? "Ping (ICMP)" : p.Label, IsChecked = true, ToolTip = p.Label + ": " + p.Role + "\n" + p.Purpose };
            cb.SetResourceReference(StyleProperty, "Chip");
            portPanel.Children.Add(cb); chips[p.Key] = cb;
        }
        string only = a.Get("ports", "");
        if (only.Length > 0) { var keep = Engine.Pick(only).Select(p => p.Key).ToList(); foreach (var kv in chips) kv.Value.IsChecked = keep.Contains(kv.Key); }
        clientName.Text = local.Name;
        clientMore.Text = "IP " + (local.IP.Length > 0 ? local.IP : "unknown") + (local.Domain.Length > 0 ? "  ·  " + local.Domain : "");
        ((TextBlock)chkDc.Content).Text = local.DomainController.Length > 0 ? "Also check the domain controller " + local.DomainController + " (LDAP 389, GC 3268)" : "Also check the domain controller (none found)";
        chkDc.IsChecked = local.DomainController.Length > 0 && !a.Has("nodc"); chkDc.IsEnabled = local.DomainController.Length > 0;
        if (brand.Company.Length > 0) footLeft.Text = brand.Company;
        Ui.FitToScreen(this);
        UpdateCount();
        Loaded += (s, e) => {
            int i = 0;
            foreach (string n in new[] { "CardServers", "CardPorts", "BtnRun", "Tiles", "CardMap", "CardTable", "Actions" }) Ui.Rise(Ui.Find<UIElement>(root, n), 60 * i++);
            DrawMap();
        };
        mapHost.SizeChanged += (s, e) => DrawMap();
        if (a.Has("test")) {
            WindowStartupLocation = WindowStartupLocation.Manual; Left = -6000; Top = 0; ShowInTaskbar = false;
            string size = a.Get("size", ""); if (size.Contains("x")) { Width = double.Parse(size.Split('x')[0]); Height = double.Parse(size.Split('x')[1]); }
            ContentRendered += async (s, e) => await RunTest();
        }
    }

    void Bind() {
        Func<string, object> f = n => { object o = root.FindName(n); if (o == null) throw new InvalidOperationException("Missing " + n); return o; };
        serverBox = (TextBox)f("ServerBox"); portPanel = (WrapPanel)f("PortPanel"); chkDc = (CheckBox)f("ChkDc"); chkClosed = (CheckBox)f("ChkClosed");
        btnRun = (Button)f("BtnRun"); btnCopy = (Button)f("BtnCopy"); btnSave = (Button)f("BtnSave"); btnOpen = (Button)f("BtnOpen"); btnFolder = (Button)f("BtnFolder");
        runText = (TextBlock)f("RunText"); countText = (TextBlock)f("CountText"); sumText = (TextBlock)f("SumText"); savedText = (TextBlock)f("SavedText");
        numServers = (TextBlock)f("NumServers"); numOpen = (TextBlock)f("NumOpen"); numClosed = (TextBlock)f("NumClosed"); numTook = (TextBlock)f("NumTook");
        clientName = (TextBlock)f("ClientName"); clientMore = (TextBlock)f("ClientMore"); footLeft = (TextBlock)f("FootLeft");
        sumBox = (Border)f("SumBox"); mapHost = (Border)f("MapHost"); map = (Canvas)f("Map"); grid = (DataGrid)f("Results"); progress = (ProgressBar)f("Progress");
        headRing = (Ellipse)f("HeadRing"); runIcon = (Path)f("RunIcon");
        serverBox.TextChanged += (s, e) => { UpdateCount(); if (!busy) DrawMap(); };
        ((Button)f("BtnImport")).Click += (s, e) => Import();
        ((Button)f("BtnClear")).Click += (s, e) => { serverBox.Clear(); serverBox.Focus(); };
        btnRun.Click += async (s, e) => await Run();
        chkClosed.Click += (s, e) => ShowRows();
        btnCopy.Click += (s, e) => {
            bool ok = Files.SetClipboard(Engine.Ticket(rows, local));
            savedText.Text = ok ? "Ticket text copied. Paste it into the ticket for the security team." : "Another program holds the clipboard. The ticket text is in " + System.IO.Path.ChangeExtension(saved ?? "", ".txt");
        };
        btnSave.Click += (s, e) => {
            var d = new System.Windows.Forms.FolderBrowserDialog { Description = "Save the report (HTML, CSV and ticket text) to this folder" };
            if (d.ShowDialog() != System.Windows.Forms.DialogResult.OK) return;
            try { saved = Engine.Save(rows, local, brand, d.SelectedPath); savedText.Text = "Report saved: " + saved; btnOpen.IsEnabled = btnFolder.IsEnabled = true; }
            catch (Exception ex) { savedText.Text = "Not saved: " + ex.Message; }
        };
        btnOpen.Click += (s, e) => { if (saved != null) try { Process.Start(saved); } catch { } };
        btnFolder.Click += (s, e) => { if (saved != null) try { Process.Start("explorer.exe", "/select,\"" + saved + "\""); } catch { } };
        root.PreviewKeyDown += async (s, e) => { if (e.Key == Key.F5 || (e.Key == Key.Enter && Keyboard.Modifiers == ModifierKeys.Control)) { e.Handled = true; await Run(); } };
    }

    void UpdateCount() { int n = HostList.Parse(serverBox.Text).Count; countText.Text = n == 1 ? "1 server" : n + " servers"; }

    void Import() {
        var d = new Microsoft.Win32.OpenFileDialog { Filter = "Server lists (*.txt;*.csv;*.xlsx)|*.txt;*.csv;*.xlsx|All files (*.*)|*.*", Title = "Import a list of SCCM servers" };
        if (d.ShowDialog(this) != true) return;
        try {
            var l = HostList.Import(d.FileName);
            serverBox.Text = string.Join("\r\n", HostList.Parse(serverBox.Text + "\n" + string.Join("\n", l)));
            Summary("Imported " + l.Count + " server(s) from " + System.IO.Path.GetFileName(d.FileName) + ".", "");
        } catch (Exception ex) { Summary("Could not read the file: " + ex.Message, "Bad"); }
    }

    void Summary(string text, string kind) {
        string bg = kind == "Bad" ? "BadBg" : (kind == "Ok" ? "OkBg" : (kind == "Busy" ? "AccentSoft" : "Line"));
        string fg = kind == "Bad" ? "BadFg" : (kind == "Ok" ? "OkFg" : (kind == "Busy" ? "Accent" : "Sub"));
        sumBox.Background = (Brush)Resources[bg]; sumText.Foreground = (Brush)Resources[fg]; sumText.Text = text;
        Ui.FadeIn(sumBox, 250);
    }

    void SetBusy(bool on) {
        busy = on;
        btnRun.IsEnabled = !on; runText.Text = on ? "Checking..." : "Check ports";
        runIcon.Data = Geometry.Parse(on ? Ui.IconRadar : Ui.IconPlay);
        Ui.Spin(runIcon, on);
        Ui.Pulse(headRing, on);
        progress.Visibility = on ? Visibility.Visible : Visibility.Hidden;
        progress.IsIndeterminate = on && Ui.Motion;
        Cursor = on ? Cursors.AppStarting : null;
    }

    async Task Run() {
        if (busy) return;
        var list = HostList.Parse(serverBox.Text);
        if (list.Count == 0) { Summary("Enter at least one SCCM server name or IP on the left.", "Bad"); serverBox.Focus(); return; }
        var sel = Engine.ClientPorts.Where(p => chips[p.Key].IsChecked == true).ToList();
        if (sel.Count == 0) { Summary("Tick at least one port.", "Bad"); return; }
        var targets = Engine.Targets(list, sel, chkDc.IsChecked == true, local);
        SetBusy(true);
        Summary("Checking " + targets.Count + " server(s) from " + local.Name + "...", "Busy");
        DrawMap(targets.Select(t => t.Name).ToList(), null);
        var sw = Stopwatch.StartNew();
        try {
            rows = await Engine.Check(targets, args.Int("timeout", 2000));
            Done(sw.Elapsed.TotalSeconds);
        } catch (Exception ex) { Summary("Error: " + ex.GetBaseException().Message, "Bad"); }
        finally { SetBusy(false); }
    }

    void Done(double sec) {
        var closed = rows.Where(r => r.Status == "Closed").ToList();
        var unk = rows.Where(r => r.Status == "Unknown").Select(r => r.Server).Distinct().ToList();
        int nsrv = rows.Select(r => r.Server).Distinct().Count();
        Ui.CountTo(numServers, nsrv, ""); Ui.CountTo(numOpen, rows.Count(r => r.Status == "Open"), ""); Ui.CountTo(numClosed, closed.Count, "");
        numTook.Text = sec.ToString("0.0") + " s";
        string t = nsrv + " server(s), " + rows.Count + " checks in " + sec.ToString("0.0") + " s: ";
        t += closed.Count > 0 ? closed.Count + " closed on " + closed.Select(r => r.Server).Distinct().Count() + " server(s), they need a firewall rule." : "every port is open.";
        if (unk.Count > 0) t += "  Not found: " + string.Join(", ", unk);
        Summary(t, closed.Count > 0 || unk.Count > 0 ? "Bad" : "Ok");
        ShowRows();
        DrawMap(rows.Select(r => r.Server).Distinct().ToList(), rows);
        try { saved = Engine.Save(rows, local, brand, args.Get("out", "")); savedText.Text = "Report saved: " + saved; savedText.ToolTip = saved; }
        catch (Exception ex) { saved = null; savedText.Text = "The report could not be saved: " + ex.Message; }
        btnCopy.IsEnabled = btnSave.IsEnabled = true; btnOpen.IsEnabled = btnFolder.IsEnabled = saved != null;
    }

    void ShowRows() {
        var items = new List<GridRow>();
        foreach (Row r in rows) {
            if (chkClosed.IsChecked == true && r.Status != "Closed") continue;
            bool c = r.Status == "Closed", o = r.Status == "Open";
            items.Add(new GridRow {
                Server = r.Server, IP = r.ServerIP.Length > 0 ? r.ServerIP : "-", Port = r.Port, Role = r.Role, Purpose = r.Purpose, Detail = r.Detail,
                Pill = c ? "CLOSED" : (o ? "Open" : "Not tested"),
                PillBg = (Brush)Resources[c ? "BadFg" : (o ? "OkBg" : "Line")], PillFg = c ? Brushes.White : (Brush)Resources[o ? "OkFg" : "Sub"],
                RowBg = c ? (Brush)Resources["BadBg"] : Brushes.White,
                Tip = r.Port + " on " + r.Server + ": " + r.Purpose + (r.Detail.Length > 0 ? "\n" + r.Detail : "")
            });
        }
        grid.ItemsSource = items;
    }

    // ---------------------------------------------------------------- the network map
    void DrawMap() {
        if (busy) return;
        if (rows.Count > 0) { DrawMap(rows.Select(r => r.Server).Distinct().ToList(), rows); return; }
        DrawMap(HostList.Parse(serverBox.Text), null);
    }

    void DrawMap(List<string> servers, List<Row> result) {
        map.Children.Clear();
        double W = map.ActualWidth, H = map.ActualHeight;
        if (W < 200 || H < 120) return;
        Color acc = (Color)Resources["AccentColor"];
        double cx = 92, cy = H / 2, r = 34;
        // the client, with a pulse ring while checking
        var ring = new Ellipse { Width = r * 2, Height = r * 2, Stroke = (Brush)Resources["AccentHover"], StrokeThickness = 2, Opacity = 0 };
        Canvas.SetLeft(ring, cx - r); Canvas.SetTop(ring, cy - r);
        var halo = new Ellipse { Width = r * 2 + 22, Height = r * 2 + 22, Fill = Ui.B(Color.FromArgb(28, acc.R, acc.G, acc.B)) };
        Canvas.SetLeft(halo, cx - r - 11); Canvas.SetTop(halo, cy - r - 11);
        var node = new Ellipse { Width = r * 2, Height = r * 2, Fill = (Brush)Resources["Accent"] };
        Canvas.SetLeft(node, cx - r); Canvas.SetTop(node, cy - r);
        var monitor = new Path { Data = Geometry.Parse(Ui.IconClient), Stroke = Brushes.White, StrokeThickness = 1.8, Width = 26, Height = 22, Stretch = Stretch.Uniform, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round };
        Canvas.SetLeft(monitor, cx - 13); Canvas.SetTop(monitor, cy - 14);
        var cName = new TextBlock { Text = local.Name, FontWeight = FontWeights.SemiBold, FontSize = 12, Width = 170, TextAlignment = TextAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
        Canvas.SetLeft(cName, cx - 85); Canvas.SetTop(cName, cy + r + 12);
        var cSub = new TextBlock { Text = local.IP, FontSize = 11, Foreground = (Brush)Resources["Sub"], Width = 170, TextAlignment = TextAlignment.Center };
        Canvas.SetLeft(cSub, cx - 85); Canvas.SetTop(cSub, cy + r + 28);

        if (servers.Count == 0) {
            map.Children.Add(halo); map.Children.Add(node); map.Children.Add(monitor); map.Children.Add(cName); map.Children.Add(cSub);
            var hint = new TextBlock { Text = "Enter the SCCM servers on the left, then click \"Check ports\".\nEach server appears here: green = every port open, red = something is blocked.", Foreground = (Brush)Resources["Sub"], FontSize = 13, TextAlignment = TextAlignment.Center, Width = Math.Max(200, W - 260), TextWrapping = TextWrapping.Wrap };
            Canvas.SetLeft(hint, 220); Canvas.SetTop(hint, cy - 20);
            map.Children.Add(hint);
            return;
        }
        double bw = Math.Min(240, Math.Max(170, W * 0.26)), bh = 40, gap = 10;
        int fit = Math.Max(1, (int)((H - 12 + gap) / (bh + gap)));
        bool more = servers.Count > fit;
        int shown = more ? fit - 1 : servers.Count;
        double total = (more ? shown + 1 : shown) * (bh + gap) - gap;
        double y0 = (H - total) / 2, bx = W - bw - 14;
        bool label = shown <= 4 && result != null;
        for (int i = 0; i < shown + (more ? 1 : 0); i++) {
            double y = y0 + i * (bh + gap), my = y + bh / 2;
            string name = i < shown ? servers[i] : "";
            string state = result == null ? "busy" : "", text, blocked = "";
            if (i >= shown) {
                var rest = servers.Skip(shown).ToList();
                int bad = result == null ? 0 : rest.Count(s => result.Any(x => x.Server == s && x.Status != "Open"));
                text = "+" + rest.Count + " more" + (bad > 0 ? " · " + bad + " with problems" : "");
                state = result == null ? "busy" : (bad > 0 ? "bad" : "ok");
            } else if (result == null) {
                text = name;
                state = busy ? "busy" : "idle";
            } else {
                var sr = result.Where(x => x.Server == name).ToList();
                int nc = sr.Count(x => x.Status == "Closed"), no = sr.Count(x => x.Status == "Open");
                if (sr.Count > 0 && sr[0].Status == "Unknown") { state = "unk"; text = name + " · not found"; }
                else if (nc > 0) { state = "bad"; text = name + " · " + nc + " closed"; blocked = string.Join(", ", sr.Where(x => x.Status == "Closed").Select(x => x.Port.Replace("ICMP", "Ping")).Take(4)) + (nc > 4 ? "…" : "") + " blocked"; }
                else { state = "ok"; text = name + " · " + no + "/" + sr.Count + " open"; }
            }
            Brush line = state == "ok" ? (Brush)Resources["OkFg"] : state == "bad" ? (Brush)Resources["BadFg"] : state == "unk" ? (Brush)Resources["Sub"] : state == "busy" ? (Brush)Resources["AccentHover"] : (Brush)Resources["Field"];
            var pf = new PathFigure { StartPoint = new Point(cx + r + 4, cy) };
            double mid = (cx + r + bx) / 2;
            pf.Segments.Add(new BezierSegment(new Point(mid, cy), new Point(mid, my), new Point(bx, my), true));
            var pg = new PathGeometry(); pg.Figures.Add(pf);
            var link = new Path { Data = pg, Stroke = line, StrokeThickness = state == "idle" ? 2 : 3, StrokeDashArray = new DoubleCollection { 3, 2 }, StrokeDashCap = PenLineCap.Round };
            map.Children.Add(link);
            if (state == "ok" || state == "busy") Ui.Flow(link, true, state == "busy" ? 450 : 900);
            if (blocked.Length > 0 && label) {
                Point pt, tan; pg.GetPointAtFractionLength(0.55, out pt, out tan);
                var tag = new Border { Background = Brushes.White, CornerRadius = new CornerRadius(5), Padding = new Thickness(6, 1, 6, 2), BorderBrush = (Brush)Resources["BadBg"], BorderThickness = new Thickness(1),
                    Child = new TextBlock { Text = blocked, Foreground = (Brush)Resources["BadFg"], FontSize = 11.5, FontWeight = FontWeights.SemiBold } };
                tag.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                Canvas.SetLeft(tag, Math.Max(cx + r + 8, Math.Min(bx - tag.DesiredSize.Width - 6, pt.X - tag.DesiredSize.Width / 2))); Canvas.SetTop(tag, pt.Y - 11);
                Panel.SetZIndex(tag, 5);
                map.Children.Add(tag);
            }
            var box = new Border {
                Width = bw, Height = bh, CornerRadius = new CornerRadius(10), BorderThickness = new Thickness(1.2),
                Background = (Brush)Resources[state == "ok" ? "OkBg" : state == "bad" ? "BadBg" : state == "busy" ? "AccentSoft" : state == "unk" ? "Line" : "Page"],
                BorderBrush = state == "idle" ? (Brush)Resources["Field"] : line,
                ToolTip = i < shown && result != null ? string.Join("\n", result.Where(x => x.Server == name).Select(x => x.Port + "  " + x.Status + (x.Status == "Open" ? "" : ": " + x.Detail))) : null
            };
            var sp = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 8, 0) };
            var gl = new Path { Data = Geometry.Parse(state == "ok" ? Ui.IconCheck : Ui.IconServers), Stroke = state == "idle" ? (Brush)Resources["Sub"] : line, StrokeThickness = 1.8, Width = 14, Height = 14, Stretch = Stretch.Uniform, Margin = new Thickness(0, 0, 8, 0), StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round };
            sp.Children.Add(gl);
            sp.Children.Add(new TextBlock { Text = text, FontSize = 13, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis, MaxWidth = bw - 46,
                Foreground = state == "ok" ? Ui.B("#14532D") : state == "bad" ? Ui.B("#7A1A12") : (Brush)Resources["Ink"] });
            box.Child = sp;
            Canvas.SetLeft(box, bx); Canvas.SetTop(box, y);
            map.Children.Add(box);
            if (result != null) Ui.Pop(box, 70 * i);
        }
        map.Children.Add(ring); map.Children.Add(halo); map.Children.Add(node); map.Children.Add(monitor); map.Children.Add(cName); map.Children.Add(cSub);
        Ui.Pulse(ring, busy);
    }

    // ---------------------------------------------------------------- tests: check, picture, results file, close
    async Task RunTest() {
        string dir = args.Get("test", ""); string tag = args.Get("tag", "");
        var log = new StringBuilder();
        try {
            Directory.CreateDirectory(dir);
            if (args.Has("demo")) {
                Demo();
                Ui.DoEvents(); await Task.Delay(300);
                Ui.Shot(this, System.IO.Path.Combine(dir, "agent-demo" + tag + ".png"));
            } else {
                await Run();
                await Task.Delay(900); Ui.DoEvents();
                Ui.Shot(this, System.IO.Path.Combine(dir, "agent-result" + tag + ".png"));
            }
            var items = (grid.ItemsSource as List<GridRow>) ?? new List<GridRow>();
            log.AppendLine("rows=" + rows.Count);
            log.AppendLine("gridrows=" + items.Count);
            log.AppendLine("closed=" + rows.Count(r => r.Status == "Closed"));
            log.AppendLine("open=" + rows.Count(r => r.Status == "Open"));
            log.AppendLine("unknown=" + rows.Count(r => r.Status == "Unknown"));
            log.AppendLine("closedred=" + items.Count(i => i.Pill == "CLOSED" && ((SolidColorBrush)i.PillBg).Color == Ui.C("#B42318")));
            log.AppendLine("saved=" + saved);
            log.AppendLine("summary=" + sumText.Text);
            log.AppendLine("ticket=" + Engine.Ticket(rows, local).Replace("\r", "").Replace("\n", " | "));
            foreach (Row r in rows) log.AppendLine("row=" + r.Server + "|" + r.ServerIP + "|" + r.Port + "|" + r.Status + "|" + r.Detail);
        } catch (Exception ex) { log.AppendLine("error=" + ex); ExitCode = 3; }
        try { File.WriteAllText(System.IO.Path.Combine(dir, "agent" + (args.Has("demo") ? "-demo" : "") + tag + ".txt"), log.ToString()); } catch { }
        Close();
    }

    // Sample results for pictures (user guide, tests): nothing is checked.
    void Demo() {
        serverBox.Text = "CM01.contoso.local\r\nDP02.contoso.local\r\nSUP01.contoso.local";
        local.Name = "WS-FIN-014"; local.IP = "10.20.4.14"; local.Domain = "contoso.local";
        clientName.Text = local.Name; clientMore.Text = "IP 10.20.4.14  ·  contoso.local";
        rows = new List<Row>();
        string[] srv = { "CM01.contoso.local", "DP02.contoso.local", "SUP01.contoso.local" };
        string[] ips = { "10.10.1.20", "10.10.1.22", "10.10.1.24" };
        for (int s = 0; s < 3; s++) foreach (PortDef p in Engine.ClientPorts) {
            bool bad = s == 1 && (p.Key == "445" || p.Key == "8530" || p.Key == "8531");
            rows.Add(new Row { Server = srv[s], ServerIP = ips[s], Group = "SCCM server", Key = p.Key, Port = p.Label, Role = p.Role, Purpose = p.Purpose,
                Status = bad ? "Closed" : "Open", Detail = bad ? "No answer: blocked by a firewall (or the machine is off)" : (p.Kind == PortKind.Icmp ? "Reply in 1 ms" : "Connected") });
        }
        Done(2.8);
        saved = System.IO.Path.Combine(Files.ExeFolder, "Reports", "SCCM-Ports-WS-FIN-014.html");
        savedText.Text = "Report saved next to the checker: Reports\\SCCM-Ports-WS-FIN-014.html";
    }

    // ---------------------------------------------------------------- layout
    const string Xaml = @"
<Grid xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'>
  <Grid.Resources>
    <Style TargetType='DataGrid'>
      <Setter Property='Background' Value='White'/><Setter Property='BorderThickness' Value='0'/><Setter Property='GridLinesVisibility' Value='Horizontal'/>
      <Setter Property='HorizontalGridLinesBrush' Value='{DynamicResource Line}'/><Setter Property='HeadersVisibility' Value='Column'/><Setter Property='RowHeight' Value='38'/>
      <Setter Property='AutoGenerateColumns' Value='False'/><Setter Property='CanUserAddRows' Value='False'/><Setter Property='CanUserDeleteRows' Value='False'/>
      <Setter Property='IsReadOnly' Value='True'/><Setter Property='SelectionMode' Value='Extended'/><Setter Property='FontSize' Value='12.5'/>
      <Setter Property='VirtualizingPanel.IsVirtualizing' Value='True'/><Setter Property='EnableRowVirtualization' Value='True'/>
    </Style>
    <Style TargetType='DataGridColumnHeader'>
      <Setter Property='Background' Value='White'/><Setter Property='Foreground' Value='{DynamicResource Sub}'/><Setter Property='FontWeight' Value='SemiBold'/><Setter Property='FontSize' Value='12'/>
      <Setter Property='Padding' Value='10,8'/><Setter Property='BorderBrush' Value='{DynamicResource Line}'/><Setter Property='BorderThickness' Value='0,0,0,1'/>
    </Style>
    <Style TargetType='DataGridRow'><Setter Property='Background' Value='{Binding RowBg}'/><Setter Property='ToolTip' Value='{Binding Tip}'/></Style>
    <Style TargetType='DataGridCell'>
      <Style.Resources><Style TargetType='TextBlock'><Setter Property='TextTrimming' Value='CharacterEllipsis'/></Style></Style.Resources>
      <Setter Property='BorderThickness' Value='0'/><Setter Property='Padding' Value='10,0'/><Setter Property='Background' Value='Transparent'/>
      <Setter Property='Template'><Setter.Value>
        <ControlTemplate TargetType='DataGridCell'><Border Background='{TemplateBinding Background}' Padding='{TemplateBinding Padding}'><ContentPresenter VerticalAlignment='Center'/></Border></ControlTemplate>
      </Setter.Value></Setter>
      <Style.Triggers><Trigger Property='IsSelected' Value='True'><Setter Property='Background' Value='{DynamicResource AccentSoft}'/><Setter Property='Foreground' Value='{DynamicResource Ink}'/></Trigger></Style.Triggers>
    </Style>
    <Style x:Key='TileNum' TargetType='TextBlock'><Setter Property='FontSize' Value='26'/><Setter Property='FontWeight' Value='SemiBold'/></Style>
    <Style x:Key='TileLbl' TargetType='TextBlock'><Setter Property='FontSize' Value='12'/><Setter Property='Foreground' Value='{DynamicResource Sub}'/></Style>
  </Grid.Resources>
  <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='*'/><RowDefinition Height='Auto'/></Grid.RowDefinitions>

  <!-- header -->
  <Border Background='{DynamicResource Header}' Padding='28,12'>
    <Grid>
      <Grid.ColumnDefinitions><ColumnDefinition Width='Auto'/><ColumnDefinition Width='*'/><ColumnDefinition Width='Auto'/></Grid.ColumnDefinitions>
      <Grid Width='44' Height='44' VerticalAlignment='Center'>
        <Ellipse x:Name='HeadRing' Stroke='White' StrokeThickness='2' Opacity='0'/>
        <Border CornerRadius='11' Background='{DynamicResource HeaderTile}'>
          <Path Data='M3,4 H21 V16 H3 Z M8,20 H16 M12,16 V20' Stroke='White' StrokeThickness='2' Width='22' Height='20' Stretch='Uniform' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round'/>
        </Border>
      </Grid>
      <StackPanel Grid.Column='1' Margin='14,0,16,0' VerticalAlignment='Center'>
        <TextBlock Text='SCCM Port Checker' FontSize='20' FontWeight='SemiBold' Foreground='White' TextTrimming='CharacterEllipsis'/>
        <TextBlock Text='Run on a client: checks every port it needs to reach the SCCM servers. Portable, no install.' FontSize='13' Foreground='{DynamicResource HeaderSub}' TextTrimming='CharacterEllipsis'/>
      </StackPanel>
      <StackPanel Grid.Column='2' VerticalAlignment='Center'>
        <TextBlock Text='THIS CLIENT' FontSize='11' FontWeight='SemiBold' Foreground='{DynamicResource HeaderSub}' HorizontalAlignment='Right'/>
        <TextBlock x:Name='ClientName' FontSize='14' FontWeight='SemiBold' Foreground='White' HorizontalAlignment='Right' MaxWidth='340' TextTrimming='CharacterEllipsis'/>
        <TextBlock x:Name='ClientMore' FontSize='12' Foreground='{DynamicResource HeaderSub}' HorizontalAlignment='Right' MaxWidth='340' TextTrimming='CharacterEllipsis'/>
      </StackPanel>
    </Grid>
  </Border>

  <!-- body -->
  <!-- the body fills the window; on a small screen (150% on a laptop) it keeps a usable size and scrolls -->
  <ScrollViewer Grid.Row='1' x:Name='BodyScroll' VerticalScrollBarVisibility='Auto' HorizontalScrollBarVisibility='Disabled' Focusable='False'>
  <Border Padding='24,16,24,12' MinHeight='610' Height='{Binding ViewportHeight, ElementName=BodyScroll}'>
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width='300'/><ColumnDefinition Width='18'/><ColumnDefinition Width='*'/></Grid.ColumnDefinitions>
    <Grid>
      <Grid.RowDefinitions><RowDefinition Height='*' MinHeight='200'/><RowDefinition Height='Auto'/><RowDefinition Height='Auto'/></Grid.RowDefinitions>
      <Border x:Name='CardServers' Style='{DynamicResource Card}'>
        <DockPanel>
          <StackPanel DockPanel.Dock='Top' Margin='0,0,0,8'>
            <TextBlock Text='SCCM servers' Style='{DynamicResource H2}'/>
            <TextBlock Text='Name or IP, one per line: management point, distribution point, software update point.' Style='{DynamicResource SubText}' Margin='0,2,0,0'/>
          </StackPanel>
          <Grid DockPanel.Dock='Bottom' Margin='0,10,0,0'>
            <Grid.ColumnDefinitions><ColumnDefinition Width='Auto'/><ColumnDefinition Width='Auto'/><ColumnDefinition Width='*'/></Grid.ColumnDefinitions>
            <Button x:Name='BtnImport' ToolTip='A .txt, .csv or .xlsx file with one server per line or a Server / Name / IP column'>
              <StackPanel Orientation='Horizontal'><Path Style='{DynamicResource Glyph}' Data='M12,4 V15 M7.5,10.5 L12,15 L16.5,10.5 M5,19 H19'/><TextBlock Text='Import list...'/></StackPanel>
            </Button>
            <Button x:Name='BtnClear' Grid.Column='1' Content='Clear' Margin='8,0,0,0'/>
            <TextBlock x:Name='CountText' Grid.Column='2' Style='{DynamicResource SubText}' TextWrapping='NoWrap' HorizontalAlignment='Right' VerticalAlignment='Center'/>
          </Grid>
          <TextBox x:Name='ServerBox' MinHeight='64' Style='{DynamicResource FieldBox}' AcceptsReturn='True' TextWrapping='NoWrap' VerticalScrollBarVisibility='Auto' HorizontalScrollBarVisibility='Auto'/>
        </DockPanel>
      </Border>
      <Border x:Name='CardPorts' Grid.Row='1' Style='{DynamicResource Card}' Margin='0,14,0,0'>
        <StackPanel>
          <TextBlock Text='Ports' Style='{DynamicResource H2}'/>
          <TextBlock Text='Point at a port to see what SCCM uses it for.' Style='{DynamicResource SubText}' Margin='0,2,0,10'/>
          <WrapPanel x:Name='PortPanel'/>
          <CheckBox x:Name='ChkDc' Style='{DynamicResource Tick}' Margin='0,6,0,0'><TextBlock TextWrapping='Wrap'/></CheckBox>
        </StackPanel>
      </Border>
      <Button x:Name='BtnRun' Grid.Row='2' Style='{DynamicResource Primary}' Margin='0,14,0,0' ToolTip='F5 or Ctrl+Enter'>
        <StackPanel Orientation='Horizontal'>
          <Path x:Name='RunIcon' Data='M8,5 L19,12 L8,19 Z' Stroke='{DynamicResource AccentText}' StrokeThickness='2' Width='16' Height='16' Stretch='Uniform' Margin='0,0,10,0' StrokeLineJoin='Round' StrokeStartLineCap='Round' StrokeEndLineCap='Round'/>
          <TextBlock x:Name='RunText' Text='Check ports'/>
        </StackPanel>
      </Button>
    </Grid>

    <Grid Grid.Column='2'>
      <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='Auto'/><RowDefinition Height='1.1*' MinHeight='150'/><RowDefinition Height='*' MinHeight='120'/><RowDefinition Height='Auto'/></Grid.RowDefinitions>
      <UniformGrid x:Name='Tiles' Columns='4'>
        <Border Style='{DynamicResource Card}' Padding='16,10' Margin='0,0,6,0'><StackPanel><TextBlock x:Name='NumServers' Text='-' Style='{StaticResource TileNum}'/><TextBlock Text='Servers' Style='{StaticResource TileLbl}'/></StackPanel></Border>
        <Border Style='{DynamicResource Card}' Padding='16,10' Margin='6,0,6,0'><StackPanel><TextBlock x:Name='NumOpen' Text='-' Style='{StaticResource TileNum}' Foreground='{DynamicResource OkFg}'/><TextBlock Text='Open' Style='{StaticResource TileLbl}'/></StackPanel></Border>
        <Border Style='{DynamicResource Card}' Padding='16,10' Margin='6,0,6,0'><StackPanel><TextBlock x:Name='NumClosed' Text='-' Style='{StaticResource TileNum}' Foreground='{DynamicResource BadFg}'/><TextBlock Text='Closed: need a firewall rule' Style='{StaticResource TileLbl}' TextTrimming='CharacterEllipsis'/></StackPanel></Border>
        <Border Style='{DynamicResource Card}' Padding='16,10' Margin='6,0,0,0'><StackPanel><TextBlock x:Name='NumTook' Text='-' Style='{StaticResource TileNum}'/><TextBlock Text='Took' Style='{StaticResource TileLbl}'/></StackPanel></Border>
      </UniformGrid>
      <StackPanel Grid.Row='1' Margin='0,12,0,0'>
        <Border x:Name='SumBox' CornerRadius='8' Padding='12,7' Background='{DynamicResource Line}'>
          <TextBlock x:Name='SumText' Text='Enter the servers and click &quot;Check ports&quot;. Red = closed: needs a firewall rule.' Foreground='{DynamicResource Sub}' FontWeight='SemiBold' TextWrapping='Wrap'/>
        </Border>
        <ProgressBar x:Name='Progress' Style='{DynamicResource Thin}' Margin='0,6,0,0' Visibility='Hidden' Maximum='100'/>
      </StackPanel>
      <Border x:Name='CardMap' Grid.Row='2' Style='{DynamicResource Card}' Padding='8' Margin='0,8,0,0'>
        <Border x:Name='MapHost' ClipToBounds='True'><Canvas x:Name='Map'/></Border>
      </Border>
      <Border x:Name='CardTable' Grid.Row='3' Style='{DynamicResource Card}' Padding='6,4' Margin='0,14,0,0'>
        <DataGrid x:Name='Results'>
          <DataGrid.Columns>
            <DataGridTextColumn Header='Server' Binding='{Binding Server}' Width='1.2*' MinWidth='130'/>
            <DataGridTextColumn Header='IP' Binding='{Binding IP}' Width='112' MinWidth='100'/>
            <DataGridTextColumn Header='Port' Binding='{Binding Port}' Width='92' MinWidth='86'/>
            <DataGridTemplateColumn Header='Status' Width='104' MinWidth='100' SortMemberPath='Pill'>
              <DataGridTemplateColumn.CellTemplate><DataTemplate>
                <Border Background='{Binding PillBg}' CornerRadius='10' Padding='10,2' HorizontalAlignment='Left'><TextBlock Text='{Binding Pill}' Foreground='{Binding PillFg}' FontSize='11.5' FontWeight='SemiBold'/></Border>
              </DataTemplate></DataGridTemplateColumn.CellTemplate>
            </DataGridTemplateColumn>
            <DataGridTextColumn Header='To role' Binding='{Binding Role}' Width='1.3*' MinWidth='140'/>
            <DataGridTextColumn Header='What SCCM uses it for' Binding='{Binding Purpose}' Width='2*' MinWidth='170'/>
            <DataGridTextColumn Header='Detail' Binding='{Binding Detail}' Width='1.4*' MinWidth='130'/>
          </DataGrid.Columns>
        </DataGrid>
      </Border>
      <Grid x:Name='Actions' Grid.Row='4' Margin='0,12,0,0'>
        <Grid.ColumnDefinitions><ColumnDefinition Width='Auto'/><ColumnDefinition Width='Auto'/><ColumnDefinition Width='*'/></Grid.ColumnDefinitions>
        <CheckBox x:Name='ChkClosed' Style='{DynamicResource Tick}' Content='Closed only' VerticalAlignment='Center' Margin='0,0,16,0'/>
        <StackPanel Grid.Column='1' Orientation='Horizontal'>
          <Button x:Name='BtnCopy' IsEnabled='False' Margin='0,0,8,0' ToolTip='The ports to open, ready to paste into a ticket for the security / firewall team'>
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
                   Text='UDP ports (PXE, Wake on LAN, multicast) cannot be tested with a connection test.'/>
      </Grid>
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
