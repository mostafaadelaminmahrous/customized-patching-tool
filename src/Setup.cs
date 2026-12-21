// Customized Patching Tool Setup (Setup.exe): a modern install wizard, styled like the tool's modern window,
// for the MSI that sits next to it in the same folder. It does not unpack anything: it hands the MSI to Windows
// Installer (MsiInstallProduct) and shows Windows Installer's own progress. SCCM keeps deploying the MSI silently.
//
//   Setup.exe                 wizard (install, or repair / remove when this version is installed)
//   Setup.exe /screens <dir>  saves a picture of every page (tests), installs nothing
// Build: src\Build-Binaries.ps1. Sign it with Sign-Tool.ps1 like the other files.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;

[assembly: AssemblyTitle("Customized Patching Tool Setup")]
[assembly: AssemblyProduct("Customized Patching Tool")]
[assembly: AssemblyCompany("Mostafa Adel Amin")]
[assembly: AssemblyDescription("Installs the Customized Patching Tool (Windows Installer package next to this program).")]
[assembly: AssemblyCopyright("Developed by Mostafa Adel Amin")]
[assembly: AssemblyVersion("1.1.0.0")]
[assembly: AssemblyFileVersion("1.1.0.0")]

static class Msi {
    public delegate int UiHandler(IntPtr context, uint messageType, [MarshalAs(UnmanagedType.LPWStr)] string message);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] public static extern int MsiSetInternalUI(int level, IntPtr window);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] public static extern UiHandler MsiSetExternalUI(UiHandler handler, uint filter, IntPtr context);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] public static extern uint MsiInstallProduct(string package, string commandLine);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] public static extern uint MsiConfigureProductEx(string product, int level, int state, string commandLine);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] public static extern uint MsiEnableLog(uint mode, string file, uint attributes);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] public static extern uint MsiEnumRelatedProducts(string upgradeCode, uint reserved, uint index, StringBuilder product);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] public static extern uint MsiGetProductInfo(string product, string property, StringBuilder value, ref uint size);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] public static extern uint MsiOpenPackageEx(string package, uint options, out IntPtr handle);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] public static extern uint MsiGetProperty(IntPtr handle, string name, StringBuilder value, ref uint size);
    [DllImport("msi.dll")] public static extern uint MsiCloseHandle(IntPtr handle);

    public static string ProductInfo(string code, string prop) {
        uint n = 512; StringBuilder sb = new StringBuilder((int)n);
        return MsiGetProductInfo(code, prop, sb, ref n) == 0 ? sb.ToString() : "";
    }
    // ProductCode, ProductVersion, UpgradeCode of a package file.
    public static Dictionary<string, string> PackageProperties(string file) {
        var d = new Dictionary<string, string>();
        IntPtr h;
        if (MsiOpenPackageEx(file, 1 /* ignore machine state */, out h) != 0) return d;
        try {
            foreach (string p in new[] { "ProductCode", "ProductVersion", "UpgradeCode", "ProductName" }) {
                uint n = 256; StringBuilder sb = new StringBuilder((int)n);
                if (MsiGetProperty(h, p, sb, ref n) == 0) d[p] = sb.ToString();
            }
        } finally { MsiCloseHandle(h); }
        return d;
    }
}

class SetupWindow : Window {
    // Colours of the tool's modern window (ModernUI.xaml).
    static readonly Brush Accent = Hex("#1F4E79"), Text = Hex("#1B1F24"), Muted = Hex("#5F6670"), Faint = Hex("#9AA0A6"),
        Page = Hex("#FBFBFC"), Nav = Hex("#F5F6F8"), Line = Hex("#E3E6EA"), Selected = Hex("#E4ECF4"), Ok = Hex("#1E7E34"), Bad = Hex("#C42B1C");
    static Brush Hex(string h) { var b = (SolidColorBrush)new BrushConverter().ConvertFromString(h); b.Freeze(); return b; }

    readonly string[] steps = { "Welcome", "Install location", "Install", "Done" };
    readonly List<Border> stepRows = new List<Border>();
    readonly Grid content = new Grid();
    readonly StackPanel buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
    readonly string msiPath, version, productCode, upgradeCode;
    public static bool ScreensOnly;
    readonly string installedCode, installedVersion, oldFolder;
    string installDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "CustomizedPatchingTool");
    string menuText = "";   // why the SCCM console menu was not added
    bool menuAdded;
    bool shortcuts = true, consoleMenu, openTool = true, cancel, busy;
    bool maintenance;   // this very version is installed: repair or remove
    int step;
    readonly bool consoleFound;

    // install page
    ProgressBar bar; TextBlock pct, actionText; StackPanel log;
    long total, done, stepSize; bool forward = true, useActionData;
    uint result = 0; string resultText = "";
    Msi.UiHandler handler;

    public SetupWindow(string msi) {
        msiPath = msi;
        var props = msi != null ? Msi.PackageProperties(msi) : new Dictionary<string, string>();
        version = props.ContainsKey("ProductVersion") ? props["ProductVersion"] : "1.1.0";
        productCode = props.ContainsKey("ProductCode") ? props["ProductCode"] : "";
        upgradeCode = props.ContainsKey("UpgradeCode") ? props["UpgradeCode"] : "{6E1C2A4F-3B7D-4C55-9A1E-2F0C8D4B7A11}";
        StringBuilder sb = new StringBuilder(39);
        if (Msi.MsiEnumRelatedProducts(upgradeCode, 0, 0, sb) == 0) {
            installedCode = sb.ToString();
            installedVersion = Msi.ProductInfo(installedCode, "VersionString");
            string loc = Msi.ProductInfo(installedCode, "InstallLocation");
            using (var k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"Software\CustomizedPatchingTool")) {
                if (k != null && k.GetValue("InstallDir") is string) loc = (string)k.GetValue("InstallDir");
            }
            oldFolder = (loc ?? "").TrimEnd('\\');
            maintenance = installedCode.Equals(productCode, StringComparison.OrdinalIgnoreCase);
            if (maintenance && oldFolder.Length > 0) installDir = oldFolder;
        }
        consoleFound = FindConsole();
        consoleMenu = consoleFound;

        Title = "Customized Patching Tool Setup";
        Width = 760; Height = 500; ResizeMode = ResizeMode.NoResize; WindowStartupLocation = WindowStartupLocation.CenterScreen;
        FontFamily = new FontFamily("Segoe UI"); FontSize = 13; Background = Page; Foreground = Text;
        UseLayoutRounding = true; SnapsToDevicePixels = true;
        try { Icon = BitmapFrame.Create(new Uri(Assembly.GetExecutingAssembly().Location)); } catch { }
        Resources.MergedDictionaries.Add((ResourceDictionary)XamlReader.Parse(Styles));
        Closing += (s, e) => { if (busy) { e.Cancel = true; AskCancel(); } };

        var root = new Grid { Background = Page };
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(220) });
        root.ColumnDefinitions.Add(new ColumnDefinition());
        var nav = new Border { Background = Nav, BorderBrush = Line, BorderThickness = new Thickness(0, 0, 1, 0), Padding = new Thickness(18, 22, 14, 18) };
        var navStack = new DockPanel { LastChildFill = false };
        var brand = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 26) };
        DockPanel.SetDock(brand, Dock.Top);
        brand.Children.Add(new Border { Width = 40, Height = 40, CornerRadius = new CornerRadius(9), Background = Accent, Margin = new Thickness(0, 0, 10, 0),
            Child = new TextBlock { Text = "CP", Foreground = Brushes.White, FontWeight = FontWeights.Bold, FontSize = 15, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center } });
        var bt = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        bt.Children.Add(new TextBlock { Text = "Customized Patching Tool", FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, Width = 130 });
        bt.Children.Add(new TextBlock { Text = "Setup \u00b7 version " + version, Foreground = Muted, FontSize = 11.5 });
        brand.Children.Add(bt);
        navStack.Children.Add(brand);
        for (int i = 0; i < steps.Length; i++) {
            var row = new Border { CornerRadius = new CornerRadius(6), Padding = new Thickness(8, 7, 8, 7), Margin = new Thickness(0, 0, 0, 3) };
            DockPanel.SetDock(row, Dock.Top);
            stepRows.Add(row); navStack.Children.Add(row);
        }
        var foot = new TextBlock { Text = "Developed by Mostafa Adel Amin", Foreground = Faint, FontSize = 11, TextWrapping = TextWrapping.Wrap };
        DockPanel.SetDock(foot, Dock.Bottom); navStack.Children.Add(foot);
        nav.Child = navStack;
        root.Children.Add(nav);

        var main = new DockPanel { Margin = new Thickness(30, 26, 26, 20) };
        Grid.SetColumn(main, 1);
        DockPanel.SetDock(buttons, Dock.Bottom);
        main.Children.Add(buttons);
        main.Children.Add(content);
        root.Children.Add(main);
        Content = root;
        if (maintenance) steps[0] = "Repair or remove";
        Show(0);
    }

    const string Styles = @"<ResourceDictionary xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'>
  <Style x:Key='Btn' TargetType='Button'>
    <Setter Property='Padding' Value='20,7'/><Setter Property='Margin' Value='8,0,0,0'/><Setter Property='MinWidth' Value='88'/>
    <Setter Property='Background' Value='White'/><Setter Property='Foreground' Value='#1B1F24'/><Setter Property='BorderBrush' Value='#D0D4DA'/>
    <Setter Property='Cursor' Value='Hand'/><Setter Property='FocusVisualStyle' Value='{x:Null}'/>
    <Setter Property='Template'><Setter.Value><ControlTemplate TargetType='Button'>
      <Border x:Name='b' CornerRadius='6' Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' BorderThickness='1' Padding='{TemplateBinding Padding}'>
        <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/></Border>
      <ControlTemplate.Triggers>
        <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Opacity' Value='0.88'/></Trigger>
        <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='b' Property='BorderBrush' Value='#1F4E79'/></Trigger>
        <Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.45'/></Trigger>
      </ControlTemplate.Triggers></ControlTemplate></Setter.Value></Setter>
  </Style>
  <Style x:Key='Primary' TargetType='Button' BasedOn='{StaticResource Btn}'>
    <Setter Property='Background' Value='#1F4E79'/><Setter Property='Foreground' Value='White'/><Setter Property='BorderBrush' Value='#1F4E79'/>
  </Style>
  <Style TargetType='CheckBox'><Setter Property='Margin' Value='0,10,0,0'/><Setter Property='Foreground' Value='#1B1F24'/></Style>
  <Style TargetType='ProgressBar'><Setter Property='Height' Value='6'/><Setter Property='Foreground' Value='#1F4E79'/><Setter Property='Background' Value='#EDEFF2'/><Setter Property='BorderThickness' Value='0'/>
    <Setter Property='Template'><Setter.Value><ControlTemplate TargetType='ProgressBar'>
      <Grid><Border CornerRadius='3' Background='{TemplateBinding Background}'/>
        <Border x:Name='PART_Track'/><Border x:Name='PART_Indicator' HorizontalAlignment='Left' CornerRadius='3' Background='{TemplateBinding Foreground}'/></Grid>
    </ControlTemplate></Setter.Value></Setter></Style>
</ResourceDictionary>";

    // ------------------------------------------------------------------ pages
    void Show(int s) {
        step = s;
        for (int i = 0; i < stepRows.Count; i++) {
            bool on = i == s, past = i < s;
            var row = stepRows[i];
            row.Background = on ? Selected : Brushes.Transparent;
            var sp = new StackPanel { Orientation = Orientation.Horizontal };
            var circle = new Border { Width = 22, Height = 22, CornerRadius = new CornerRadius(11), BorderThickness = new Thickness(1.5), Margin = new Thickness(0, 0, 10, 0),
                BorderBrush = on || past ? Accent : Faint, Background = on ? Accent : Brushes.Transparent,
                Child = new TextBlock { Text = past ? "\u2713" : (i + 1).ToString(), FontSize = 11.5, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
                    Foreground = on ? Brushes.White : past ? Accent : Muted } };
            sp.Children.Add(circle);
            sp.Children.Add(new TextBlock { Text = steps[i], VerticalAlignment = VerticalAlignment.Center, Foreground = on ? Text : Muted, FontWeight = on ? FontWeights.SemiBold : FontWeights.Normal });
            row.Child = sp;
        }
        content.Children.Clear(); buttons.Children.Clear();
        var page = new StackPanel();
        content.Children.Add(page);
        switch (s) {
            case 0: if (maintenance) MaintenancePage(page); else WelcomePage(page); break;
            case 1: LocationPage(page); break;
            case 2: InstallPage(page); break;
            case 3: DonePage(page); break;
        }
    }

    TextBlock H(string t) { return new TextBlock { Text = t, FontSize = 24, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 6) }; }
    TextBlock P(string t) { return new TextBlock { Text = t, Foreground = Muted, TextWrapping = TextWrapping.Wrap, LineHeight = 19 }; }
    Border Card(UIElement child) { return new Border { Background = Brushes.White, BorderBrush = Line, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8), Padding = new Thickness(16, 14, 16, 14), Margin = new Thickness(0, 18, 0, 0), Child = child }; }
    UIElement Item(string mark, Brush markBrush, string text) {
        var sp = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
        sp.Children.Add(new TextBlock { Text = mark, Foreground = markBrush, Width = 20, FontWeight = FontWeights.Bold });
        sp.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, MaxWidth = 430 });
        return sp;
    }
    Button Btn(string text, bool primary, RoutedEventHandler click) {
        var b = new Button { Content = text, Style = (Style)Resources[primary ? "Primary" : "Btn"], IsDefault = primary };
        b.Click += click; buttons.Children.Add(b); return b;
    }

    void WelcomePage(StackPanel page) {
        page.Children.Add(H("Welcome"));
        page.Children.Add(P("This installs the Customized Patching Tool: download the latest installers, publish them to SCCM, check agent health and fix vulnerabilities."));
        var list = new StackPanel();
        list.Children.Add(new TextBlock { Text = "What's installed", FontWeight = FontWeights.SemiBold });
        list.Children.Add(Item("\u2713", Ok, "The tool and its signed launchers"));
        list.Children.Add(Item("\u2713", Ok, "Start menu shortcuts (5 windows)"));
        list.Children.Add(Item("\u2713", Ok, "Your settings stay in C:\\ProgramData\\CustomizedPatchingTool"));
        if (installedCode != null) list.Children.Add(Item("\u2192", Accent, "Replaces version " + installedVersion + (oldFolder.Length > 0 ? " in " + oldFolder : "") + "; your settings are kept"));
        page.Children.Add(Card(list));
        if (msiPath == null && !ScreensOnly) page.Children.Add(new TextBlock { Text = "The installer package (CustomizedPatchingTool*.msi) is missing: keep it in the same folder as Setup.exe.", Foreground = Bad, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 14, 0, 0) });
        Btn("Cancel", false, (s, e) => Close());
        Btn("Next", true, (s, e) => Show(1)).IsEnabled = msiPath != null;
    }

    void MaintenancePage(StackPanel page) {
        page.Children.Add(H("Already installed"));
        page.Children.Add(P("Version " + version + " is installed in " + installDir + ". Repair puts back missing or changed files; Remove uninstalls the tool (your settings in ProgramData are kept)."));
        var list = new StackPanel();
        list.Children.Add(Item("\u21bb", Accent, "Repair: reinstalls the tool's files and shortcuts"));
        list.Children.Add(Item("\u2715", Bad, "Remove: uninstalls the tool and its shortcuts"));
        page.Children.Add(Card(list));
        Btn("Cancel", false, (s, e) => Close());
        Btn("Remove", false, (s, e) => { mode = "remove"; steps[2] = "Remove"; Show(2); Run(); });
        Btn("Repair", true, (s, e) => { mode = "repair"; steps[2] = "Repair"; Show(2); Run(); });
    }
    string mode = "install";

    void LocationPage(StackPanel page) {
        page.Children.Add(H("Install location"));
        page.Children.Add(P("Program Files is protected, so the signed files cannot be changed by other users."));
        var c = new StackPanel();
        c.Children.Add(new TextBlock { Text = "Folder", FontWeight = FontWeights.SemiBold });
        var g = new Grid { Margin = new Thickness(0, 8, 0, 0) };
        g.ColumnDefinitions.Add(new ColumnDefinition()); g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var box = new TextBox { Text = installDir, Padding = new Thickness(7, 6, 7, 6), BorderBrush = Hex("#D0D4DA"), VerticalContentAlignment = VerticalAlignment.Center };
        box.TextChanged += (s, e) => installDir = box.Text.Trim();
        g.Children.Add(box);
        var browse = new Button { Content = "Browse", Style = (Style)Resources["Btn"] };
        browse.Click += (s, e) => {
            var d = new System.Windows.Forms.FolderBrowserDialog { Description = "Install the Customized Patching Tool in:", SelectedPath = installDir };
            if (d.ShowDialog() == System.Windows.Forms.DialogResult.OK) {
                string p = d.SelectedPath;
                if (!p.TrimEnd('\\').EndsWith("CustomizedPatchingTool", StringComparison.OrdinalIgnoreCase)) p = Path.Combine(p, "CustomizedPatchingTool");
                box.Text = p;
            }
        };
        Grid.SetColumn(browse, 1); g.Children.Add(browse);
        c.Children.Add(g);
        var cb1 = new CheckBox { Content = "Add Start menu shortcuts", IsChecked = shortcuts };
        cb1.Click += (s, e) => shortcuts = cb1.IsChecked == true;
        c.Children.Add(cb1);
        var cb2 = new CheckBox { Content = consoleFound ? "Add the menu to the SCCM console" : "Add the menu to the SCCM console (no console on this PC: run Setup where you open it)", IsChecked = consoleMenu, IsEnabled = consoleFound };
        cb2.Click += (s, e) => consoleMenu = cb2.IsChecked == true;
        c.Children.Add(cb2);
        page.Children.Add(Card(c));
        Btn("Back", false, (s, e) => Show(0));
        Btn("Install", true, (s, e) => {
            if (installDir.Length < 4 || !Path.IsPathRooted(installDir)) { MessageBox.Show(this, "Choose a full folder path, for example C:\\Program Files\\CustomizedPatchingTool.", Title); return; }
            Show(2); Run();
        });
    }

    void InstallPage(StackPanel page) {
        string verb = mode == "remove" ? "Removing" : mode == "repair" ? "Repairing" : "Installing";
        page.Children.Add(H(verb + "\u2026"));
        actionText = P(mode == "remove" ? "Removing the tool from " + installDir : "Copying files to " + installDir);
        page.Children.Add(actionText);
        var c = new StackPanel();
        var top = new DockPanel();
        pct = new TextBlock { Text = "0%", Foreground = Muted }; DockPanel.SetDock(pct, Dock.Right);
        top.Children.Add(pct); top.Children.Add(new TextBlock { Text = "Progress", FontWeight = FontWeights.SemiBold });
        c.Children.Add(top);
        bar = new ProgressBar { Maximum = 100, Margin = new Thickness(0, 10, 0, 4) };
        c.Children.Add(bar);
        log = new StackPanel();
        c.Children.Add(log);
        page.Children.Add(Card(c));
        Btn("Cancel", false, (s, e) => AskCancel());
    }

    void DonePage(StackPanel page) {
        bool ok = result == 0 || result == 3010;
        bool cancelled = result == 1602;
        page.Children.Add(H(ok ? (mode == "remove" ? "Removed" : "Done") : cancelled ? "Cancelled" : "Not finished"));
        string text = ok
            ? (mode == "remove" ? "The Customized Patching Tool was removed. Your settings are still in C:\\ProgramData\\CustomizedPatchingTool."
                : "The Customized Patching Tool is installed in " + installDir + ". Find it in the Start menu under Customized Patching Tool.")
            : cancelled ? "Nothing was changed." : resultText;
        if (result == 3010) text += " Restart the computer to finish.";
        page.Children.Add(P(text));
        if (ok && mode != "remove" && menuAdded) page.Children.Add(Card(ConsoleGuide()));
        else if (ok && menuText.Length > 0) page.Children.Add(Card(P(menuText)));
        if (!ok && !cancelled) page.Children.Add(new TextBlock { Text = "Setup log: " + LogFile, Foreground = Muted, Margin = new Thickness(0, 10, 0, 0), TextWrapping = TextWrapping.Wrap });
        CheckBox open = null;
        if (ok && mode != "remove") { open = new CheckBox { Content = "Open the Customized Patching Tool now", IsChecked = openTool, Margin = new Thickness(0, 18, 0, 0) }; page.Children.Add(open); }
        Btn("Close", true, (s, e) => {
            if (open != null && open.IsChecked == true) {
                // Through Explorer, so the tool runs as the signed-in user and not as administrator.
                string exe = Path.Combine(installDir, "CustomizedPatchingTool.exe");
                if (File.Exists(exe)) try { Process.Start("explorer.exe", "\"" + exe + "\""); } catch { }
            }
            Close();
        });
    }

    void AskCancel() {
        if (!busy) { Close(); return; }
        if (MessageBox.Show(this, "Stop the setup? What was already changed is undone.", Title, MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes) cancel = true;
    }

    // ------------------------------------------------------------------ Windows Installer
    static string LogFile = Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"CustomizedPatchingTool\Logs"),
        "setup-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".log");

    void AddLog(string mark, Brush b, string text) { log.Children.Add(Item(mark, b, text)); }

    void Run() {
        busy = true;
        if (mode == "install" && installedCode != null && !maintenance)
            AddLog("\u2713", Ok, "Replacing version " + installedVersion + (oldFolder.Length > 0 && !oldFolder.Equals(installDir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) ? " (" + oldFolder + ")" : ""));
        if (mode == "install" && installedCode != null) AddLog("\u2713", Ok, "Your settings are kept");
        AddLog("\u2022", Muted, mode == "remove" ? "Removing files\u2026" : "Copying files\u2026");
        handler = OnMessage;
        string dir = installDir.TrimEnd('\\') + "\\";
        string props = "REBOOT=ReallySuppress MSIRESTARTMANAGERCONTROL=Disable" + (shortcuts ? "" : " NOSHORTCUTS=1");
        var t = new Thread(() => {
            try { Directory.CreateDirectory(System.IO.Path.GetDirectoryName(LogFile)); Msi.MsiEnableLog(0x7FFF /* all but extra debug */, LogFile, 0); } catch { }
            Msi.MsiSetInternalUI(2 /* none */, IntPtr.Zero);
            Msi.MsiSetExternalUI(handler, 0x7AF /* fatal, error, warning, user, files in use, out of disk, action start, action data, progress */, IntPtr.Zero);
            if (mode == "remove" && consoleFound) RunConsoleMenu(dir, " -Uninstall");
            if (mode == "remove") result = Msi.MsiConfigureProductEx(installedCode, 0, 2 /* absent */, "REBOOT=ReallySuppress");
            else if (mode == "repair") result = Msi.MsiInstallProduct(msiPath, "REINSTALL=ALL REINSTALLMODE=amus " + props);
            else result = Msi.MsiInstallProduct(msiPath, "INSTALLDIR=\"" + dir + "\" " + props);
            if (result == 0 && mode != "remove" && consoleMenu) AddConsoleMenu(dir);
            Dispatcher.Invoke(new Action(Finish));
        });
        t.IsBackground = true; t.Start();
    }

    void AddConsoleMenu(string dir) {
        Dispatcher.Invoke(new Action(() => AddLog("\u2022", Muted, "Adding the menu to the SCCM console\u2026")));
        int code = RunConsoleMenu(dir, "");
        menuAdded = code == 0;
        menuText = code == 0 ? "" : "The menu was NOT added to the SCCM console (code " + code + "). Open the tool > Settings > Add to SCCM console to see why.";
    }


    // What to do in the SCCM console, with a small moving picture: right-click a collection, the menu opens.
    UIElement ConsoleGuide() {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(176) }); g.ColumnDefinitions.Add(new ColumnDefinition());
        g.Children.Add((UIElement)XamlReader.Parse(ScreensOnly || !SystemParameters.ClientAreaAnimation ? Demo.Replace("@TRIGGERS@", "") : Demo.Replace("@TRIGGERS@", DemoMotion)));
        var sp = new StackPanel { Margin = new Thickness(14, 0, 0, 0) }; Grid.SetColumn(sp, 1); g.Children.Add(sp);
        sp.Children.Add(new TextBlock { Text = "The menu is in the SCCM console", FontWeight = FontWeights.SemiBold, FontSize = 14, TextWrapping = TextWrapping.Wrap });
        string[] t = { "Close and reopen the console", "Right-click a device collection", "Pick Customized Patching Tool" };
        for (int i = 0; i < t.Length; i++) {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 9, 0, 0) };
            row.Children.Add(new Border { Width = 20, Height = 20, CornerRadius = new CornerRadius(10), Background = Accent, Margin = new Thickness(0, 0, 8, 0),
                Child = new TextBlock { Text = (i + 1).ToString(), FontSize = 11, Foreground = Brushes.White, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center } });
            row.Children.Add(new TextBlock { Text = t[i], VerticalAlignment = VerticalAlignment.Center });
            sp.Children.Add(row);
            if (!ScreensOnly && SystemParameters.ClientAreaAnimation) {
                var tt = new TranslateTransform(16, 0); row.RenderTransform = tt;
                var ease = new System.Windows.Media.Animation.CubicEase();
                var wait = TimeSpan.FromMilliseconds(200 + 180 * i); var len = new Duration(TimeSpan.FromMilliseconds(450));
                tt.BeginAnimation(TranslateTransform.XProperty, new System.Windows.Media.Animation.DoubleAnimation(16, 0, len) { BeginTime = wait, EasingFunction = ease });
                row.BeginAnimation(OpacityProperty, new System.Windows.Media.Animation.DoubleAnimation(0.2, 1, len) { BeginTime = wait });
            }
        }
        var outer = new StackPanel(); outer.Children.Add(g);
        outer.Children.Add(new Border { Background = Hex("#E4ECF4"), CornerRadius = new CornerRadius(7), Padding = new Thickness(11, 8, 11, 8), Margin = new Thickness(0, 12, 0, 0),
            Child = new TextBlock { Text = "No menu there? The site only allows approved extensions. Open the tool > Settings > Console extension file, and import that file.", TextWrapping = TextWrapping.Wrap, FontSize = 12 } });
        return outer;
    }

    const string Demo = @"<Border xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' Width='176' Height='118' CornerRadius='9' Background='#F5F6F8' BorderBrush='#E3E6EA' BorderThickness='1' VerticalAlignment='Top'>
  <Canvas ClipToBounds='True' Width='174' Height='116'>
    <Border Width='174' Height='16' CornerRadius='8,8,0,0' Background='#1F4E79'/>
    <Border Canvas.Left='8' Canvas.Top='28' Width='28' Height='5' CornerRadius='2.5' Background='#D5DAE1'/><Border Canvas.Left='12' Canvas.Top='42' Width='24' Height='5' CornerRadius='2.5' Background='#9DB6CF'/><Border Canvas.Left='12' Canvas.Top='56' Width='20' Height='5' CornerRadius='2.5' Background='#D5DAE1'/>
    <Border Canvas.Left='46' Canvas.Top='36' Width='120' Height='17' CornerRadius='4' Background='#D6E3F0' x:Name='row'/>
    <Border Canvas.Left='52' Canvas.Top='26' Width='60' Height='5' CornerRadius='2.5' Background='#C3CAD3'/><Border Canvas.Left='52' Canvas.Top='42' Width='52' Height='5' CornerRadius='2.5' Background='#1F4E79'/><Border Canvas.Left='52' Canvas.Top='60' Width='66' Height='5' CornerRadius='2.5' Background='#C3CAD3'/>
    <Border x:Name='menu' Canvas.Left='70' Canvas.Top='52' Width='96' Height='56' CornerRadius='6' Background='White' BorderBrush='#D0D4DA' BorderThickness='1'>
      <Canvas><Border Canvas.Left='8' Canvas.Top='9' Width='34' Height='5' CornerRadius='2.5' Background='#D5DAE1'/><Border Canvas.Left='8' Canvas.Top='21' Width='44' Height='5' CornerRadius='2.5' Background='#D5DAE1'/>
        <Border x:Name='pick' Canvas.Left='4' Canvas.Top='32' Width='86' Height='18' CornerRadius='4' Background='#1F4E79'><TextBlock Text='Patching Tool' FontSize='9.5' FontWeight='SemiBold' Foreground='White' HorizontalAlignment='Center' VerticalAlignment='Center'/></Border></Canvas></Border>
    <Path x:Name='cur' Canvas.Left='66' Canvas.Top='46' Data='M0,0 L0,13 L3.5,10 L5.6,14.6 L7.8,13.7 L5.6,9 L10,9 Z' Fill='#1B1F24' Stroke='White' StrokeThickness='1'><Path.RenderTransform><TranslateTransform X='88' Y='50'/></Path.RenderTransform></Path>
  </Canvas>@TRIGGERS@
</Border>";
    const string DemoMotion = @"<Border.Triggers><EventTrigger RoutedEvent='FrameworkElement.Loaded'><BeginStoryboard><Storyboard RepeatBehavior='Forever' Duration='0:0:5'>
    <DoubleAnimationUsingKeyFrames Storyboard.TargetName='cur' Storyboard.TargetProperty='(UIElement.RenderTransform).(TranslateTransform.X)'><LinearDoubleKeyFrame KeyTime='0:0:0' Value='90'/><SplineDoubleKeyFrame KeyTime='0:0:1' Value='0' KeySpline='0.3,0,0.2,1'/><LinearDoubleKeyFrame KeyTime='0:0:1.8' Value='0'/><SplineDoubleKeyFrame KeyTime='0:0:2.5' Value='88' KeySpline='0.3,0,0.2,1'/></DoubleAnimationUsingKeyFrames>
    <DoubleAnimationUsingKeyFrames Storyboard.TargetName='cur' Storyboard.TargetProperty='(UIElement.RenderTransform).(TranslateTransform.Y)'><LinearDoubleKeyFrame KeyTime='0:0:0' Value='50'/><SplineDoubleKeyFrame KeyTime='0:0:1' Value='0' KeySpline='0.3,0,0.2,1'/><LinearDoubleKeyFrame KeyTime='0:0:1.8' Value='0'/><SplineDoubleKeyFrame KeyTime='0:0:2.5' Value='50' KeySpline='0.3,0,0.2,1'/></DoubleAnimationUsingKeyFrames>
    <DoubleAnimationUsingKeyFrames Storyboard.TargetName='row' Storyboard.TargetProperty='(UIElement.Opacity)'><LinearDoubleKeyFrame KeyTime='0:0:0' Value='0'/><LinearDoubleKeyFrame KeyTime='0:0:1' Value='0'/><LinearDoubleKeyFrame KeyTime='0:0:1.2' Value='1'/></DoubleAnimationUsingKeyFrames>
    <DoubleAnimationUsingKeyFrames Storyboard.TargetName='menu' Storyboard.TargetProperty='(UIElement.Opacity)'><LinearDoubleKeyFrame KeyTime='0:0:0' Value='0'/><LinearDoubleKeyFrame KeyTime='0:0:1.3' Value='0'/><LinearDoubleKeyFrame KeyTime='0:0:1.55' Value='1'/><LinearDoubleKeyFrame KeyTime='0:0:4.6' Value='1'/><LinearDoubleKeyFrame KeyTime='0:0:5' Value='0'/></DoubleAnimationUsingKeyFrames>
    <DoubleAnimationUsingKeyFrames Storyboard.TargetName='pick' Storyboard.TargetProperty='(UIElement.Opacity)'><LinearDoubleKeyFrame KeyTime='0:0:0' Value='0.45'/><LinearDoubleKeyFrame KeyTime='0:0:2.4' Value='0.45'/><LinearDoubleKeyFrame KeyTime='0:0:2.6' Value='1'/></DoubleAnimationUsingKeyFrames>
  </Storyboard></BeginStoryboard></EventTrigger></Border.Triggers>";

    static bool FindConsole() {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SMS_ADMIN_UI_PATH"))) return true;
        foreach (string pf in new[] { Environment.GetEnvironmentVariable("ProgramFiles(x86)"), Environment.GetEnvironmentVariable("ProgramW6432"), Environment.GetEnvironmentVariable("ProgramFiles") })
            foreach (string n in new[] { "Microsoft Endpoint Manager", "Microsoft Configuration Manager Console", "Microsoft Configuration Manager" })
                if (!string.IsNullOrEmpty(pf) && Directory.Exists(Path.Combine(pf, n + @"\AdminConsole\XmlStorage"))) return true;
        return false;
    }

    // Install-ConsoleExtension.ps1: 0 = done, 2 = no console, 3 = no permission, -1 = could not run.
    static int RunConsoleMenu(string dir, string extra) {
        try {
            string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
            string script = Path.Combine(dir, "Install-ConsoleExtension.ps1");
            if (!File.Exists(script)) return -1;
            // Same arguments the tool uses itself: -ExecutionPolicy Bypass only for an unsigned copy.
            string sig = File.ReadAllText(script).Contains("# SIG # Begin signature block") ? "" : "-ExecutionPolicy Bypass ";
            var psi = new ProcessStartInfo(ps, "-NoProfile " + sig + "-File \"" + script + "\" -Quiet" + extra) { UseShellExecute = false, CreateNoWindow = true };
            using (var p = Process.Start(psi)) { return p.WaitForExit(120000) ? p.ExitCode : -1; }
        } catch { return -1; }
    }

    void Finish() {
        busy = false;
        resultText = result == 1603 ? "Windows Installer stopped with an error (1603). The setup log below says why."
            : result == 1618 ? "Another installation is running. Wait until it finishes, then run Setup again."
            : result == 1925 || result == 1730 ? "Run Setup as an administrator."
            : "Windows Installer stopped with error " + result + ".";
        Show(3);
    }

    int OnMessage(IntPtr ctx, uint type, string message) {
        if (cancel) return 2;   // IDCANCEL
        uint kind = type & 0xFF000000;
        switch (kind) {
            case 0x0A000000: Progress(message); break;   // INSTALLMESSAGE_PROGRESS
            case 0x08000000:                             // ACTIONSTART: "time: action. description."
                if (!string.IsNullOrEmpty(message)) {
                    string[] parts = message.Split(new[] { ". " }, 2, StringSplitOptions.None);
                    string desc = parts.Length > 1 ? parts[1].Trim().TrimEnd('.') : "";
                    if (desc.Length > 0) Dispatcher.BeginInvoke(new Action(() => actionText.Text = desc));
                }
                        break;
            case 0x09000000: if (useActionData && forward) { done += stepSize; Update(); } break;   // ACTIONDATA
            case 0x01000000:   // ERROR
            case 0x02000000:   // WARNING
            case 0x07000000: { // OUTOFDISKSPACE
                int buttonsFlags = (int)(type & 0x0F);
                MessageBoxButton b = buttonsFlags == 4 ? MessageBoxButton.YesNo : buttonsFlags == 1 ? MessageBoxButton.OKCancel : buttonsFlags == 3 ? MessageBoxButton.YesNoCancel : MessageBoxButton.OK;
                MessageBoxResult r = MessageBoxResult.OK;
                Dispatcher.Invoke(new Action(() => r = MessageBox.Show(this, message, Title, b, kind == 0x01000000 ? MessageBoxImage.Error : MessageBoxImage.Warning)));
                return r == MessageBoxResult.Yes ? 6 : r == MessageBoxResult.No ? 7 : r == MessageBoxResult.Cancel ? 2 : 1;
            }
            case 0x05000000:   // FILESINUSE
                Dispatcher.Invoke(new Action(() => MessageBox.Show(this, "Close the Customized Patching Tool windows, then click OK.", Title, MessageBoxButton.OK, MessageBoxImage.Information)));
                return 1;
        }
        return 0;
    }

    // Windows Installer progress messages: "1: <type> 2: <a> 3: <b> 4: <c>"
    void Progress(string m) {
        if (string.IsNullOrEmpty(m)) return;
        long[] f = new long[5];
        foreach (string part in m.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries).Select((v, i) => new { v, i }).GroupBy(x => x.i / 2).Select(g => string.Join(" ", g.Select(x => x.v)))) {
            string[] kv = part.Split(':');
            int k; long v;
            if (kv.Length == 2 && int.TryParse(kv[0].Trim(), out k) && k >= 1 && k <= 4 && long.TryParse(kv[1].Trim(), out v)) f[k] = v;
        }
        switch (f[1]) {
            case 0: total = f[2]; forward = f[3] == 0; done = forward ? 0 : total; useActionData = false; break;   // reset
            case 1: if (f[3] == 1) { useActionData = true; stepSize = f[2]; } else useActionData = false; break;  // action info
            case 2: if (total > 0) { done += forward ? f[2] : -f[2]; Update(); } break;                               // increment
        }
    }
    void Update() {
        if (total <= 0) return;
        double p = Math.Max(0, Math.Min(100, done * 100.0 / total));
        Dispatcher.BeginInvoke(new Action(() => { bar.Value = p; pct.Text = ((int)p) + "%"; }));
    }

    // ------------------------------------------------------------------ test pictures of every page
    public void SaveScreens(string folder) {
        Directory.CreateDirectory(folder);
        XamlReader.Parse(Demo.Replace("@TRIGGERS@", DemoMotion));   // fails the picture run when the animation has an error
        Action<string> shot = name => {
            UpdateLayout();
            var el = (FrameworkElement)Content;
            var rtb = new RenderTargetBitmap((int)el.ActualWidth * 2, (int)el.ActualHeight * 2, 192, 192, PixelFormats.Pbgra32);
            rtb.Render(el);
            var enc = new PngBitmapEncoder(); enc.Frames.Add(BitmapFrame.Create(rtb));
            using (var fs = File.Create(Path.Combine(folder, name + ".png"))) enc.Save(fs);
        };
        Show(0); shot("setup-1-welcome");
        Show(1); shot("setup-2-location");
        Show(2); bar.Value = 64; pct.Text = "64%"; AddLog("\u2713", Ok, "Replacing version 1.0.0 (C:\\CustomizedPatchingTool)"); AddLog("\u2713", Ok, "Your settings are kept"); AddLog("\u2022", Muted, "Copying files\u2026"); shot("setup-3-installing");
        result = 0; menuAdded = true; Show(3); shot("setup-4-done"); menuAdded = false;
        maintenance = true; steps[0] = "Repair or remove"; Show(0); shot("setup-5-maintenance");
    }
}

static class Program {
    [STAThread]
    static int Main(string[] args) {
        string dir = AppDomain.CurrentDomain.BaseDirectory;
        string msi = Directory.GetFiles(dir, "CustomizedPatchingTool*.msi").OrderByDescending(f => File.GetLastWriteTimeUtc(f)).FirstOrDefault();
        var app = new Application { ShutdownMode = ShutdownMode.OnMainWindowClose };
        SetupWindow.ScreensOnly = args.Length == 2 && args[0].Equals("/screens", StringComparison.OrdinalIgnoreCase);
        var w = new SetupWindow(msi);
        if (SetupWindow.ScreensOnly) {
            w.WindowStartupLocation = WindowStartupLocation.Manual; w.Left = -3000; w.Top = 0; w.ShowInTaskbar = false; w.Show();
            w.SaveScreens(args[1]);
            w.Close();
            return 0;
        }
        app.Run(w);
        return 0;
    }
}
