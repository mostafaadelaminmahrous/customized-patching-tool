# Customized Patching Tool

Downloads the latest installers from official vendor sources only. "Latest" is looked up at run time.
Optionally publishes them to SCCM (Configuration Manager).

## Copy to any machine (checklist)

1. **Windows with a desktop** (Windows 10/11 or Windows Server with Desktop Experience; not Server Core)
   and **Windows PowerShell 5.1** (built in since Windows 10 / Server 2016).
2. Unzip the whole package into any folder: local drive or network share (`\\server\share\...`).
   Keep all files together; nothing needs installing.
3. Double-click **`Start-PatchingTool.cmd`**. On first start every location points into this folder
   (`Downloads`, `Configuration.xml`, `Downloads\Logs`); change them with **Browse** if you like.
4. Internet access to the vendor sites (see the table below). Behind a company proxy the tool uses the
   Windows proxy with your Windows login. If the proxy blocks a site, the run says which one.
5. Office: replace `Configuration.xml` with your own Office Deployment Tool configuration if needed
   (or point to it with Browse). The tool never changes it. The Office download is about 4 GB.
6. SCCM publishing (optional): open **Publish to SCCM...**, enter server, site code, source share and
   DP group, click **Set credential...** (saved encrypted, only for you on that machine), then
   **Test connection**. With the SCCM console installed on the machine, only SCCM rights are needed.
7. If a window does not open, the reason is shown and saved in `startup-error.log` in the tool folder.

Each machine keeps its own settings (`settings.<PC>.json`, `sccm-settings.<PC>.json`) and its own
saved credential, so the same folder can be used from several machines.

| Product (key) | Format | Source | Check |
|---|---|---|---|
| Office LTSC Pro Plus 2024 (+ Visio, Project per Configuration.xml) (`Office`) | ODT source files | Office Deployment Tool from officecdn.microsoft.com, `setup.exe /download`; latest build from clients.config.office.net | ODT signature (Microsoft) |
| Microsoft Edge (`Edge`) | x64 MSI | edgeupdates.microsoft.com enterprise API | SHA256 from Microsoft + signature |
| Firefox (`Firefox`) | x64 MSI, en-US | product-details.mozilla.org, Mozilla CDN | signature (Mozilla) |
| Chrome Enterprise (`Chrome`) | x64 MSI | versionhistory.googleapis.com (backup: chromiumdash.appspot.com), dl.google.com | signature (Google) |
| 7-Zip (`7Zip`) | x64 MSI | 7-zip.org (backup: github.com/ip7z/7zip releases) | SHA256 from the release (MSI is not signed) |
| WinSCP (`WinSCP`) | MSI | winscp.net (its official SourceForge mirror) | signature (Martin Přikryl) |
| WinRAR (`WinRAR`) | x64 **EXE** (no official MSI) | rarlab.com | signature (win.rar GmbH) |
| Java JRE (`JavaJRE`) | x64 MSI | Eclipse Temurin, latest LTS, api.adoptium.net | SHA256 from Adoptium |
| Java JDK (`JavaJDK`) | x64 MSI | Eclipse Temurin, latest LTS, api.adoptium.net | SHA256 from Adoptium |
| Oracle Java 8 JRE (`OracleJava8`) | x64 **EXE** "Windows Offline" | java.com/en/download/manual.jsp | signature (Oracle America) |
| Notepad++ (`NotepadPP`) | x64 MSI | github.com/notepad-plus-plus release | SHA256 from release + signature |
| Adobe Acrobat Reader (`AcroReader`) | x64 MUI **EXE** (wraps the MSI) | Adobe enterprise feed, ardownload2.adobe.com | signature (Adobe) |
| VMware Tools (`VMwareTools`) | x64 **EXE** (wraps the MSI) | packages.vmware.com/tools/releases/latest | signature (VMware/Broadcom) |

## Use

- **Window:** double-click `Start-PatchingTool.cmd`.
  1. Click **Check for updates**. The table shows the downloaded version, the latest version and the status
     of each ticked product. Nothing is downloaded. Products with something new are ticked automatically.
  2. Click **Start download** to get them. Progress bars, live log and Cancel are shown while it runs.
  Choices are remembered in `settings.json`.
- **Command line / scheduled task:**
  `powershell -ExecutionPolicy Bypass -File Get-LatestInstallers.ps1 -TargetFolder D:\Patches`
  - `-CheckOnly` lists downloaded vs latest versions without downloading.
  - `-Products Edge,7Zip` limits the products (keys from the table above).
  - `-Force` downloads again even when up to date.

## Windows security updates (first tab)
Tick Windows versions, update types and Microsoft products (SQL Server 2017-2025, ODBC 17/18, OLE DB 18/19, .NET runtime / ASP.NET Hosting Bundle / Desktop runtime, Visual Studio, SSMS), pick a month, then **Check for updates** and **Download ticked**. Files come only from the Microsoft Update Catalog, .NET release data and Microsoft download links, and are checked by SHA512 or Microsoft signature. They are saved under `<installers folder>\WindowsUpdates`. Each update shows its **severity** (Critical/Important...), its CVE numbers and **Exploited** when Microsoft reports it is being attacked (bold red, sorted first; hover for the CVE list). This comes from the Microsoft Security Response Center API, so allow `api.msrc.microsoft.com`. **Publish to SCCM...** sends the ticked updates to SCCM (see below).
## One console (two main tabs)
`Start-PatchingTool.cmd` / `CustomizedPatchingTool.exe` opens one window with two main tabs:
**1. Download (patching tool)** and **2. Publish to SCCM**. Both tabs use the same installers and log folders, and apps
added on tab 1 appear on tab 2 when you open it. `Start-SccmPublisher.cmd` still opens the SCCM screen on its own.

## SCCM server profiles (several SCCM servers)
- The **Server profile** dropdown at the top of the SCCM tab holds one profile per SCCM server: server, site code, domain, source share, DP group, connection mode, account choice, target collections and deployment options.
- **New / Save / Rename / Delete / Export / Import.** Profiles are saved in `sccm-profiles.json` in the tool folder, so copying the folder to another server copies all profiles.
- When the tool opens on a server it picks the profile whose domain matches that server (or the one last used on that PC).
- **Passwords are never in the profile file.** Each profile has its own encrypted account file per PC and user (`sccm-credential.<PC>.<user>.<profile>.xml`): on each server click "Set credential..." once, or use "My current Windows account".
- Offline servers: download on a PC with internet, copy the tool folder with its Downloads folder to the server, pick the profile there and publish.
## SCCM console folder
- **Console folder for new apps** (above the table): the folder under Software Library > Applications where new applications go, for example `Third-party\Browsers`. It is created if missing. A row's own **Console folder** cell wins over it. Saved in the server profile. After 'Test connection and load SCCM lists' the box lists the existing folders.

## SCCM: three ways to publish
- **1. Create packages only:** creates the applications (copy or new, supersede, content to the DP group). No deployment.
- **2. Create + deploy to collection:** creates the packages and deploys each one straight to the *Target collection* chosen in its row (with the row's Purpose).
- **3. Deploy existing package:** pick packages already in SCCM (dropdown + Add) and a collection (dropdown), Purpose, times and user notifications.
- **Deployment time:** "Available from" and "Deadline (Required)" each have a date box, a time box and an **ASAP** box (as soon as possible = the time the work starts). Scheduled runs keep the same gap, or use ASAP if ticked.
- **Sync with download tab:** re-reads the download tab's installers folder, log folder and app list and refreshes the Downloaded column (also done automatically when you open the tab).
- **User notifications:** the 3 SCCM console choices (show all / only restarts / hide). "Hide" works only for Required deployments.
## Publish to SCCM (phase 2)

Click **Publish to SCCM...** in the main window (or `Start-SccmPublisher.cmd`).

**One-time setup in the window**
1. SCCM server (a server with the Configuration Manager console installed), site code,
   source share (UNC, e.g. `\\cm01\Sources\Apps`), distribution point group.
2. **Set credential...** stores the account in `sccm-credential.xml`, encrypted with Windows DPAPI
   (only your Windows account on this PC can read it). Or tick "My current Windows account".
3. **Test connection and load SCCM lists** fills the dropdowns with your collections and applications.
4. Per product row: App name, **How to create** (*Copy from existing* or *Create new*), the existing app
   (`(auto)` = newest app named "<App name> *"), **Supersede it**, collection (`(same as existing app)`
   reuses the existing app's collections), Available/Required, deadline in days.
   Everything is saved in `sccm-settings.json`, so next month it is: tick, **Publish**.

**What Publish does for each ticked product**
- Skips it if "<App name> <version>" already exists in SCCM.
- Copies the installer to `<share>\<product>\<version>` (Office: setup.exe, Office\Data and a
  Configuration.xml without SourcePath).
- *Copy from existing*: new app with the existing app's publisher, description, owner, support contact,
  install/uninstall command (old file name replaced with the new one) and run times.
  *Create new*: the tool's template (silent install command, install for system, hidden).
- Detection: MSI = product code (automatic). EXE = file version after install
  (WinRAR.exe, Acrobat.exe, vmtoolsd.exe) or java.exe in the jre1.8.0_<update> folder.
  Office = `HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration\VersionToReport` >= build.
  That is the **Automatic** rule. The **Detection** column changes it per app (see below).

## Detection methods (Publish to SCCM and Detection check)

A wrong detection method is the usual cause of "installed but SCCM says failed" and of endless reinstalls.

- **Detection column** (Publish to SCCM): how SCCM will know each app is installed. ⚠ = a rule known to go
  wrong (for example the MSI product code of Chrome or Edge, which update themselves). Click the cell:
  - **Type**: Automatic (what the tool did before), MSI product code (optionally with version ≥), File version,
    File or folder exists, Registry value (version / text / number, or exists), Programs and Features entry
    (name + version ≥, 64 and 32 bit), or your own PowerShell script.
  - **Read from the installer file** (MSI product code and version, EXE product name) or **Pick from an
    installed device** (this PC or another one: the app's program file and its version, its Programs and
    Features entry or its MSI product code).
  - `{version}` in a version becomes each new downloaded version, so the rule is saved once per app
    (`detection-rules.json` in the data folder) and used by every publish, option 3 and the scheduled run.
  - **What SCCM will get**: the clause exactly as it goes to SCCM, and the same check in PowerShell.
  - **Test now** on devices (this PC, or names: PowerShell remoting / WinRM with admin rights; the saved
    SCCM account is used when the profile has one). Test on a device that has the new version (Detected)
    and one with an older version or without the app (Not detected).
  - **Pre-flight check** warns about ticked apps whose rule is risky, not complete or never tested.
- **Detection check** (Tools menu, or SCCM tools > Detection check in the modern window): reads the
  detection method of the applications already in SCCM (all, a name filter or one console folder; newest
  version of each app), shows the known problems (product code on a self-updating app, exact version `=`,
  no version check, version compared as text, 32-bit view of `%ProgramFiles%`, ...) and tests each rule
  on a device that has the apps: an installed app that is **Not detected** has a wrong rule.
  Tick the suggested fixes (or **Change the selected...** for your own rule) and **Apply**: only the
  detection method of the deployment type changes (Set-CMMsiDeploymentType / Set-CMScriptDeploymentType,
  a new revision); content and deployments stay. The old rules are saved as `detection-backup-*.json`
  next to the SCCM log, and the result is read back from SCCM.
- Supersedes the existing app (upgrade, no uninstall) when ticked.
- Distributes the content to the DP group and deploys to the collection.
- Log: `<Downloads>\Logs\SccmLog_<date>.log`.

**Suppress restarts** (checkbox, on by default)
- Every deployment type (new or copied) gets "No specific action" after install.
- Install commands get their no-restart switch: MSI `REBOOT=ReallySuppress /norestart`, Reader and
  VMware Tools `REBOOT=ReallySuppress`, Oracle Java `REBOOT=0`; a copied command is updated too.
- Office is installed silently (Display Level="None"); Click-to-Run never restarts the computer.
- Deployments never restart outside maintenance windows.

**Connection** (dropdown next to Test connection)
- *SCCM console on this PC* (Auto picks it when the console is installed here): uses the console's
  PowerShell module on this PC and connects to the site with the saved account. Needs only SCCM rights.
- *PowerShell remoting to the server*: runs the steps on the server. Needs WinRM on the server
  (`Enable-PSRemoting`) and the account in local Administrators or Remote Management Users there.

**Requirements**
- The account: SCCM role that can create and deploy applications (e.g. Application Administrator)
  and write access to the source share.

## Modern window (new look)

The modern window is the main window: `CustomizedPatchingTool.exe`, `CustomizedPatchingTool.cmd` and the Start menu shortcut open it (so does `CustomizedPatchingTool-Modern.cmd`). The classic window opens from Settings > "Open the classic window", with `PatchingTool-GUI.ps1 -Classic`, or by itself when WPF is missing.
The window has a sidebar on the left and one page per task.

- **Dashboard**: what needs attention (new versions, failed downloads, waiting or held pilots), counts from the last 30 days of reports, the schedule and recent activity. "Check for updates" checks the ticked applications and then the Windows updates.
- **Windows updates** and **Third-party apps**: the same downloads as the classic window, with filters (severity, exploited now, search), tick boxes and a progress panel at the bottom.
- **Publish to SCCM**: the SCCM screen itself, inside the window.
- **Version scan, Deployment status, Pilot rollouts, Collection members, Tenable remediation, SCCM Run Scripts, Schedule and alerts**: a page each, with the steps and a button that opens the tool's window for it.
- **SCCM agent health > Agent health**: reads every agent's health from SCCM itself (no agent, inactive, health check failed, stale policy or inventory, old version, blocked) with a suggested fix, filters and CSV/HTML export; a live check of selected machines; send the problem machines to the port check.
- **SCCM agent health > Port check**: from one or more SCCM servers (IP or name, one per line) to a list of agents: the ports SCCM needs (445, 135, RPC 49152-65535, 2701, 3389, 5985...). Closed ports turn red, with a ticket text and an HTML report for the security team.
- **Settings**: folders, light or dark look (or same as Windows), company name, brand color and logo. "Open the classic window" switches back.

**The three tools**
1. `SccmPortChecker.cmd`: run on a client. Enter one or more SCCM servers; it tests every port from the client to SCCM and writes the report for the security team.
2. `SccmToAgentPortChecker.cmd`: the SCCM to agent port check as its own small window. A list of SCCM servers, a list of agents (paste or import), then Check ports.
3. The main tool (above), installed with the MSI, with all sections including both checks.

Both windows use the same settings files, so you can switch at any time (one of them open at a time). The look is saved in `modern-ui.json`. The footer "Developed by Mostafa Adel Amin" is always shown.

## Running on any machine

Copy the whole folder anywhere (any drive, any folder name) and start `Start-PatchingTool.cmd`.
- Every location has a field with **Browse** in the windows: installers folder, Office configuration,
  log folder (both windows) and the SCCM source share. They default to the tool's own folder.
- Settings are saved per computer: `settings.<COMPUTERNAME>.json` and `sccm-settings.<COMPUTERNAME>.json`.
  A plain `settings.json` copied from another PC is only used as a starting point.
- A saved path whose drive does not exist on this computer is replaced by the default, with a yellow
  note in the log. Folders are checked before a run starts.
- The SCCM credential is saved per user and computer (`sccm-credential.<COMPUTERNAME>.<USER>.xml`).
  One copied from elsewhere cannot be read (Windows DPAPI); the window says so and asks to set it again.

## Branding

Main window > **Branding...**: company name, logo (PNG/JPG) and color, shown in the header of every window
and on the main buttons. Saved in `branding.json` (+ `branding-logo.*`) in the tool folder, so it travels
with the tool. The credit "Developed by Mostafa Adel Amin" is fixed in the header and footer.

## More applications (from your application list)

`AppCatalog.csv` holds the 2,332 current Windows products from your list that have an official MSI, EXE or MSIX download (rebuilt 19 Nov 2026: old names and versions merged, end-of-support products removed)
. `WindowsAppsNoDownload.csv` holds the other Windows apps from your list: they are shown greyed with "no official download currently available" and cannot be added. In the main window, under **Windows applications from your list**: type part of a
name, pick it (MSI + EXE / MSI only / EXE only filter), click **Add >** (or double-click). Ticked apps
are included in Check for updates, Start download, Schedule and the SCCM screen (one row each).
- Latest version and checksum come from Microsoft's winget catalog (cdn.winget.microsoft.com,
  index cached for 12 hours); the installer is downloaded from the vendor's own site only and its
  SHA256 is checked. If a vendor moves the download off its official site, the tool refuses it.
- Saved as `<installers folder>\cat_<id>\` with `install.json` (silent install command, product code).
- SCCM: MSI apps get an MSI deployment type; EXE apps a script deployment type with the vendor's silent
  switches, detected by product code (Programs and Features) or by name and version.
- **Sites to allow** writes the download sites of the added apps for your security team.

## Schedule (unattended runs)

Main window > **Schedule...**: run the tool **once**, **daily** or **weekly** (pick the days) at a set time.
- Each run checks the products ticked in the main window and downloads only new versions
  (`Run-Scheduled.ps1`). Optionally it then publishes the new versions to SCCM using the SCCM
  screen's saved settings and Publish ticks (including their collections).
- Run as: you while signed in; you also when signed out (asks for your password); or another
  account such as a service account (asks for its password). Windows stores the password in Task Scheduler.
- Publishing uses the SCCM credential saved by the account the task runs as.
- The window shows the current schedule, next run and last result; **Run now** and **Remove schedule**.
- **Include Windows security updates:** also checks and downloads the latest Patch Tuesday updates using
  the Windows tab's ticks (and publishes them to SCCM if that is ticked there).
- After publishing, pilot rollouts that are due are checked and promoted. One combined report is written
  and sent by e-mail/Teams if set up.
- Every run adds lines to `ScheduledRuns.log` in the log folder (plus the usual PatchLog/SccmLog).
- One task per tool folder ("Customized Patching Tool (xxxxxx)" in Task Scheduler).

## SCCM console menu (right-click)

`Install-ConsoleExtension.ps1` adds a **Customized Patching Tool** menu to the Configuration Manager console (also on the
Home ribbon). **Install the tool on each PC or server where the SCCM console is opened**: Setup.exe finds the console and
adds the menu (or modern window > Settings > **Add to SCCM console**, or run the script as administrator). Then close
and reopen the console.

- Right-click a **device collection**: *Add or remove devices*, *Deployment status* (that collection is filled in), and the
  Publish, Windows updates, Third-party applications, SCCM agent health and Dashboard pages.
- Right-click an **application**: *Version scan: who needs this update*, *Deployment status*, Publish, Third-party applications, Dashboard.
- Also on **devices**, **software updates**, **software update groups**, and the Device Collections, Applications and Software Updates nodes.
- The modern window opens on that page. If it is already open, that window is used. If the SCCM lists are not
  loaded yet, it connects with the saved profile first. A new tool with no server set takes the console's site server and site code.
- `-Check` says if the menu is in place, `-Uninstall` removes it. The files are
  `XmlStorage\Extensions\Actions\<node>\CustomizedPatchingTool.xml` in the console folder; nothing is installed on the site.

**The menu does not show?** Sites installed from version 2103 or later only allow approved console extensions, and hide
others without a message. Either untick *Only allow console extensions that are approved for the hierarchy*
(Administration > Site Configuration > Sites > Hierarchy Settings > General), or keep it and import the menu as an approved extension:
modern window > Settings > **Console extension file** makes `CustomizedPatchingTool-ConsoleExtension.cab`; import it in
Administration > Updates and Servicing > Console Extensions (version 2111 or later; the file is not signed, so tick
*Hierarchy approved console extensions can be unsigned* in Hierarchy Settings), then Approve Installation and Install.

## Deploy step (SCCM screen)

**Deploy apps to a collection...** (also offered right after Publish): tick applications (the ones just
published are pre-ticked; type to filter), pick a collection from SCCM, Available or Required, available
time and deadline, and Suppress restarts. Apps already deployed to that collection are skipped.
You can publish without a collection first and deploy later, or deploy to more collections.

## Collection members (SCCM tab)

**Collection members...**: pick the target collection, choose **Add** or **Remove**, paste the full list of
server names into the box (one per line, or separated by commas/spaces; `DOMAIN\name`, FQDNs and `name$` are
accepted), or load a .txt file. **Check list** shows what would happen without changing anything; **Apply**
does it. Each name shows a result: Added, Already a member, Not found in SCCM, Removed, Not a member,
Member by query rule (not removed), or FAILED with the reason. Only direct members are removed. The
collection is refreshed afterwards and the result can be saved as CSV.

## Deployment status (SCCM tab)

**Deployment status...** lists the deployments of the tool's applications and Windows update groups with
targeted / installed / in progress / failed counts and success %. Select one and click **Failed devices**
to see which machines failed and the error. Export to CSV.

## Pilot rollouts and clean-up (SCCM tab)

**Pilot rollouts and clean-up...**
- **Pilot first:** new versions are deployed to a pilot collection only. After the waiting days, if no more
  than the allowed failure % failed and at least one device succeeded, the next check (scheduled run, or
  **Check now**) deploys them to the production collection. Otherwise the rollout is **Held** and shown in
  the list (Promote now / Cancel). Rollouts are kept in `rollouts.json`.
- **Retire old versions:** after publishing, older versions of the same app made by the tool are retired
  (deployments removed, app retired). Keep the newest N older versions for rollback.

## Updates to SCCM (Software Updates)

Sidebar > **Updates to SCCM** puts Windows updates *and* applications into SCCM's normal
**Software Library > Software Updates > All Software Updates**, not into Applications. SCCM then deploys them like
any other Microsoft update: update group, deployment package, distribution point group, deployment.

1. **Check in SCCM** shows the software update point, WSUS, the signing certificate and which of the listed updates
   SCCM has already. Nothing changes.
2. **Windows updates** tab: the updates found on the Windows updates page. An update SCCM does not list yet is imported
   from the Microsoft Update Catalog into WSUS by its exact catalog ID; its product and classification are ticked in the
   software update point when they are not (option *Tick missing products*), and SCCM is synchronized.
3. **Applications** tab: the downloaded installers. Each one is published into WSUS as a third-party update, signed with
   the WSUS signing certificate. It is offered only to devices that have an **older version** of that application; new
   installs are still done with **Publish to SCCM**. An application update is marked as superseding the older ones
   the tool published. Office is not published this way: tick its own product in SCCM. MSIX packages cannot be updates.
4. The five steps at the top show where the run is. Every item gets its own result; one that fails does not stop the others,
   and a second run does not publish anything twice.

One-time setup for **applications** (not needed for Windows updates): **Set up...** (next to *Signing certificate*) turns on third-party
updates for the software update point, lets SCCM create and manage the signing certificate, and turns on third-party updates
in the default client settings so that clients trust it. Custom client settings are listed, not changed. On a
software update point that is not on the site server, SCCM manages the certificate only when WSUS uses SSL.
The computer that downloads the content (the site server, or the PC with the console) must trust the certificate too.

Needs: an account that is a local administrator on the WSUS server (same account as SCCM), PowerShell remoting to it when
it is another server, and internet access from it to `catalog.update.microsoft.com` for the import.
Tick **Also in scheduled runs** to do the Windows updates unattended after each Patch Tuesday.

Tests: `tests/Test-SoftwareUpdates.ps1` (offline, stand-ins for the SCCM cmdlets) and `tests/Test-WsusPublish.ps1`
(real WSUS on the CI server: publishes, then installs through Windows Update). A real SCCM site is not part of the tests.

## Version scan (SCCM tab)

**Version scan...** finds every device in SCCM that has an application in Programs and Features (hardware
inventory), shows the version it runs, and marks in red the devices older than the version you downloaded.

1. Pick the application (the downloaded version is filled in as *Latest*), or choose *Other application* and type
   its name as it shows in Programs and Features (`*` = any text) and the version to compare with.
2. **Scan SCCM**. Filter on servers or workstations; the summary shows how many devices need the update.
   Devices whose hardware inventory is older than 14 days are marked "(old)".
3. **Create collection**: a fixed list of the ticked devices, or an automatic query rule (devices with an older
   version; they drop out once they are updated). Optionally deploy an application that is already in SCCM to it
   (Available/Deadline, user notifications and restarts come from the tab).

The comparison uses as many version parts as *Latest* has: VMware Tools `12.1.0.20219665` against `13.0.5`
compares `12.1.0` with `13.0.5`. Nothing changes in SCCM until you click **Create collection**.

## Vulnerabilities from Tenable (SCCM tab)

**Vulnerabilities (Tenable)...** turns a Tenable report into fixes and deploys them with SCCM. No API, key or
internet access is needed (Microsoft lookup and the AI options are extras). Nothing runs on a server until you approve the fix of that vulnerability.

1. **Find the fixes** (report without IPs): import the Tenable export (`.csv` or `.nessus`). Host and IP
   columns are not read. Each vulnerability (Low and above) gets a fix from:
   - **your fix library** (`fix-library\*.json`): fixes you saved (**Fix library... > Save the selected approved
     fix**) or imported from a colleague (**Export** / **Import**: scripts only, no hosts or IPs; imported scripts
     are checked and still need Approve);
   - the built-in templates (27): SMB signing, SMBv1, TLS 1.0/1.1, SSL 2/3, Triple DES (SWEET32), RC4, NULL/DES/RC2
     ciphers, Diffie-Hellman < 2048, WinVerifyTrust (CVE-2013-3900), unquoted service paths, LLMNR, NetBIOS,
     WDigest, LM/NTLMv1, null sessions, Spectre/Meltdown, PrintNightmare (Point and Print), RDP NLA, RDP
     encryption, .NET strong crypto, PowerShell 2.0, AutoRun, WinRM Basic/unencrypted, SIGRed and SMBGhost
     workarounds, LDAP signing (domain controllers only);
   - the KB numbers in the report: a software update group with every OS version of that KB;
   - an application upgrade: "Firefox < 128.0" deploys the newest Firefox package already in SCCM;
   - **Microsoft lookup** (internet, no key): asks api.msrc.microsoft.com which updates fix the vulnerability's
     CVEs; the detection compares the server's Windows build with the build that has the fix;
   - **Copy prompt for...** (no key): copies a text without host names or IPs and opens ChatGPT, Gemini, Claude or
     Microsoft Copilot in your browser. Copy the whole answer and click **Paste AI answer**.

   - optional AI with an API key: **AI settings...** picks the provider (Claude, ChatGPT, Gemini, or a local
     model with Ollama that needs no key and no internet), stores the key encrypted for your Windows account,
     and the model (type it, or **Refresh list** from the provider). **Ask ... (API)** sends the selected
     vulnerabilities (Ctrl/Shift to select several), with web search for the vendor's fix. Same text as Copy
     prompt: no hosts or IPs. The answer is marked *Needs review* and must be tested and approved like any other fix.

   Every fix has a detection script (exit 1 = affected, exit 0 = not affected). **Test detection on this PC**
   runs it here, and **Check scripts** blocks restarts, downloads, `Invoke-Expression` and deletions.
   **Approve fix** saves it in `vulnerabilities.json`.
2. **Remediate** (IP list): import the affected servers (`.xlsx`, `.csv` or `.nessus`), then
   **Match to SCCM**. Each server is matched by IP first, then by name; servers SCCM does not know are shown in
   red. Tick the approved vulnerabilities and click **Create collections and deploy**:
   - one collection `VULN-<plugin> <name> - <date>` per vulnerability, with only the first *Pilot* servers in it;
   - script fixes are copied to `<share>\VulnerabilityFixes` and become an application in the console folder
     "Vulnerability fixes". Its detection is the vulnerability's detection script, so SCCM reports success only
     when the server is no longer affected.
3. **Results (before / after)**: **Refresh from SCCM** shows each server as Fixed, Failed, In progress or Waiting.
   **Add the remaining servers** puts the servers waiting after the pilot into the same collection.
   Export the table as CSV, and run a new Tenable scan to confirm.

4. **Track** (vulnerability management): every import is kept as a scan. Compare two scans (fixed, new,
   still open, reopened), SLA due dates per severity (overdue in red, e-mail alerts before and after the due
   date), risk exceptions with an expiry date, owners per team (from server name or IP patterns), tickets in
   **ManageEngine ServiceDesk Plus**, a management report (HTML, no IPs), and **Import from Tenable API**
   (Tenable.io or Tenable.sc, keys stored encrypted for your Windows account). Settings: **Settings...** on the
   Track tab. Tab 2 also shows the maintenance window of each server and warns before deploying outside one.

   **Find fix** searches in this order: offline (your library, templates, KBs), free open sources (Microsoft,
   NVD, CISA KEV, Tenable plugin page, web search), free AI (Gemini, OpenRouter, Groq free keys, or Ollama),
   then the API you set in **AI settings**. Every fix also gets a **rollback** script (tab *Rollback* next to
   *Fix*), and **Roll back the selected fix(es)** in tab 3 deploys it. **Run as SCCM script...** sends the
   reviewed fix to the SCCM Run Scripts window for an instant run.

## SCCM Run Scripts (scripts library)

**SCCM Run Scripts** (modern window: *Vulnerabilities > SCCM Run Scripts*) manages scripts for SCCM
*Software Library > Scripts*:

1. **Library and run**: about 390 built-in scripts in four groups, plus yours (*My scripts*):
   - *Vulnerability fix*: named exactly as Tenable publishes the plugin (plugin IDs where they are certain,
     plus the names Qualys, Rapid7 and OpenVAS use), for example SMB, TLS/SSL ciphers, SSH (Windows OpenSSH),
     IIS headers and methods, SNMP, Netlogon, Kerberos, protocol-handler workarounds and out-of-support software;
   - *CIS hardening*: CIS Microsoft Windows Server benchmark settings, worded like the Tenable compliance
     checks ("Ensure '...' is set to '...'"): security options, administrative templates, audit policy
     (by subcategory GUID, any Windows language) and services;
   - *Diagnostics* (read-only) and *Maintenance* (SCCM client actions, cleanup, restart scheduling...).
   Every script that changes something has **detection, fix and rollback**; the fix saves the old values on
   the server (`%ProgramData%\CustomizedPatchingTool\rollback`). Edit any script (a built-in one becomes your
   copy), **New script**, **Import** a `.ps1` or a script pack, **Export**, **Versions...** (every save is a
   version). Parameters of a script are read from its `param()` block and filled in the grid.
   **Check scripts**, **Test on this PC** (detection or read-only scripts only), then **Publish only** or
   **Publish and run** (create + approve in SCCM, run on one device first, then a collection). Optional
   code-signing with your certificate.
2. **Describe a problem**: the same search order as Find fix (library, free sources, free AI, your API)
   builds detection, fix and rollback scripts. Server names and IPs are removed first.
3. **Results**: exit code and output per device from SCCM, **Export CSV**, and **Why did it fail? (AI)**
   explains a failure and puts a corrected script in the editor for review.
4. **Hardening pick-list (CIS)**: tick only the settings you want (filter by level and member server /
   domain controller), **Check the ticked settings on this PC**, then **Make one script** of them: one SCCM
   script with detection, fix and rollback.

Your scripts are in `script-library\` (versions in `script-library\versions\`), the run history in `script-runs.json`.

## Reports and alerts

Main window > **Settings** > **Reports and alerts...**: e-mail (SMTP server, port, SSL, optional credential
saved encrypted for you on this PC, from, to) and/or a Microsoft Teams channel (incoming webhook / Workflows
URL). Send after scheduled runs, optionally after manual runs too, optionally only when something new or failed.
**Send test** checks the settings. The HTML report is attached/linked; the CSV can be attached.
**Open the reports folder** shows all reports.

## Install folder, saved files and code-signing

The MSI installs the tool to `C:\Program Files\CustomizedPatchingTool` (only administrators can change files
there, which keeps the signed files as they were signed). Everything the tool saves while it runs (settings,
SCCM profiles, saved sign-ins, branding, libraries, generated scripts, the startup error log) is in
`C:\ProgramData\CustomizedPatchingTool`. The first time, the saved files of an older install
(`C:\CustomizedPatchingTool`) are copied there; the Downloads folder stays where it was.

`Sign-Tool.ps1` signs the scripts, the launchers (.exe) and `CptNative.dll` with your company's code-signing
certificate; `Sign-Tool.ps1 -Msi <file.msi>` signs the MSI (built from the signed files) with signtool.exe.
`Sign-Tool.ps1 -Verify` shows the signature of each file. Sign again after every update (any change breaks
the signature). The .cmd launchers cannot be signed; the Start menu uses the signed `CustomizedPatchingTool.exe`.

Launch mode (how the tool starts PowerShell), per PC: `Sign-Tool.ps1 -LaunchMode Auto|Signed|Bypass`
- **Auto** (default): no `-ExecutionPolicy Bypass` when the tool is signed and the execution policy is AllSigned,
  RemoteSigned or Unrestricted; otherwise Bypass, as before (unsigned copies, labs).
- **Signed**: never Bypass. **Bypass**: always Bypass.

A signed file that was changed afterwards is not started (except in Bypass mode). The tool no longer compiles
C# while it runs (the helpers are in `CptNative.dll`, built from `src\` with `src\Build-Binaries.ps1`) and
no longer hides its console window: the launcher starts PowerShell without one.

## When something fails

Every failure is shown in plain words: **why** it failed and **what to do**, in the table (hover a red row),
in a message box at the end of the run, and in the log. Double-click a red row for the technical details.
Recognised causes include: no internet / DNS, proxy login or block, HTTPS inspection, vendor link moved
(HTTP 404) or page changed, checksum or signature mismatch, disk full, file locked, access denied,
share not reachable, SCCM remoting not possible, wrong password, missing SCCM rights, existing app or
collection not found. For Office, the tool reads the Office Deployment Tool's own log
(`Downloads\Office\ODTLogs`) and shows its error code (for example 0-2015).

## Output

```
<TargetFolder>\<Product>\    the installer, named with its version
<TargetFolder>\Office\       setup.exe, Configuration.xml (copy with SourcePath), Office\Data\<build>
<TargetFolder>\Logs\         PatchLog_<date>_<time>.log, one per run
<TargetFolder>\versions.json which version of each product is downloaded
```

A version already present is skipped; older versions are deleted when a new one arrives, unless
**Keep previous version** is ticked (main window): then the newest older file is kept for a quick rollback.

Every run also writes a report: `<TargetFolder>\Reports\RunReport_<date>_<time>_<kind>.html` and `.csv`.
Interrupted downloads resume where they stopped. Your original `Configuration.xml` is never changed.

## Files

- `PatchingTool-GUI.ps1` – the classic window
- `ModernUI.ps1` / `ModernUI.xaml` / `CustomizedPatchingTool-Modern.cmd` – the modern window
- `MainDialogs-GUI.ps1` – schedule and reports-and-alerts windows, used by both windows
- `Install-ConsoleExtension.ps1` – adds or removes the right-click menu in the SCCM console
- `Get-LatestInstallers.ps1` – command-line version
- `PatchingCore.ps1` – shared engine with the product list and sources
- `SccmPublisher-GUI.ps1` / `Start-SccmPublisher.cmd` – the SCCM window
- `SccmCore.ps1` – SCCM engine (how each product is packaged, detection, remote steps)
- `DetectionCore.ps1` / `Detection-GUI.ps1` – detection methods: rules per app, preview, test on devices, Detection check and fixes
- `Detection-Editor.xaml` / `Detection-Check.xaml` / `Detection-Picker.xaml` / `Detection-Styles.xaml` – the modern (WPF) detection windows: gradient header, cards, pills and motion (follows the Windows animation setting)
- `SccmExtras.ps1` / `SccmExtras-GUI.ps1` – collection members, deployment status, pilot rollouts, clean-up, Windows updates to SCCM
- `TenableCore.ps1` / `Tenable-GUI.ps1` – vulnerabilities from Tenable: fixes, collections per vulnerability, before/after, tracking
- `ScriptsCore.ps1` / `Scripts-GUI.ps1` / `ScriptLibrary.ps1` – SCCM Run Scripts: the script library, hardening pick-list, publish and results
- `NotifyCore.ps1` – run reports, e-mail and Teams alerts
- `Sign-Tool.ps1` – signs the tool (and the MSI) with your code-signing certificate; sets the launch mode
- `ToolHost.ps1` – launch mode, the saved-files folder in ProgramData, scripts the tool writes and runs
- `CustomizedPatchingTool.exe` / `CustomizedPatchingTool-SCCM.exe` / `CptNative.dll` – launchers and native helpers, built from `src\`
