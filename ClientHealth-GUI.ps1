<#
.SYNOPSIS
    Customized Patching Tool, "SCCM client health" section.
      Tab 1, All agents    : reads from SCCM itself the agent health of every device (or of one
                             collection): no agent, inactive, health check (ccmeval) failed, stale
                             policy or inventory, old agent version; sends them to tab 2 or 3.
      Tab 2, Live check    : paste or import machines; checks the SCCM agent on each one (service,
                             version, site, last policy, hardware inventory, client WMI, management
                             point reachable, disk, pending reboot) and suggests a fix; can start the
                             service, repair the client and trigger policy.
      Tab 3, Port check    : paste or import machines; checks from the SCCM server (or this PC) that
                             the ports SCCM needs to reach each client are open. Closed ports are red,
                             with a report and ticket text for the security team.
    The client-side check (client -> SCCM servers) is the separate one-file tool SccmPortChecker.ps1;
    the "Client-side checker..." button copies it to a folder or share.

    Opens in the main window (classic tab "3. SCCM client health", modern page "SCCM client health")
    or on its own with CustomizedPatchingTool-ClientHealth.cmd.
#>
# -HostPage: build the section inside a tab page / panel of the main window instead of its own window.
# -PortsOnly: only the port check (SCCM servers to agents), as its own small tool (SccmToAgentPortChecker.cmd).
param($HostPage = $null, [switch]$PortsOnly)
trap {
    if ($HostPage -and -not $script:ChWindowStarted) { break }
    if ($script:ChWindowStarted) {
        try { Add-Content -Path (& { $d = if ($env:CPT_DATA) { $env:CPT_DATA } elseif ($env:ProgramData) { Join-Path $env:ProgramData 'CustomizedPatchingTool' } else { $PSScriptRoot }; [void](New-Item -ItemType Directory -Force -Path $d -ErrorAction SilentlyContinue); Join-Path $d 'startup-error.log' }) -Value ("{0:yyyy-MM-dd HH:mm:ss} client health error: {1}" -f (Get-Date), $_.Exception.Message) } catch { }
        try { Set-ChStatus "Error: $($_.Exception.Message)" 'Bad' } catch { }
        continue
    }
    $info = "{0:yyyy-MM-dd HH:mm:ss} ClientHealth-GUI could not start: {1}`r`n  at {2}" -f (Get-Date), $_.Exception.Message, $_.InvocationInfo.PositionMessage
    try { Add-Content -Path (& { $d = if ($env:CPT_DATA) { $env:CPT_DATA } elseif ($env:ProgramData) { Join-Path $env:ProgramData 'CustomizedPatchingTool' } else { $PSScriptRoot }; [void](New-Item -ItemType Directory -Force -Path $d -ErrorAction SilentlyContinue); Join-Path $d 'startup-error.log' }) -Value $info } catch { }
    Write-Host $info -ForegroundColor Red
    try { Add-Type -AssemblyName System.Windows.Forms; [void][Windows.Forms.MessageBox]::Show($info, 'SCCM client health could not start', 'OK', 'Error') } catch { }
    exit 1
}
if (-not $HostPage) { . (Join-Path $PSScriptRoot 'StartupCheck.ps1') } else { Add-Type -AssemblyName System.Windows.Forms, System.Drawing }
. (Join-Path $PSScriptRoot 'ClientHealthCore.ps1')
$script:ChRoot = $PSScriptRoot
$script:ChCore = Join-Path $PSScriptRoot 'ClientHealthCore.ps1'

# ---------------------------------------------------------------- defaults from the SCCM screen's settings
$script:ChDefaults = [pscustomobject]@{ Server = ''; SiteCode = '' }
# Saved files (settings, sign-ins, branding, libraries) live in %ProgramData%\CustomizedPatchingTool (ToolHost.ps1),
# so the tool's own folder can be Program Files. A copy without ToolHost.ps1 keeps them next to its scripts.
if (-not (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'ToolHost.ps1'))) { . (Join-Path $PSScriptRoot 'ToolHost.ps1') }
$script:CptData = if (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) { Get-CptDataFolder } else { $PSScriptRoot }
foreach ($f in @((Join-Path $script:CptData "sccm-settings.$env:COMPUTERNAME.json"), (Join-Path $script:CptData 'sccm-settings.json'))) {
    if (Test-Path -LiteralPath $f) {
        try { $s = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json; $script:ChDefaults.Server = [string]$s.Server; $script:ChDefaults.SiteCode = [string]$s.SiteCode } catch { }
        break
    }
}
if (-not $script:ChDefaults.Server -and (Test-Path -LiteralPath (Join-Path $script:CptData 'sccm-profiles.json'))) {
    try { $p = @((Get-Content -LiteralPath (Join-Path $script:CptData 'sccm-profiles.json') -Raw | ConvertFrom-Json).Profiles)[0]; if ($p) { $script:ChDefaults.Server = [string]$p.Server; $script:ChDefaults.SiteCode = [string]$p.SiteCode } } catch { }
}
$script:ChStateFile = Join-Path $script:CptData "client-health.$env:COMPUTERNAME.json"
$script:ChState = [pscustomobject]@{ AgServer = $script:ChDefaults.Server; AgSite = $script:ChDefaults.SiteCode; AgCollection = ''; AgPolicyDays = 7; AgInvDays = 14; HealthHosts = ''; PortHosts = ''; SiteCode = $script:ChDefaults.SiteCode; PolicyDays = 7; FromServer = $true; Server = $script:ChDefaults.Server; Ports = @($script:ServerToClientPorts | Where-Object Default | ForEach-Object Key); TimeoutMs = 2000 }
if (Test-Path -LiteralPath $script:ChStateFile) {
    try { $s = Get-Content -LiteralPath $script:ChStateFile -Raw | ConvertFrom-Json; foreach ($p in $s.PSObject.Properties) { $script:ChState | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force } } catch { }
}
function Save-ChState {
    try {
        $script:ChState.HealthHosts = $chTxtHosts.Text; $script:ChState.PortHosts = $ptTxtHosts.Text
        $script:ChState.SiteCode = $chTxtSite.Text.Trim(); $script:ChState.PolicyDays = [int]$chNumDays.Value
        $script:ChState.FromServer = $ptRadServer.Checked; $script:ChState.Server = $ptTxtServer.Text.Trim()
        $script:ChState.Ports = @($script:ServerToClientPorts | Where-Object { $ptPorts.CheckedItems -contains (Get-PortItemText $_) } | ForEach-Object Key)
        $script:ChState.TimeoutMs = [int]$ptNumTimeout.Value
        $script:ChState.AgServer = $agTxtServer.Text.Trim(); $script:ChState.AgSite = $agTxtSite.Text.Trim(); $script:ChState.AgCollection = $agTxtColl.Text.Trim()
        $script:ChState.AgPolicyDays = [int]$agNumPolicy.Value; $script:ChState.AgInvDays = [int]$agNumInv.Value
        $script:ChState | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $script:ChStateFile -Encoding UTF8
    } catch { }
}

# ================================================================ -PortsOnly: the SCCM to Agent Port Checker window
# (WPF, same look as the main tool's modern window and the client-side SCCM Port Checker)
if ($PortsOnly -and -not $HostPage) {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
    Enter-SingleInstance 'AgentPorts'
    $apBrand = [pscustomobject]@{ Company = ''; Color = '#1F4E79' }
    $bf = Join-Path $script:CptData 'branding.json'
    if (Test-Path -LiteralPath $bf) { try { $s = Get-Content -LiteralPath $bf -Raw | ConvertFrom-Json; if ($s.Company) { $apBrand.Company = [string]$s.Company }; if ([string]$s.Color -match '^#[0-9A-Fa-f]{6}$') { $apBrand.Color = [string]$s.Color } } catch { } }
    $ac = [Drawing.ColorTranslator]::FromHtml($apBrand.Color)
    $onAccent = if ((0.299 * $ac.R + 0.587 * $ac.G + 0.114 * $ac.B) / 255 -gt 0.6) { '#1B1F24' } else { '#FFFFFF' }
    $soft = '#{0:X2}{1:X2}{2:X2}' -f [int](255 - (255 - $ac.R) * 0.12), [int](255 - (255 - $ac.G) * 0.12), [int](255 - (255 - $ac.B) * 0.12)

    [xml]$apXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="SCCM to Agent Port Checker" Width="1240" Height="820" MinWidth="960" MinHeight="600"
        WindowStartupLocation="CenterScreen" FontFamily="Segoe UI" FontSize="13" Background="#F5F6F8" Foreground="#1B1F24"
        UseLayoutRounding="True" TextOptions.TextFormattingMode="Display">
  <Window.Resources>
    <SolidColorBrush x:Key="Accent" Color="#1F4E79"/>
    <SolidColorBrush x:Key="AccentText" Color="#FFFFFF"/>
    <SolidColorBrush x:Key="AccentSoft" Color="#E4ECF4"/>
    <SolidColorBrush x:Key="Line" Color="#E3E6EA"/>
    <SolidColorBrush x:Key="SubText" Color="#5F6670"/>
    <Style x:Key="Sub" TargetType="TextBlock"><Setter Property="Foreground" Value="{StaticResource SubText}"/><Setter Property="TextWrapping" Value="Wrap"/></Style>
    <Style x:Key="H2" TargetType="TextBlock"><Setter Property="FontSize" Value="15"/><Setter Property="FontWeight" Value="SemiBold"/></Style>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="Background" Value="White"/><Setter Property="BorderBrush" Value="{StaticResource Line}"/>
      <Setter Property="BorderThickness" Value="1"/><Setter Property="CornerRadius" Value="8"/><Setter Property="Padding" Value="16,14"/>
    </Style>
    <Style TargetType="Button">
      <Setter Property="Background" Value="White"/><Setter Property="Foreground" Value="#1B1F24"/>
      <Setter Property="BorderBrush" Value="#D5DAE0"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="14,6"/><Setter Property="Margin" Value="0,0,8,0"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Opacity" Value="0.85"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.45"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="{DynamicResource Accent}"/><Setter Property="Foreground" Value="{DynamicResource AccentText}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Accent}"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Padding" Value="22,9"/>
    </Style>
    <Style x:Key="OnAccent" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="#26FFFFFF"/><Setter Property="Foreground" Value="{DynamicResource AccentText}"/><Setter Property="BorderBrush" Value="#59FFFFFF"/><Setter Property="Margin" Value="0"/>
    </Style>
    <Style x:Key="PortChip" TargetType="CheckBox">
      <Setter Property="Margin" Value="0,0,6,6"/><Setter Property="Cursor" Value="Hand"/><Setter Property="Foreground" Value="#1B1F24"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <Border x:Name="b" BorderThickness="1" BorderBrush="#D5DAE0" Background="White" CornerRadius="15" Padding="9,4,11,4">
              <StackPanel Orientation="Horizontal">
                <TextBlock x:Name="m" Text="&#xE73E;" FontFamily="Segoe MDL2 Assets" FontSize="11" Margin="0,1,6,0" VerticalAlignment="Center" Foreground="{DynamicResource Accent}" Visibility="Hidden"/>
                <ContentPresenter VerticalAlignment="Center"/>
              </StackPanel>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsChecked" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="{DynamicResource Accent}"/><Setter TargetName="b" Property="Background" Value="{DynamicResource AccentSoft}"/><Setter TargetName="m" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="CheckBox"><Setter Property="VerticalContentAlignment" Value="Center"/></Style>
    <Style TargetType="RadioButton"><Setter Property="VerticalContentAlignment" Value="Center"/></Style>
    <Style TargetType="TextBox"><Setter Property="BorderBrush" Value="#D5DAE0"/><Setter Property="Padding" Value="6,5"/></Style>
    <Style x:Key="Tile" TargetType="Border">
      <Setter Property="Background" Value="#F7F8FA"/><Setter Property="BorderBrush" Value="{StaticResource Line}"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="CornerRadius" Value="8"/><Setter Property="Padding" Value="14,6"/><Setter Property="Margin" Value="8,0,0,0"/><Setter Property="MinWidth" Value="92"/>
    </Style>
    <Style x:Key="TileNum" TargetType="TextBlock"><Setter Property="FontSize" Value="22"/><Setter Property="FontWeight" Value="SemiBold"/></Style>
    <Style x:Key="TileLbl" TargetType="TextBlock"><Setter Property="FontSize" Value="11.5"/><Setter Property="Foreground" Value="{StaticResource SubText}"/></Style>
    <Style TargetType="DataGrid">
      <Setter Property="Background" Value="White"/><Setter Property="BorderThickness" Value="0"/><Setter Property="GridLinesVisibility" Value="Horizontal"/>
      <Setter Property="HorizontalGridLinesBrush" Value="{StaticResource Line}"/><Setter Property="VerticalGridLinesBrush" Value="Transparent"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="RowHeight" Value="34"/><Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="CanUserDeleteRows" Value="False"/><Setter Property="IsReadOnly" Value="True"/><Setter Property="SelectionMode" Value="Extended"/>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="White"/><Setter Property="Foreground" Value="{StaticResource SubText}"/><Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Padding" Value="8,8"/><Setter Property="BorderBrush" Value="{StaticResource Line}"/><Setter Property="BorderThickness" Value="0,0,0,1"/>
    </Style>
    <Style TargetType="DataGridRow"><Setter Property="Background" Value="{Binding RowBg}"/></Style>
    <Style TargetType="DataGridCell">
      <Style.Resources><Style TargetType="TextBlock"><Setter Property="TextTrimming" Value="CharacterEllipsis"/></Style></Style.Resources>
      <Setter Property="BorderThickness" Value="0"/><Setter Property="Padding" Value="8,0"/><Setter Property="Background" Value="Transparent"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}"><ContentPresenter VerticalAlignment="Center"/></Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers><Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="{DynamicResource AccentSoft}"/><Setter Property="Foreground" Value="#1B1F24"/></Trigger></Style.Triggers>
    </Style>
    <DataTemplate x:Key="ResultPill">
      <Border Background="{Binding PillBg}" CornerRadius="10" Padding="10,2" HorizontalAlignment="Left"><TextBlock Text="{Binding Pill}" Foreground="{Binding PillFg}" FontSize="12" FontWeight="SemiBold"/></Border>
    </DataTemplate>
  </Window.Resources>

  <Grid Background="#F5F6F8">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Border Grid.Row="0" Background="{DynamicResource Accent}" Padding="20,12">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <Border Width="42" Height="42" CornerRadius="10" Background="#26FFFFFF" VerticalAlignment="Center">
          <TextBlock Text="&#xE968;" FontFamily="Segoe MDL2 Assets" FontSize="20" Foreground="{DynamicResource AccentText}" HorizontalAlignment="Center" VerticalAlignment="Center"/>
        </Border>
        <StackPanel Grid.Column="1" Margin="14,0,16,0" VerticalAlignment="Center">
          <TextBlock Text="SCCM to Agent Port Checker" FontSize="20" FontWeight="SemiBold" Foreground="{DynamicResource AccentText}" TextTrimming="CharacterEllipsis"/>
          <TextBlock x:Name="SubTitle" Text="Checks, from each SCCM server, the ports SCCM needs to reach every agent" Foreground="{DynamicResource AccentText}" Opacity="0.85" TextTrimming="CharacterEllipsis"/>
        </StackPanel>
        <StackPanel Grid.Column="2" Orientation="Horizontal" VerticalAlignment="Center">
          <StackPanel VerticalAlignment="Center" Margin="0,0,12,0">
            <TextBlock Text="REMOTING ACCOUNT" FontSize="10.5" FontWeight="SemiBold" Foreground="{DynamicResource AccentText}" Opacity="0.75" HorizontalAlignment="Right"/>
            <TextBlock x:Name="AccountText" FontWeight="SemiBold" Foreground="{DynamicResource AccentText}" MaxWidth="260" TextTrimming="CharacterEllipsis" HorizontalAlignment="Right"/>
          </StackPanel>
          <Button x:Name="BtnRunAs" Style="{StaticResource OnAccent}" Content="Run as..." ToolTip="Use another account for PowerShell remoting to the SCCM servers"/>
        </StackPanel>
      </Grid>
    </Border>

    <!-- the body fills the window; on a very small screen it keeps a usable size and scrolls -->
    <ScrollViewer Grid.Row="1" x:Name="BodyScroll" Margin="16,14,16,12" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto">
    <Grid MinWidth="900" MinHeight="480" Width="{Binding ViewportWidth, ElementName=BodyScroll}" Height="{Binding ViewportHeight, ElementName=BodyScroll}">
      <Grid.ColumnDefinitions><ColumnDefinition Width="310"/><ColumnDefinition Width="14"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <!-- left: what to check -->
      <ScrollViewer Grid.Column="0" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
        <StackPanel>
          <Border Style="{StaticResource Card}">
            <StackPanel>
              <TextBlock Text="1. Agents to check" Style="{StaticResource H2}"/>
              <TextBlock Text="Name or IP, one per line (or import a .txt, .csv or .xlsx list)." Style="{StaticResource Sub}" Margin="0,2,0,8"/>
              <TextBox x:Name="HostBox" Height="150" AcceptsReturn="True" TextWrapping="NoWrap" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="13"/>
              <Grid Margin="0,8,0,0">
                <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                <Button x:Name="BtnImport" Content="Import list..."/>
                <Button x:Name="BtnClear" Grid.Column="1" Content="Clear"/>
                <TextBlock x:Name="CountText" Grid.Column="2" Style="{StaticResource Sub}" TextWrapping="NoWrap" HorizontalAlignment="Right" VerticalAlignment="Center"/>
              </Grid>
            </StackPanel>
          </Border>
          <Border Style="{StaticResource Card}" Margin="0,12,0,0">
            <StackPanel>
              <TextBlock Text="2. Test from" Style="{StaticResource H2}"/>
              <RadioButton x:Name="RadServer" GroupName="from" Margin="0,8,0,0">
                <TextBlock Text="The SCCM servers (one per line, IP or name)" TextWrapping="Wrap"/>
              </RadioButton>
              <TextBox x:Name="ServerBox" Height="62" Margin="20,6,0,0" AcceptsReturn="True" TextWrapping="NoWrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="13"
                       ToolTip="The check runs ON each SCCM server, so it tests exactly the paths the firewall team must open. Needs WinRM to each server."/>
              <RadioButton x:Name="RadLocal" GroupName="from" Margin="0,8,0,0">
                <TextBlock x:Name="RadLocalText" TextWrapping="Wrap"/>
              </RadioButton>
            </StackPanel>
          </Border>
          <Border Style="{StaticResource Card}" Margin="0,12,0,0">
            <StackPanel>
              <TextBlock Text="3. Ports (SCCM server to agent)" Style="{StaticResource H2}"/>
              <TextBlock Text="Point at a port to see what SCCM uses it for." Style="{StaticResource Sub}" Margin="0,2,0,8"/>
              <WrapPanel x:Name="PortPanel"/>
              <StackPanel Orientation="Horizontal" Margin="0,4,0,0">
                <TextBlock Text="Wait for an answer" VerticalAlignment="Center" Margin="0,0,8,0"/>
                <ComboBox x:Name="CmbTimeout" Width="90"/>
              </StackPanel>
              <Button x:Name="BtnRun" Style="{StaticResource Primary}" Margin="0,14,0,0" HorizontalAlignment="Stretch">
                <StackPanel Orientation="Horizontal"><TextBlock Text="&#xE768;" FontFamily="Segoe MDL2 Assets" FontSize="12" Margin="0,1,8,0" VerticalAlignment="Center"/><TextBlock x:Name="BtnRunText" Text="Check ports"/></StackPanel>
              </Button>
            </StackPanel>
          </Border>
        </StackPanel>
      </ScrollViewer>

      <!-- right: result -->
      <Border Grid.Column="2" Style="{StaticResource Card}" Padding="16,14,16,12">
        <Grid>
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*" MinHeight="120"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <Grid Grid.Row="0">
            <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
            <StackPanel VerticalAlignment="Center" Margin="0,0,8,0">
              <Grid>
                <TextBlock Text="Result" Style="{StaticResource H2}"/>
                <CheckBox x:Name="ChkClosed" Content="Closed only" HorizontalAlignment="Right"/>
              </Grid>
              <Border x:Name="SumBox" Background="#EEF0F3" CornerRadius="6" Padding="10,6" Margin="0,6,0,0" HorizontalAlignment="Left">
                <TextBlock x:Name="SumText" Text="Enter the agents on the left, then click &quot;Check ports&quot;. Closed ports turn red." Foreground="#5F6670" FontWeight="SemiBold" TextWrapping="Wrap"/>
              </Border>
            </StackPanel>
            <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
              <Border Style="{StaticResource Tile}"><StackPanel><TextBlock x:Name="NumAgents" Text="-" Style="{StaticResource TileNum}"/><TextBlock Text="Checks" Style="{StaticResource TileLbl}"/></StackPanel></Border>
              <Border Style="{StaticResource Tile}"><StackPanel><TextBlock x:Name="NumBad" Text="-" Style="{StaticResource TileNum}" Foreground="#C42B1C"/><TextBlock Text="Closed ports" Style="{StaticResource TileLbl}"/></StackPanel></Border>
              <Border Style="{StaticResource Tile}"><StackPanel><TextBlock x:Name="NumOk" Text="-" Style="{StaticResource TileNum}" Foreground="#1E7B34"/><TextBlock Text="All open" Style="{StaticResource TileLbl}"/></StackPanel></Border>
              <Border Style="{StaticResource Tile}"><StackPanel><TextBlock x:Name="NumOff" Text="-" Style="{StaticResource TileNum}" Foreground="#9A5B00"/><TextBlock Text="Offline" Style="{StaticResource TileLbl}"/></StackPanel></Border>
            </StackPanel>
          </Grid>
          <Border Grid.Row="1" BorderBrush="{StaticResource Line}" BorderThickness="1" CornerRadius="6" Margin="0,12,0,10" Padding="1">
            <DataGrid x:Name="Results"/>
          </Border>
          <StackPanel Grid.Row="2">
            <TextBlock Text="Ticket text for the security team" FontWeight="SemiBold" Margin="0,0,0,4"/>
            <TextBox x:Name="TicketBox" Height="104" IsReadOnly="True" FontFamily="Consolas" FontSize="12" Background="#FAFBFC" TextWrapping="NoWrap" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"/>
          </StackPanel>
          <Grid Grid.Row="3" Margin="0,10,0,0">
            <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
            <StackPanel Orientation="Horizontal">
              <Button x:Name="BtnCopy" Content="Copy ticket text" IsEnabled="False"/>
              <Button x:Name="BtnExport" Content="Export report..." IsEnabled="False"/>
            </StackPanel>
            <Button x:Name="BtnClient" Grid.Column="2" Content="Client-side checker..." Margin="0"
                    ToolTip="Copy the small SCCM Port Checker (agent to SCCM) to a folder or share, to run on a client"/>
          </Grid>
        </Grid>
      </Border>
    </Grid>
    </ScrollViewer>


    <Border Grid.Row="2" Background="#EDEFF2" BorderBrush="{StaticResource Line}" BorderThickness="0,1,0,0" Padding="14,5">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
        <TextBlock x:Name="StatusText" Text="Ready." Style="{StaticResource Sub}" FontSize="12" TextWrapping="NoWrap" TextTrimming="CharacterEllipsis" Margin="0,0,12,0"/>
        <TextBlock Grid.Column="1" Text="Developed by Mostafa Adel Amin" FontWeight="SemiBold" FontSize="12"/>
        <TextBlock x:Name="FooterRight" Grid.Column="2" Text="Port list: Microsoft Learn" Style="{StaticResource Sub}" FontSize="12" HorizontalAlignment="Right" TextWrapping="NoWrap" TextTrimming="CharacterEllipsis" Margin="12,0,0,0"/>
      </Grid>
    </Border>
  </Grid>
</Window>
'@
    $chWin = [Windows.Markup.XamlReader]::Load((New-Object Xml.XmlNodeReader $apXaml))
    $El = @{}; foreach ($n in $apXaml.SelectNodes('//*[@*[local-name()="Name"]]')) { $k = $n.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml'); if ($k -and $k -notin 'b', 'm') { $El[$k] = $chWin.FindName($k) } }
    function ConvertTo-ApBrush([string]$Hex) { $b = New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($Hex)); $b.Freeze(); $b.PSObject.BaseObject }
    $chWin.Resources['Accent'] = ConvertTo-ApBrush $apBrand.Color
    $chWin.Resources['AccentText'] = ConvertTo-ApBrush $onAccent
    $chWin.Resources['AccentSoft'] = ConvertTo-ApBrush $soft
    # background, text, word, row background
    $script:ApLevel = @{ Ok = @('#E6F4EA', '#1E7B34'); Bad = @('#C42B1C', '#FFFFFF'); Offline = @('#FFF4E0', '#9A5B00'); Unknown = @('#EEF0F3', '#5F6670') }
    if ($apBrand.Company) { $El.SubTitle.Text = "$($apBrand.Company)  |  checks, from each SCCM server, the ports SCCM needs to reach every agent"; $El.FooterRight.Text = "$($apBrand.Company)  |  Port list: Microsoft Learn" }
    $El.AccountText.Text = "$env:USERDOMAIN\$env:USERNAME"
    $El.HostBox.Text = ([string]$script:ChState.PortHosts) -replace '\r?\n', "`r`n"
    $El.ServerBox.Text = ([string]$script:ChState.Server) -replace '\r?\n', "`r`n"
    $El.RadLocalText.Text = "This computer ($env:COMPUTERNAME)"
    $El.RadServer.IsChecked = [bool]$script:ChState.FromServer; $El.RadLocal.IsChecked = -not $script:ChState.FromServer
    foreach ($ms in 1000, 2000, 3000, 5000, 10000) { [void]$El.CmbTimeout.Items.Add("$($ms / 1000) s") }
    $t0 = [Math]::Max(1000, [int]$script:ChState.TimeoutMs); $El.CmbTimeout.SelectedIndex = [Math]::Max(0, [array]::IndexOf([int[]](1000, 2000, 3000, 5000, 10000), @(1000, 2000, 3000, 5000, 10000 | Where-Object { $_ -ge $t0 })[0]))
    $script:ApChips = @{}
    foreach ($p in $script:ServerToClientPorts) {
        $cb = New-Object Windows.Controls.CheckBox
        $cb.Style = $chWin.Resources['PortChip']; $cb.IsChecked = (@($script:ChState.Ports) -contains $p.Key)
        $short = @{ '445' = 'SMB'; '135' = 'RPC'; '2701' = 'Remote control'; '3389' = 'RDP'; '5985' = 'WinRM'; '80' = 'HTTP'; '443' = 'HTTPS' }
        $cb.Content = if ($p.Kind -eq 'Icmp') { 'Ping' } elseif ($p.Kind -eq 'Wmi') { 'RPC dynamic' } elseif ($short[$p.Key]) { "$($p.Port) $($short[$p.Key])" } else { "$($p.Port) $($p.Name)" }
        $cb.ToolTip = "$($p.Label) - $($p.Name)`n$($p.Purpose)"
        [void]$El.PortPanel.Children.Add($cb); $script:ApChips[$p.Key] = $cb
    }
    $script:ChCred = $null; $script:PtRows = @(); $script:PtPorts = @(); $script:PtSync = $null

    function Set-ChStatus([string]$Text, [string]$Level = '') {
        $El.StatusText.Text = $Text
        $El.StatusText.Foreground = ConvertTo-ApBrush $(switch ($Level) { 'Bad' { '#B3261E' } 'Ok' { '#1E7B34' } default { '#5F6670' } })
    }
    function Set-ApSummary([string]$Text, [string]$Kind = '') {
        $c = switch ($Kind) { 'Bad' { @('#FDE7E5', '#B3261E') } 'Warn' { @('#FFF4E0', '#9A5B00') } 'Ok' { @('#E6F4EA', '#1E7B34') } 'Busy' { @($soft, $apBrand.Color) } default { @('#EEF0F3', '#5F6670') } }
        $El.SumBox.Background = ConvertTo-ApBrush $c[0]; $El.SumText.Foreground = ConvertTo-ApBrush $c[1]; $El.SumText.Text = $Text
    }
    function Get-ApTimeout { @(1000, 2000, 3000, 5000, 10000)[[Math]::Max(0, $El.CmbTimeout.SelectedIndex)] }
    function Save-ChState {
        try {
            $script:ChState.PortHosts = $El.HostBox.Text; $script:ChState.FromServer = [bool]$El.RadServer.IsChecked; $script:ChState.Server = $El.ServerBox.Text.Trim()
            $script:ChState.Ports = @($script:ServerToClientPorts | Where-Object { $script:ApChips[$_.Key].IsChecked } | ForEach-Object Key)
            $script:ChState.TimeoutMs = Get-ApTimeout
            $script:ChState | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $script:ChStateFile -Encoding UTF8
        } catch { }
    }
    function Update-ApCount { $n = @(ConvertTo-HostList $El.HostBox.Text).Count; $El.CountText.Text = if ($n -eq 1) { '1 agent' } else { "$n agents" } }
    # A text cell that is a colored pill (one column per port).
    function New-ApPillColumn([string]$Header, [string]$Key, [double]$Width, [string]$Tip = '') {
        $x = "<DataTemplate xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'><Border Background='{Binding B_$Key}' CornerRadius='9' Padding='7,1' HorizontalAlignment='Center' ToolTip='{Binding T_$Key}'><TextBlock Text='{Binding S_$Key}' Foreground='{Binding F_$Key}' FontSize='12' FontWeight='SemiBold'/></Border></DataTemplate>"
        $col = New-Object Windows.Controls.DataGridTemplateColumn
        $col.CellTemplate = [Windows.Markup.XamlReader]::Parse($x); $col.Width = New-Object Windows.Controls.DataGridLength($Width); $col.MinWidth = $Width; $col.SortMemberPath = "S_$Key"
        $h = New-Object Windows.Controls.TextBlock -Property @{ Text = $Header; TextAlignment = 'Center' }; if ($Tip) { $h.ToolTip = $Tip }
        $col.Header = $h; $col
    }
    function New-ApTextColumn([string]$Header, [string]$Path, $Width, [double]$Min) {
        $col = New-Object Windows.Controls.DataGridTextColumn -Property @{ Header = $Header; Binding = (New-Object Windows.Data.Binding $Path); MinWidth = $Min }
        $col.Width = if ($Width -eq '*') { New-Object Windows.Controls.DataGridLength(1, 'Star') } else { New-Object Windows.Controls.DataGridLength([double]$Width) }
        $col
    }
    function Show-PtRows {
        $g = $El.Results; $g.Columns.Clear()
        $multi = @($script:PtRows | ForEach-Object From | Select-Object -Unique).Count -gt 1
        if ($multi) { $g.Columns.Add((New-ApTextColumn 'From SCCM server' 'From' 130 110)) }
        $g.Columns.Add((New-ApTextColumn 'Agent' 'Name' '*' 120)); $g.Columns.Add((New-ApTextColumn 'IP' 'IP' 100 100))
        foreach ($p in $script:PtPorts) { $g.Columns.Add((New-ApPillColumn $(if ($p.Kind -eq 'Wmi') { 'RPC' } elseif ($p.Kind -eq 'Icmp') { 'Ping' } else { [string]$p.Port }) $p.Key 68 "$($p.Label) - $($p.Name): $($p.Purpose)")) }
        $rc = New-Object Windows.Controls.DataGridTemplateColumn -Property @{ Header = 'Result'; CellTemplate = $chWin.Resources['ResultPill']; MinWidth = 130; SortMemberPath = 'Pill' }
        $rc.Width = New-Object Windows.Controls.DataGridLength(1, 'Star'); $g.Columns.Add($rc)
        $items = foreach ($r in @($script:PtRows | Sort-Object Name, From)) {
            $v = Get-PortScanVerdict $r $script:PtPorts
            if ($El.ChkClosed.IsChecked -and $v.Level -eq 'Ok') { continue }
            $lv = $script:ApLevel[$(if ($v.Level -in 'Ok', 'Bad', 'Offline') { $v.Level } else { 'Unknown' })]
            $o = [ordered]@{ From = $r.From; Name = $r.Name; IP = $(if ($r.IP) { $r.IP } else { '-' }); Level = $v.Level; Pill = $v.Text; PillBg = $lv[0]; PillFg = $lv[1]; RowBg = $(if ($v.Level -eq 'Bad') { '#FDF0EE' } else { '#FFFFFF' }) }
            foreach ($p in $script:PtPorts) {
                $s = $r.Ports[$p.Key]
                $k = if (-not $s) { 'none' } elseif ($s.Status -eq 'Open') { 'Ok' } elseif ($s.Status -eq 'Closed') { if ($v.Level -eq 'Offline') { 'Offline' } else { 'Bad' } } else { 'Unknown' }
                $c = if ($k -eq 'none') { @('Transparent', '#5F6670') } else { $script:ApLevel[$k] }
                $o["S_$($p.Key)"] = if (-not $s) { '-' } elseif ($s.Status -eq 'Open') { 'Open' } elseif ($s.Status -eq 'Closed') { 'Closed' } else { '?' }
                $o["B_$($p.Key)"] = $c[0]; $o["F_$($p.Key)"] = $c[1]; $o["T_$($p.Key)"] = "$($p.Label) $($p.Name): $(if ($s) { $s.Detail })"
            }
            [pscustomobject]$o
        }
        $g.ItemsSource = @($items)
        $all = @($script:PtRows); $lv = @($all | ForEach-Object { (Get-PortScanVerdict $_ $script:PtPorts).Level })
        $bad = @($lv | Where-Object { $_ -eq 'Bad' }).Count; $off = @($lv | Where-Object { $_ -in 'Offline', 'Unknown' }).Count
        $El.NumAgents.Text = $all.Count; $El.NumBad.Text = $bad; $El.NumOk.Text = $all.Count - $bad - $off; $El.NumOff.Text = $off
        if ($all.Count) {
            $from = @($all | ForEach-Object From | Select-Object -Unique)
            $t = if ($bad) { "$bad agent check(s) have closed ports: they need a firewall rule." } elseif ($off) { 'No closed ports, but some agents are offline or not found.' } else { 'Every port is open on every agent.' }
            if ($from.Count) { $t += "  (from $($from -join ', '))" }
            Set-ApSummary $t $(if ($bad) { 'Bad' } elseif ($off) { 'Warn' } else { 'Ok' })
        }
        $El.TicketBox.Text = if ($all.Count) { (New-PortTicketText $script:PtRows $script:PtPorts) -replace "`r?`n", "`r`n" } else { '' }
        $El.BtnCopy.IsEnabled = $El.BtnExport.IsEnabled = [bool]$all.Count
    }
    # Shows sample results (screenshots and tests, no network needed).
    function Show-PtSample($PortRows, $Ports) { $script:PtPorts = $Ports; $script:PtRows = @($PortRows); Show-PtRows }

    # The scan runs in one background runspace, in batches of 25 agents; from the SCCM servers it
    # uses one remoting session per server.
    $script:PtTimer = New-Object Windows.Threading.DispatcherTimer -Property @{ Interval = [TimeSpan]::FromMilliseconds(300) }
    $El.BtnRun.Add_Click({
        if ($script:PtSync -and -not $script:PtSync.Done) { return }
        $hosts = @(ConvertTo-HostList $El.HostBox.Text)
        if (-not $hosts.Count) { Set-ApSummary 'Enter or import at least one agent (box 1).' 'Bad'; return }
        $ports = @($script:ServerToClientPorts | Where-Object { $script:ApChips[$_.Key].IsChecked })
        if (-not $ports.Count) { Set-ApSummary 'Tick at least one port (box 3).' 'Bad'; return }
        $servers = if ($El.RadServer.IsChecked) { @(ConvertTo-HostList $El.ServerBox.Text) } else { @('') }
        if ($El.RadServer.IsChecked -and -not $servers.Count) { Set-ApSummary 'Enter at least one SCCM server (box 2), or choose "This computer".' 'Bad'; return }
        Save-ChState
        $script:PtPorts = $ports; $script:PtRows = @(); Show-PtRows
        $sync = [hashtable]::Synchronized(@{ Done = $false; Rows = (New-Object System.Collections.ArrayList); Count = 0; Total = $hosts.Count * $servers.Count; Error = ''; Errors = (New-Object System.Collections.ArrayList); Cancel = $false; Server = '' })
        $script:PtSync = $sync
        $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
        $ps = [powershell]::Create(); $ps.Runspace = $rs
        [void]$ps.AddScript({
            param($Core, $Hosts, $Ports, $Timeout, $Servers, $Cred, $Sync)
            try {
                . $Core
                $done = 0
                foreach ($Server in $Servers) {
                    if ($Sync.Cancel) { break }
                    $Sync.Server = $(if ($Server) { $Server } else { $env:COMPUTERNAME })
                    $session = $null
                    if ($Server) {
                        $p = @{ ComputerName = $Server; ErrorAction = 'Stop' }; if ($Cred) { $p.Credential = $Cred }
                        try { $session = New-PSSession @p }
                        catch { [void]$Sync.Errors.Add("PowerShell remoting to $Server failed: $($_.Exception.Message)"); $done += $Hosts.Count; $Sync.Count = $done; continue }
                    }
                    try {
                        for ($i = 0; $i -lt $Hosts.Count -and -not $Sync.Cancel; $i += 25) {
                            $batch = @($Hosts[$i..([Math]::Min($i + 24, $Hosts.Count - 1))])
                            foreach ($r in @(Invoke-SccmPortScan $batch $Ports $Timeout $session)) { [void]$Sync.Rows.Add($r) }
                            $Sync.Count = $done + [Math]::Min($i + 25, $Hosts.Count)
                        }
                    } catch { [void]$Sync.Errors.Add("Check from $($Sync.Server) failed: $($_.Exception.Message)") }
                    finally { if ($session) { Remove-PSSession $session } }
                    $done += $Hosts.Count; $Sync.Count = $done
                }
            } catch { $Sync.Error = $_.Exception.Message }
            $Sync.Done = $true
        }).AddArgument($script:ChCore).AddArgument($hosts).AddArgument($ports).AddArgument((Get-ApTimeout)).AddArgument($servers).AddArgument($script:ChCred).AddArgument($sync)
        $sync.PS = $ps; $sync.Handle = $ps.BeginInvoke(); $sync.Started = Get-Date
        $El.BtnRun.IsEnabled = $false; $El.BtnRunText.Text = 'Checking...'
        Set-ApSummary "Checking $($hosts.Count) agent(s) from $(if ($servers[0]) { $servers -join ', ' } else { $env:COMPUTERNAME })..." 'Busy'
        $script:PtTimer.Start()
    })
    $script:PtTimer.Add_Tick({
        $s = $script:PtSync; if (-not $s) { $script:PtTimer.Stop(); return }
        $sec = [int]((Get-Date) - $s.Started).TotalSeconds
        if (-not $s.Done) { Set-ApSummary "Checking ports from $($s.Server): $($s.Count) of $($s.Total) check(s) done ($sec s)..." 'Busy'; return }
        $script:PtTimer.Stop()
        try { $s.PS.EndInvoke($s.Handle) | Out-Null; $s.PS.Runspace.Close(); $s.PS.Dispose() } catch { }
        $script:PtRows = @($s.Rows.ToArray())
        Show-PtRows
        $El.BtnRun.IsEnabled = $true; $El.BtnRunText.Text = 'Check ports'
        $errs = @($s.Errors.ToArray())
        if ($s.Error) { Set-ChStatus "Port check stopped: $($s.Error)" 'Bad'; Set-ApSummary "Port check stopped: $($s.Error)" 'Bad' }
        elseif ($errs.Count) { Set-ChStatus "Done in $sec s, but: $($errs -join ' | ') (choose 'This computer', or enable WinRM on that server)" 'Bad'; if (-not $script:PtRows.Count) { Set-ApSummary ($errs -join ' | ') 'Bad' } }
        else { Set-ChStatus "Port check done in $sec s." 'Ok' }
    })
    $El.HostBox.Add_TextChanged({ Update-ApCount })
    $El.BtnClear.Add_Click({ $El.HostBox.Clear(); [void]$El.HostBox.Focus() })
    $El.BtnImport.Add_Click({
        $d = New-Object Microsoft.Win32.OpenFileDialog -Property @{ Filter = 'Machine lists (*.txt;*.csv;*.xlsx)|*.txt;*.csv;*.xlsx|All files (*.*)|*.*'; Title = 'Import a list of agents' }
        if (-not $d.ShowDialog($chWin)) { return }
        try {
            $l = @(Import-HostListFile $d.FileName)
            $El.HostBox.Text = (@(ConvertTo-HostList ($El.HostBox.Text + "`n" + ($l -join "`n")))) -join "`r`n"
            Set-ChStatus "Imported $($l.Count) agent(s) from $([IO.Path]::GetFileName($d.FileName))." 'Ok'
        } catch { Set-ChStatus "Could not read $($d.FileName): $($_.Exception.Message)" 'Bad' }
    })
    $El.ServerBox.Add_GotFocus({ $El.RadServer.IsChecked = $true })
    $El.BtnRunAs.Add_Click({
        try {
            $c = Get-Credential -Message 'Account for PowerShell remoting to the SCCM servers (Cancel = use your own account)'
            if ($c) { $script:ChCred = $c; $El.AccountText.Text = $c.UserName } else { $script:ChCred = $null; $El.AccountText.Text = "$env:USERDOMAIN\$env:USERNAME" }
        } catch { $script:ChCred = $null; $El.AccountText.Text = "$env:USERDOMAIN\$env:USERNAME" }
    })
    $El.ChkClosed.Add_Click({ Show-PtRows })
    $El.BtnCopy.Add_Click({
        $ok = $false
        for ($i = 0; $i -lt 5 -and -not $ok; $i++) { try { [Windows.Clipboard]::SetText($El.TicketBox.Text); $ok = $true } catch { Start-Sleep -Milliseconds 150 } }
        if ($ok) { Set-ChStatus 'Ticket text copied. Paste it into the ticket for the security team.' 'Ok' }
        else { [void]$El.TicketBox.Focus(); $El.TicketBox.SelectAll(); Set-ChStatus 'Another program holds the clipboard: the text is selected, press Ctrl+C.' 'Bad' }
    })
    $El.BtnExport.Add_Click({
        $d = New-Object Microsoft.Win32.SaveFileDialog -Property @{ Filter = 'HTML report (*.html)|*.html'; FileName = "SCCM-port-check-$(Get-Date -Format 'yyyyMMdd-HHmm').html"; Title = 'Save the port report (a CSV and the ticket text are saved next to it)' }
        if (-not $d.ShowDialog($chWin)) { return }
        try {
            [IO.File]::WriteAllText($d.FileName, (New-PortScanHtml $script:PtRows $script:PtPorts $apBrand.Company $apBrand.Color), (New-Object Text.UTF8Encoding($true)))
            ConvertTo-PortScanCsvRows $script:PtRows $script:PtPorts | Export-Csv -LiteralPath ([IO.Path]::ChangeExtension($d.FileName, '.csv')) -NoTypeInformation -Encoding UTF8
            [IO.File]::WriteAllText([IO.Path]::ChangeExtension($d.FileName, '.txt'), $El.TicketBox.Text, (New-Object Text.UTF8Encoding($true)))
            Set-ChStatus "Saved $($d.FileName) (+ .csv and .txt)." 'Ok'
            try { Start-Process $d.FileName } catch { }
        } catch { Set-ChStatus "Not saved: $($_.Exception.Message)" 'Bad' }
    })
    $El.BtnClient.Add_Click({
        $have = @('SccmPortChecker.ps1', 'SccmPortChecker.cmd' | Where-Object { Test-Path -LiteralPath (Join-Path $script:ChRoot $_) })
        if ($have.Count -lt 2) { Set-ChStatus 'The client-side checker (SccmPortChecker.cmd and .ps1) is not in this folder. It is in the full tool and in its own zip.' 'Bad'; return }
        $d = New-Object Windows.Forms.FolderBrowserDialog -Property @{ Description = 'Copy the SCCM Port Checker (client-side tool) to this folder or share. Run SccmPortChecker.cmd on the client.' }
        if ($d.ShowDialog() -ne 'OK') { return }
        try {
            foreach ($f in 'SccmPortChecker.ps1', 'SccmPortChecker.cmd', 'branding.json') { $src = Join-Path $script:ChRoot $f; if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $d.SelectedPath -Force } }
            Set-ChStatus "SCCM Port Checker copied to $($d.SelectedPath). On the client, run SccmPortChecker.cmd and enter the SCCM servers." 'Ok'
            try { Start-Process explorer.exe $d.SelectedPath } catch { }
        } catch { Set-ChStatus "Copy failed: $($_.Exception.Message)" 'Bad' }
    })
    $chWin.Add_Closing({ Save-ChState; if ($script:PtSync) { $script:PtSync.Cancel = $true } })
    $wa = [Windows.SystemParameters]::WorkArea
    if ($chWin.Height -gt $wa.Height) { $chWin.MinHeight = [Math]::Min($chWin.MinHeight, $wa.Height); $chWin.Height = $wa.Height }
    if ($chWin.Width -gt $wa.Width) { $chWin.MinWidth = [Math]::Min($chWin.MinWidth, $wa.Width); $chWin.Width = $wa.Width }
    Update-ApCount
    # Tests: a picture of the window as it is now.
    function Save-ApShot([string]$Path) {
        $chWin.UpdateLayout(); [void]$chWin.Dispatcher.Invoke([Action]{ }, [Windows.Threading.DispatcherPriority]::ApplicationIdle)
        $c = $chWin.Content; $sc = [Windows.Media.VisualTreeHelper]::GetDpi($c).DpiScaleX
        $rtb = [Windows.Media.Imaging.RenderTargetBitmap]::new([int]($c.ActualWidth * $sc), [int]($c.ActualHeight * $sc), [double](96 * $sc), [double](96 * $sc), [Windows.Media.PixelFormats]::Pbgra32)
        $rtb.Render($c)
        $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder; $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($rtb))
        $fs = [IO.File]::Create($Path); try { $enc.Save($fs) } finally { $fs.Close() }
    }
    $script:ChWindowStarted = $true
    if ($env:SPT_TEST -eq 'clienthealth') { return }
    if (Get-Command Set-CptWindowIdentity -ErrorAction SilentlyContinue) { Set-CptWindowIdentity $chWin 'SccmPorts' }   # tool icon in the taskbar
    [void]$chWin.ShowDialog()
    return
}

# ---------------------------------------------------------------- window or host
$script:Red = [Drawing.Color]::FromArgb(196, 43, 28); $script:RedBg = [Drawing.Color]::FromArgb(253, 231, 229)
$script:Green = [Drawing.Color]::FromArgb(15, 123, 63); $script:GreenBg = [Drawing.Color]::FromArgb(227, 244, 234)
$script:Amber = [Drawing.Color]::FromArgb(154, 103, 0); $script:AmberBg = [Drawing.Color]::FromArgb(255, 244, 214)
$script:Grey = [Drawing.Color]::FromArgb(95, 107, 122); $script:GreyBg = [Drawing.Color]::FromArgb(237, 240, 243)
$chBold = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
$chMono = New-Object Drawing.Font('Consolas', 10)
$LR = [Windows.Forms.AnchorStyles]'Top, Left, Right'; $ALL = [Windows.Forms.AnchorStyles]'Top, Bottom, Left, Right'
$TB = [Windows.Forms.AnchorStyles]'Top, Bottom, Left'; $BL = [Windows.Forms.AnchorStyles]'Bottom, Left'; $BLR = [Windows.Forms.AnchorStyles]'Bottom, Left, Right'; $BR = [Windows.Forms.AnchorStyles]'Bottom, Right'
function Add-Ch($parent, $type, $props) {
    # Properties are set one by one (Minimum/Maximum before Value), so a bad one is named in the error.
    $c = New-Object "Windows.Forms.$type"
    foreach ($k in @($props.Keys | Sort-Object { if ($_ -in 'Minimum', 'Maximum') { 0 } elseif ($_ -eq 'Value') { 2 } else { 1 } })) {
        try { $c.$k = $props[$k] } catch { throw "$type.$k = '$($props[$k])': $($_.Exception.Message)" }
    }
    $parent.Controls.Add($c); $c
}

if ($HostPage) {
    $chRootCtl = $HostPage
} else {
    . (Join-Path $PSScriptRoot 'Branding.ps1')
    Enter-SingleInstance $(if ($PortsOnly) { 'AgentPorts' } else { 'ClientHealth' })
    $chForm = New-Object Windows.Forms.Form -Property @{ Text = $(if ($PortsOnly) { 'SCCM to Agent Port Checker' } else { 'Customized Patching Tool - SCCM agent health' }); Size = New-Object Drawing.Size(1240, 800); StartPosition = 'CenterScreen'; Font = New-Object Drawing.Font('Segoe UI', 9); MinimumSize = New-Object Drawing.Size(1000, 600) }
    $chRootCtl = New-Object Windows.Forms.Panel -Property @{ Location = '0,0'; Size = $chForm.ClientSize; Anchor = $ALL }
    $chForm.Controls.Add($chRootCtl)
}
function Get-ChOwner { $f = $chRootCtl.FindForm(); if ($f) { $f } else { $null } }

$chTabs = New-Object Windows.Forms.TabControl -Property @{ Location = '0,0'; Size = '1220,700'; Padding = New-Object Drawing.Point(18, 5) }
$chRootCtl.Controls.Add($chTabs)
$tabAgents = New-Object Windows.Forms.TabPage -Property @{ Text = 'All agents (from SCCM)'; UseVisualStyleBackColor = $true }
$tabHealth = New-Object Windows.Forms.TabPage -Property @{ Text = 'Live check (selected machines)'; UseVisualStyleBackColor = $true }
$tabPorts = New-Object Windows.Forms.TabPage -Property @{ Text = 'Port check (SCCM server to clients)'; UseVisualStyleBackColor = $true }
$chTabs.TabPages.AddRange(@($tabAgents, $tabHealth, $tabPorts))
# Opens a tab by name: Agents, Live or Ports (the main window's menu uses it).
if ($PortsOnly) { $chTabs.TabPages.Remove($tabAgents); $chTabs.TabPages.Remove($tabHealth); $tabPorts.Text = 'SCCM servers to agents: port check' }
function Select-ChTab([string]$Name) { $chTabs.SelectedTab = switch ($Name) { 'Ports' { $tabPorts } 'Live' { $tabHealth } default { $tabAgents } } }
# Controls go on a panel of a fixed design size (1212 x 670), so their anchors are measured
# against the right size; the panels fill the tab pages at the end.
$hp = New-Object Windows.Forms.Panel -Property @{ Location = '0,0'; Size = '1212,670' }; $tabHealth.Controls.Add($hp)
$pp = New-Object Windows.Forms.Panel -Property @{ Location = '0,0'; Size = '1212,670' }; $tabPorts.Controls.Add($pp)
$ap = New-Object Windows.Forms.Panel -Property @{ Location = '0,0'; Size = '1212,670' }; $tabAgents.Controls.Add($ap)
$chStatus = New-Object Windows.Forms.Label -Property @{ Dock = 'Bottom'; Height = 22; Padding = '8,4,0,0'; ForeColor = $script:Grey; Text = 'Ready.' }
$chRootCtl.Controls.Add($chStatus)
$chTabs.BringToFront()   # docked Fill at the end of this script
function Set-ChStatus([string]$Text, [string]$Level = '') {
    $chStatus.Text = $Text
    $chStatus.ForeColor = switch ($Level) { 'Bad' { $script:Red } 'Ok' { $script:Green } default { $script:Grey } }
}
$chTip = New-Object Windows.Forms.ToolTip

# Left column shared by both tabs: host list + Import/Clear.
function New-HostColumn($Tab, [string]$Title, [string]$Text) {
    $p = Add-Ch $Tab Panel @{ Location = '8,8'; Size = '300,650'; Anchor = $TB }
    Add-Ch $p Label @{ Text = $Title; Location = '2,2'; AutoSize = $true; Font = $chBold } | Out-Null
    $t = Add-Ch $p TextBox @{ Location = '4,24'; Size = '292,250'; Multiline = $true; ScrollBars = 'Vertical'; Font = $chMono; Text = $Text; Anchor = $LR }
    $bi = Add-Ch $p Button @{ Text = 'Import file...'; Location = '4,280'; Size = '100,28'; Tag = $t }
    $bc = Add-Ch $p Button @{ Text = 'Clear'; Location = '108,280'; Size = '60,28'; Tag = $t }
    $lc = Add-Ch $p Label @{ Text = ''; Location = '174,286'; Size = '122,20'; ForeColor = $script:Grey; TextAlign = 'TopRight' }
    $t.Tag = $lc
    $chTip.SetToolTip($bi, 'Add the names or IPs from a .txt, .csv or .xlsx file (the column named Name, Host, Server or IP, else the first column).')
    $t.Add_TextChanged({ Update-HostCount $this })
    Update-HostCount $t
    $bc.Add_Click({ $this.Tag.Clear() })
    $bi.Add_Click({ Import-HostsInto $this.Tag })
    [pscustomobject]@{ Panel = $p; Text = $t }
}
function Update-HostCount($Box) { $Box.Tag.Text = "$(@(ConvertTo-HostList $Box.Text).Count) machine(s)" }
function Import-HostsInto($Box) {
    $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'Machine lists (*.txt;*.csv;*.xlsx)|*.txt;*.csv;*.xlsx|All files (*.*)|*.*'; Title = 'Import a list of machines' }
    if ($d.ShowDialog((Get-ChOwner)) -ne 'OK') { return }
    try {
        $l = @(Import-HostListFile $d.FileName)
        $Box.Text = (@(ConvertTo-HostList ($Box.Text + "`n" + ($l -join "`n")))) -join "`r`n"
        Set-ChStatus "Imported $($l.Count) machine(s) from $([IO.Path]::GetFileName($d.FileName))."
    } catch { Set-ChStatus "Could not read $($d.FileName): $($_.Exception.Message)" 'Bad' }
}
function New-ChGrid($Tab) {
    $g = Add-Ch $Tab DataGridView @{ Location = '320,40'; Size = '880,560'; Anchor = $ALL; ReadOnly = $true; AllowUserToAddRows = $false; AllowUserToDeleteRows = $false; AllowUserToResizeRows = $false
        RowHeadersVisible = $false; SelectionMode = 'FullRowSelect'; MultiSelect = $true; BackgroundColor = [Drawing.Color]::White; BorderStyle = 'FixedSingle'; ColumnHeadersHeightSizeMode = 'AutoSize' }
    $g.DefaultCellStyle.SelectionBackColor = [Drawing.Color]::FromArgb(204, 222, 240); $g.DefaultCellStyle.SelectionForeColor = [Drawing.Color]::Black
    $g.RowTemplate.Height = 26
    $g
}
function Set-LevelStyle($Cell, [string]$Level) {
    $s = $Cell.Style
    switch ($Level) {
        'Ok' { $s.BackColor = $script:GreenBg; $s.ForeColor = $script:Green }
        'Bad' { $s.BackColor = $script:Red; $s.ForeColor = [Drawing.Color]::White }
        'Warn' { $s.BackColor = $script:AmberBg; $s.ForeColor = $script:Amber }
        default { $s.BackColor = $script:GreyBg; $s.ForeColor = $script:Grey }
    }
    $s.Font = $chBold
}

# ================================================================ tab 1: all agents (from SCCM)
# Reads the agent data SCCM keeps for every device: no list to paste, the clients need not answer.
$agLeft = Add-Ch $ap Panel @{ Location = '8,8'; Size = '300,650'; Anchor = $TB }
Add-Ch $agLeft Label @{ Text = 'SCCM site'; Location = '2,2'; AutoSize = $true; Font = $chBold } | Out-Null
Add-Ch $agLeft Label @{ Text = 'Site server (or SMS Provider server):'; Location = '2,28'; AutoSize = $true } | Out-Null
$agTxtServer = Add-Ch $agLeft TextBox @{ Location = '4,48'; Size = '292,23'; Text = [string]$script:ChState.AgServer }
Add-Ch $agLeft Label @{ Text = 'Site code:'; Location = '2,84'; AutoSize = $true } | Out-Null
$agTxtSite = Add-Ch $agLeft TextBox @{ Location = '150,80'; Size = '70,23'; Text = [string]$script:ChState.AgSite; CharacterCasing = 'Upper'; MaxLength = 3 }
$chTip.SetToolTip($agTxtSite, 'Empty: the site found on that server.')
Add-Ch $agLeft Label @{ Text = 'Collection (empty = all devices):'; Location = '2,114'; AutoSize = $true } | Out-Null
$agTxtColl = Add-Ch $agLeft TextBox @{ Location = '4,134'; Size = '292,23'; Text = [string]$script:ChState.AgCollection }
$chTip.SetToolTip($agTxtColl, 'Only the devices of this collection, for example All Servers. Exact collection name.')
Add-Ch $agLeft Label @{ Text = 'Policy older than (days):'; Location = '2,172'; AutoSize = $true } | Out-Null
$agNumPolicy = Add-Ch $agLeft NumericUpDown @{ Location = '180,168'; Size = '70,23'; Minimum = 1; Maximum = 90; Value = [Math]::Max(1, [Math]::Min(90, [int]$script:ChState.AgPolicyDays)) }
Add-Ch $agLeft Label @{ Text = 'Inventory older than (days):'; Location = '2,202'; AutoSize = $true } | Out-Null
$agNumInv = Add-Ch $agLeft NumericUpDown @{ Location = '180,198'; Size = '70,23'; Minimum = 1; Maximum = 180; Value = [Math]::Max(1, [Math]::Min(180, [int]$script:ChState.AgInvDays)) }
$agLblRunAs = Add-Ch $agLeft Label @{ Text = "Account: $env:USERDOMAIN\$env:USERNAME"; Location = '2,238'; Size = '200,20'; AutoEllipsis = $true; ForeColor = $script:Grey }
$agBtnRunAs = Add-Ch $agLeft Button @{ Text = 'Run as...'; Location = '206,233'; Size = '90,28' }
$chTip.SetToolTip($agBtnRunAs, 'Use another account (with SCCM read rights) to read from SCCM. Kept in memory only, never saved. Also used by the live check.')
Add-Ch $agLeft Label @{ Text = "Reads every device from SCCM: agent installed, active, health check (ccmeval), last contact, policy, inventory, online, version. Needs SCCM read rights. Send problem machines to the live check or the port check."; Location = '2,272'; Size = '294,110'; ForeColor = $script:Grey } | Out-Null
$agBtnRun = Add-Ch $agLeft Button @{ Text = 'Read agent health from SCCM'; Location = '4,390'; Size = '292,34'; Font = $chBold }

$agLblSum = Add-Ch $ap Label @{ Text = 'Click "Read agent health from SCCM" to see every agent of the site.'; Location = '320,12'; Size = '590,22'; Anchor = $LR; Font = $chBold; ForeColor = $script:Grey; AutoEllipsis = $true }
Add-Ch $ap Label @{ Text = 'Find:'; Location = '920,13'; AutoSize = $true; Anchor = [Windows.Forms.AnchorStyles]'Top, Right' } | Out-Null
$agTxtFind = Add-Ch $ap TextBox @{ Location = '956,9'; Size = '128,23'; Anchor = [Windows.Forms.AnchorStyles]'Top, Right' }
$agChkProblems = Add-Ch $ap CheckBox @{ Text = 'Problems only'; Location = '1094,12'; AutoSize = $true; Anchor = [Windows.Forms.AnchorStyles]'Top, Right'; Checked = $true }
$agGrid = New-ChGrid $ap
foreach ($c in @(@('Machine', 'Machine', 120), @('Status', 'Status', 130), @('Fix', 'Suggested fix', 330), @('Version', 'Agent version', 100), @('Active', 'Active', 56), @('Check', 'Client check', 80), @('Contact', 'Last contact', 95), @('Policy', 'Last policy', 95), @('HwInv', 'HW inventory', 95), @('Online', 'Online', 56), @('Mp', 'Management point', 120), @('OS', 'OS', 170))) {
    [void]$agGrid.Columns.Add((New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = $c[0]; HeaderText = $c[1]; Width = $c[2] }))
}
$agGrid.Columns['Fix'].MinimumWidth = 200
$agFlow = Add-Ch $ap FlowLayoutPanel @{ Location = '318,606'; Size = '886,40'; Anchor = $BLR; WrapContents = $false; AutoScroll = $true }
$agBtnLive = Add-Ch $agFlow Button @{ Text = 'Live check these'; Size = '116,30' }
$agBtnPorts = Add-Ch $agFlow Button @{ Text = 'Port check these'; Size = '116,30' }
$agBtnCopy = Add-Ch $agFlow Button @{ Text = 'Copy names'; Size = '90,30' }
$agBtnExport = Add-Ch $agFlow Button @{ Text = 'Export report...'; Size = '108,30' }
$chTip.SetToolTip($agBtnLive, 'Check the selected machines (or all with problems) live, over WMI: service, client WMI, disk, reboot. Repairs are there too.')
$chTip.SetToolTip($agBtnPorts, 'Check from the SCCM server that the ports to the selected machines (or all with problems) are open.')
foreach ($b in $agBtnLive, $agBtnPorts, $agBtnCopy, $agBtnExport) { $b.Enabled = $false }
$script:AgRows = @(); $script:AgSource = ''

function Show-AgRows {
    $agGrid.Rows.Clear()
    $find = $agTxtFind.Text.Trim()
    $order = @{ Bad = 0; Warn = 1; Ok = 2 }
    $shown = 0
    foreach ($r in @($script:AgRows | Sort-Object { $order[$_.Level] }, Name)) {
        if ($agChkProblems.Checked -and $r.Level -eq 'Ok') { continue }
        if ($find -and $r.Name -notlike "*$find*" -and $r.Status -notlike "*$find*" -and $r.OS -notlike "*$find*") { continue }
        if (++$shown -gt 5000) { break }   # a very large site: the report has them all
        $st = $r.Status; if (@($r.Issues).Count -gt 1) { $st += " (+$(@($r.Issues).Count - 1))" }
        $i = $agGrid.Rows.Add($r.Name, $st, $r.Fix, $(if ($r.ClientVersion) { $r.ClientVersion } else { '-' }), $r.Active, $r.ClientCheck, (Format-ChDate $r.LastActive), (Format-ChDate $r.LastPolicy), (Format-ChDate $r.LastHwInventory), $r.Online, $(if ($r.ManagementPoint) { $r.ManagementPoint } else { '-' }), $r.OS)
        $row = $agGrid.Rows[$i]; $row.Tag = $r
        Set-LevelStyle $row.Cells['Status'] $r.Level
        if ($r.Active -eq 'No') { Set-LevelStyle $row.Cells['Active'] 'Bad' } elseif ($r.Active -eq 'Yes') { Set-LevelStyle $row.Cells['Active'] 'Ok' }
        if ($r.ClientCheck -eq 'Failed') { Set-LevelStyle $row.Cells['Check'] 'Bad' } elseif ($r.ClientCheck -eq 'Passed') { Set-LevelStyle $row.Cells['Check'] 'Ok' }
        if ($r.Online -eq 'Yes') { Set-LevelStyle $row.Cells['Online'] 'Ok' }
        $st2 = @($r.Issues | ForEach-Object Status)
        if ($st2 -contains 'Stale policy' -or $st2 -contains 'No policy yet') { Set-LevelStyle $row.Cells['Policy'] 'Warn' }
        if ($st2 -contains 'Stale inventory') { Set-LevelStyle $row.Cells['HwInv'] 'Warn' }
        if ($st2 -contains 'Old agent version') { Set-LevelStyle $row.Cells['Version'] 'Warn' }
        $row.Cells['Status'].ToolTipText = (@($r.Issues | ForEach-Object { "$($_.Status): $($_.Fix)" }) -join "`n") + $(if ($r.HealthState) { "`nSCCM health state: $($r.HealthState)" })
    }
    $c = Get-SccmAgentCounts $script:AgRows
    if ($c.Total) {
        $agLblSum.Text = "$($c.Total) agents:   Healthy $($c.Healthy)   No agent $($c.NoAgent)   Inactive $($c.Inactive)   Check failed $($c.CheckFailed)   Stale $($c.Stale)   Old version $($c.OldVersion)"
        $agLblSum.ForeColor = if ($c.NoAgent + $c.Inactive + $c.CheckFailed) { $script:Red } elseif ($c.Problems) { $script:Amber } else { $script:Green }
    }
    foreach ($b in $agBtnLive, $agBtnPorts, $agBtnCopy, $agBtnExport) { $b.Enabled = [bool]$c.Total }
}
# Selected rows, else every row with a problem.
function Get-AgTargets {
    $sel = @($agGrid.SelectedRows | ForEach-Object { $_.Tag } | Where-Object { $_ })
    if ($sel.Count -gt 1) { return $sel }
    @($script:AgRows | Where-Object Level -ne 'Ok')
}
$script:AgSync = $null
$script:AgTimer = New-Object Windows.Forms.Timer -Property @{ Interval = 300 }
# Read, hand-over and export are functions so the modern window can call them from its own buttons.
function Start-AgRead {
    if ($script:AgSync -and -not $script:AgSync.Done) { return }
    $server = $agTxtServer.Text.Trim()
    if (-not $server) { Set-ChStatus 'Enter the SCCM site server.' 'Bad'; return }
    Save-ChState
    $sync = [hashtable]::Synchronized(@{ Done = $false; Raw = $null; Error = '' })
    $script:AgSync = $sync
    $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript({
        param($Core, $Server, $Site, $Coll, $Cred, $Sync)
        try { . $Core; $Sync.Raw = Get-SccmAgentRaw $Server $Site $Cred $Coll } catch { $Sync.Error = $_.Exception.Message }
        $Sync.Done = $true
    }).AddArgument($script:ChCore).AddArgument($server).AddArgument($agTxtSite.Text.Trim()).AddArgument($agTxtColl.Text.Trim()).AddArgument($script:ChCred).AddArgument($sync)
    $sync.PS = $ps; $sync.Handle = $ps.BeginInvoke(); $sync.Started = Get-Date
    $agBtnRun.Enabled = $false
    Set-ChStatus "Reading the agents from SCCM on $server..."
    $script:AgTimer.Start()
}
$agBtnRun.Add_Click({ Start-AgRead })
$script:AgTimer.Add_Tick({
    $s = $script:AgSync; if (-not $s) { $script:AgTimer.Stop(); return }
    $sec = [int]((Get-Date) - $s.Started).TotalSeconds
    if (-not $s.Done) { Set-ChStatus "Reading the agents from SCCM ($sec s)..."; return }
    $script:AgTimer.Stop()
    try { $s.PS.EndInvoke($s.Handle) | Out-Null; $s.PS.Runspace.Close(); $s.PS.Dispose() } catch { }
    $agBtnRun.Enabled = $true
    if ($s.Error) { Set-ChStatus "Could not read from SCCM: $($s.Error)" 'Bad'; return }
    Set-AgRaw $s.Raw
    $c = Get-SccmAgentCounts $script:AgRows
    Set-ChStatus "Read $($c.Total) device(s) from site $($s.Raw.SiteCode)$(if ($s.Raw.Collection) { ", collection '$($s.Raw.Collection)'" }) in $sec s: $($c.Problems) with problems." $(if ($c.Problems) { '' } else { 'Ok' })
})
function Set-AgRaw($Raw) {
    $script:AgRows = @(ConvertTo-SccmAgentRows $Raw @{ PolicyDays = [int]$agNumPolicy.Value; InventoryDays = [int]$agNumInv.Value })
    $script:AgSource = "site $($Raw.SiteCode) ($($Raw.Server))$(if ($Raw.Collection) { ", collection $($Raw.Collection)" })"
    $script:AgRaw = $Raw
    Show-AgRows
    if ($script:AgHook) { try { & $script:AgHook } catch { } }   # the modern window draws its health bar
}
$agChkProblems.Add_CheckedChanged({ Show-AgRows })
$agTxtFind.Add_TextChanged({ Show-AgRows })
$agNumPolicy.Add_ValueChanged({ if ($script:AgRaw) { Set-AgRaw $script:AgRaw } })
$agNumInv.Add_ValueChanged({ if ($script:AgRaw) { Set-AgRaw $script:AgRaw } })
function Send-AgToLive($Names) {
    $n = @($Names)
    if (-not $n.Count) { Set-ChStatus 'No machines with an agent to check.' 'Bad'; return }
    $chTxtHosts.Text = $n -join "`r`n"; $chTabs.SelectedTab = $tabHealth
    Set-ChStatus "$($n.Count) machine(s) ready: click ""Check machines""."
}
$agBtnLive.Add_Click({ Send-AgToLive @(Get-AgTargets | Where-Object IsClient | ForEach-Object Name) })
function Send-AgToPorts($Names) {
    $n = @($Names)
    if (-not $n.Count) { Set-ChStatus 'No machines with problems.' 'Ok'; return }
    $ptTxtHosts.Text = $n -join "`r`n"
    if (-not $ptTxtServer.Text.Trim() -and $agTxtServer.Text.Trim()) { $ptTxtServer.Text = $agTxtServer.Text.Trim() }
    $chTabs.SelectedTab = $tabPorts
    Set-ChStatus "$($n.Count) machine(s) ready: click ""Check ports""."
}
$agBtnPorts.Add_Click({ Send-AgToPorts @(Get-AgTargets | ForEach-Object Name) })
$agBtnCopy.Add_Click({
    $n = @(Get-AgTargets | ForEach-Object Name)
    if (-not $n.Count) { Set-ChStatus 'No machines with problems.' 'Ok'; return }
    try { [Windows.Forms.Clipboard]::SetText($n -join "`r`n"); Set-ChStatus "$($n.Count) name(s) copied." 'Ok' } catch { Set-ChStatus 'Another program holds the clipboard; try again.' 'Bad' }
})
function Export-AgReport {
    $d = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'HTML report (*.html)|*.html'; FileName = "SCCM-agent-health-$(Get-Date -Format 'yyyyMMdd-HHmm').html"; Title = 'Save the agent health report (a CSV with every device is saved too)' }
    if ($d.ShowDialog((Get-ChOwner)) -ne 'OK') { return }
    $b = Get-ChBrand
    $order = @{ Bad = 0; Warn = 1; Ok = 2 }
    $rows = @($script:AgRows | Sort-Object { $order[$_.Level] }, Name)
    [IO.File]::WriteAllText($d.FileName, (New-AgentHtml $rows $script:AgSource $b.Company $b.Color), (New-Object Text.UTF8Encoding($true)))
    $csv = [IO.Path]::ChangeExtension($d.FileName, '.csv')
    ConvertTo-AgentCsvRows $rows | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    Set-ChStatus "Saved $($d.FileName) and $([IO.Path]::GetFileName($csv))." 'Ok'
    try { Start-Process $d.FileName } catch { }
}
$agBtnExport.Add_Click({ Export-AgReport })
# ================================================================ tab 2: live check (client health)
$chCol = New-HostColumn $hp 'Machines (name or IP, one per line)' ([string]$script:ChState.HealthHosts)
$chTxtHosts = $chCol.Text
$y = 318
Add-Ch $chCol.Panel Label @{ Text = 'Expected site code:'; Location = "2,$($y + 4)"; AutoSize = $true } | Out-Null
$chTxtSite = Add-Ch $chCol.Panel TextBox @{ Location = "150,$y"; Size = '70,23'; Text = [string]$script:ChState.SiteCode; CharacterCasing = 'Upper'; MaxLength = 3 }
$chTip.SetToolTip($chTxtSite, 'Clients assigned to another site are marked "Wrong site". Empty: not checked.')
Add-Ch $chCol.Panel Label @{ Text = 'Policy older than (days):'; Location = "2,$($y + 34)"; AutoSize = $true } | Out-Null
$chNumDays = Add-Ch $chCol.Panel NumericUpDown @{ Location = "150,$($y + 30)"; Size = '70,23'; Minimum = 1; Maximum = 90; Value = [Math]::Max(1, [Math]::Min(90, [int]$script:ChState.PolicyDays)) }
$chTip.SetToolTip($chNumDays, 'A client whose last machine policy request is older than this is marked "Stale policy".')
$chLblRunAs = Add-Ch $chCol.Panel Label @{ Text = "Account: $env:USERDOMAIN\$env:USERNAME"; Location = "2,$($y + 66)"; Size = '200,20'; AutoEllipsis = $true; ForeColor = $script:Grey }
$chBtnRunAs = Add-Ch $chCol.Panel Button @{ Text = 'Run as...'; Location = "206,$($y + 61)"; Size = '90,28' }
$chTip.SetToolTip($chBtnRunAs, 'Use another account (admin on the clients) for the checks and repairs. Kept in memory only, never saved.')
Add-Ch $chCol.Panel Label @{ Text = "Checks: ping, DNS, RPC 135, CcmExec service, client version, site, last machine policy, hardware inventory, client WMI (root\ccm), management point ping from the client, disk C:, pending reboot. Needs admin rights on the clients (WMI over DCOM)."; Location = "2,$($y + 98)"; Size = '294,90'; ForeColor = $script:Grey } | Out-Null
$chBtnRun = Add-Ch $chCol.Panel Button @{ Text = 'Check machines'; Location = "4,$($y + 196)"; Size = '292,34'; Font = $chBold }
$chBtnStop = Add-Ch $chCol.Panel Button @{ Text = 'Stop'; Location = "4,$($y + 234)"; Size = '292,26'; Enabled = $false }

$chLblSum = Add-Ch $hp Label @{ Text = 'Paste machines on the left, then click "Check machines".'; Location = '320,12'; Size = '760,22'; Anchor = $LR; Font = $chBold; ForeColor = $script:Grey; AutoEllipsis = $true }
$chChkProblems = Add-Ch $hp CheckBox @{ Text = 'Problems only'; Location = '1090,12'; AutoSize = $true; Anchor = [Windows.Forms.AnchorStyles]'Top, Right' }
$chGrid = New-ChGrid $hp
foreach ($c in @(@('Machine', 'Machine', 110), @('IP', 'IP', 88), @('Status', 'Status', 122), @('Fix', 'Suggested fix', 400), @('Version', 'Client version', 100), @('Site', 'Site', 42), @('Policy', 'Last policy', 95), @('HwInv', 'HW inventory', 95), @('Wmi', 'Client WMI', 72), @('Mp', 'MP reachable', 82), @('Disk', 'Disk C:', 90), @('Reboot', 'Reboot', 56))) {
    [void]$chGrid.Columns.Add((New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = $c[0]; HeaderText = $c[1]; Width = $c[2] }))
}
$chGrid.Columns['Fix'].MinimumWidth = 200
# Action buttons in a row that wraps, so a narrow window never hides one.
$chFlow = Add-Ch $hp FlowLayoutPanel @{ Location = '318,606'; Size = '886,40'; Anchor = $BLR; WrapContents = $false; AutoScroll = $true }
$chBtnStart = Add-Ch $chFlow Button @{ Text = 'Start CcmExec'; Size = '100,30' }
$chBtnRepair = Add-Ch $chFlow Button @{ Text = 'Repair client'; Size = '90,30' }
$chBtnPolicy = Add-Ch $chFlow Button @{ Text = 'Trigger policy'; Size = '100,30' }
$chBtnCopy = Add-Ch $chFlow Button @{ Text = 'Copy names'; Size = '86,30' }
$chBtnPorts = Add-Ch $chFlow Button @{ Text = 'Port check these'; Size = '112,30' }
$chBtnExport = Add-Ch $chFlow Button @{ Text = 'Export report...'; Size = '104,30' }
$chTip.SetToolTip($chBtnStart, 'Start the SMS Agent Host service (CcmExec) on the selected machines (sets it to Automatic if it was disabled).')
$chTip.SetToolTip($chBtnRepair, 'Run the SCCM client repair (like ccmrepair.exe) on the selected machines. It takes 10-20 minutes.')
$chTip.SetToolTip($chBtnPolicy, 'Machine policy retrieval, policy evaluation and hardware inventory on the selected machines.')
$chTip.SetToolTip($chBtnCopy, 'Copy the names of the machines with problems.')
$chTip.SetToolTip($chBtnPorts, 'Send the machines with problems to the Port check tab.')
foreach ($b in $chBtnStart, $chBtnRepair, $chBtnPolicy, $chBtnCopy, $chBtnPorts, $chBtnExport) { $b.Enabled = $false }
$script:ChItems = New-Object System.Collections.Generic.List[object]
$script:ChCred = $null

function Format-ChDate($d) { if ($d) { try { $x = [datetime]$d; if ($x.Date -eq (Get-Date).Date) { 'Today ' + $x.ToString('HH:mm') } else { $x.ToString('ddd d MMM') } } catch { '' } } else { '-' } }
function Add-ChRow($Item) {
    $r = $Item.Raw; $v = $Item.Verdict
    if ($chChkProblems.Checked -and $v.Level -eq 'Ok') { return }
    $wmi = if ($null -eq $r.CcmWmiOk) { '-' } elseif ($r.CcmWmiOk) { 'OK' } else { 'Broken' }
    $mp = if ($null -eq $r.MpPing) { '-' } elseif ($r.MpPing) { 'OK' } else { 'Fail' }
    $disk = if ($null -ne $r.DiskFreePercent) { "$($r.DiskFreeGB) GB ($($r.DiskFreePercent)%)" } else { '-' }
    $reb = if ($null -eq $r.RebootPending) { '-' } elseif ($r.RebootPending) { 'Yes' } else { 'No' }
    $st = $v.Status; if (@($v.Issues).Count -gt 1) { $st += " (+$(@($v.Issues).Count - 1))" }
    $i = $chGrid.Rows.Add($r.Name, $r.IP, $st, (@($v.Issues | ForEach-Object Fix) -join '  |  '), $(if ($r.ClientVersion) { $r.ClientVersion } else { '-' }), $(if ($r.SiteCode) { $r.SiteCode } else { '-' }), (Format-ChDate $r.LastPolicy), (Format-ChDate $r.LastHwInventory), $wmi, $mp, $disk, $reb)
    $row = $chGrid.Rows[$i]; $row.Tag = $Item
    Set-LevelStyle $row.Cells['Status'] $v.Level
    if ($wmi -eq 'Broken') { Set-LevelStyle $row.Cells['Wmi'] 'Bad' } elseif ($wmi -eq 'OK') { Set-LevelStyle $row.Cells['Wmi'] 'Ok' }
    if ($mp -eq 'Fail') { Set-LevelStyle $row.Cells['Mp'] 'Warn' } elseif ($mp -eq 'OK') { Set-LevelStyle $row.Cells['Mp'] 'Ok' }
    if ($reb -eq 'Yes') { Set-LevelStyle $row.Cells['Reboot'] 'Warn' }
    if (@($v.Issues | Where-Object Status -eq 'Wrong site').Count) { Set-LevelStyle $row.Cells['Site'] 'Bad' }
    if (@($v.Issues | Where-Object Status -eq 'Stale policy').Count) { Set-LevelStyle $row.Cells['Policy'] 'Warn' }
    if (@($v.Issues | Where-Object Status -eq 'Low disk').Count) { Set-LevelStyle $row.Cells['Disk'] 'Warn' }
    $row.Cells['Status'].ToolTipText = (@($v.Issues | ForEach-Object { "$($_.Status): $($_.Fix)" }) -join "`n")
    if ($r.WmiError) { $row.Cells['Fix'].ToolTipText = $r.WmiError }
}
function Show-ChRows {
    $chGrid.Rows.Clear()
    $order = @{ Offline = 1; Bad = 0; Warn = 2; Ok = 3 }
    foreach ($it in @($script:ChItems | Sort-Object { $order[$_.Verdict.Level] }, { $_.Raw.Name })) { Add-ChRow $it }
    Update-ChSummary
}
function Update-ChSummary {
    $c = @{ Ok = 0; Bad = 0; Warn = 0; Offline = 0 }
    foreach ($it in $script:ChItems) { $c[$it.Verdict.Level]++ }
    $chLblSum.Text = "Healthy $($c.Ok)    Broken $($c.Bad)    Warning $($c.Warn)    Offline $($c.Offline)"
    $chLblSum.ForeColor = if ($c.Bad) { $script:Red } elseif ($c.Warn) { $script:Amber } elseif ($c.Ok) { $script:Green } else { $script:Grey }
    $any = $script:ChItems.Count -gt 0
    foreach ($b in $chBtnCopy, $chBtnPorts, $chBtnExport) { $b.Enabled = $any -and -not $script:ChJob }
    foreach ($b in $chBtnStart, $chBtnRepair, $chBtnPolicy) { $b.Enabled = $any -and -not $script:ChJob }
    if ($script:ChHook) { try { & $script:ChHook } catch { } }   # the modern window redraws its live check view
}
function Get-ChOptions { @{ ExpectedSite = $chTxtSite.Text.Trim(); PolicyDays = [int]$chNumDays.Value } }

# Background work: a runspace pool; each machine is one job. A timer collects the finished ones.
$script:ChJob = $null
$script:ChTimer = New-Object Windows.Forms.Timer -Property @{ Interval = 250 }
function Start-ChPool([string[]]$Hosts, [string]$Action) {
    $pool = [runspacefactory]::CreateRunspacePool(1, 16)
    $pool.ApartmentState = 'MTA'; $pool.Open()
    $jobs = New-Object System.Collections.Generic.List[object]
    foreach ($h in $Hosts) {
        $ps = [powershell]::Create(); $ps.RunspacePool = $pool
        if ($Action) {
            [void]$ps.AddScript({ param($Core, $H, $A, $C) . $Core; try { [pscustomobject]@{ Host = $H; Ok = $true; Text = (Invoke-ClientHealthAction $H $A $C) } } catch { [pscustomobject]@{ Host = $H; Ok = $false; Text = $_.Exception.Message } } }).AddArgument($script:ChCore).AddArgument($h).AddArgument($Action).AddArgument($script:ChCred)
        } else {
            [void]$ps.AddScript({ param($Core, $H, $C) . $Core; Get-ClientHealthRaw $H $C 20 }).AddArgument($script:ChCore).AddArgument($h).AddArgument($script:ChCred)
        }
        $jobs.Add([pscustomobject]@{ Host = $h; PS = $ps; Handle = $ps.BeginInvoke(); Done = $false })
    }
    $script:ChJob = [pscustomobject]@{ Pool = $pool; Jobs = $jobs; Action = $Action; Started = Get-Date; Results = New-Object System.Collections.Generic.List[object] }
    foreach ($b in $chBtnRun, $chBtnStart, $chBtnRepair, $chBtnPolicy, $chBtnCopy, $chBtnPorts, $chBtnExport) { $b.Enabled = $false }
    $chBtnStop.Enabled = $true
    $script:ChTimer.Start()
}
function Stop-ChPool {
    $j = $script:ChJob; if (-not $j) { return }
    $script:ChTimer.Stop()
    foreach ($x in $j.Jobs) { if (-not $x.Done) { try { $x.PS.Stop() } catch { } }; try { $x.PS.Dispose() } catch { } }
    try { $j.Pool.Close(); $j.Pool.Dispose() } catch { }
    $script:ChJob = $null
    $chBtnRun.Enabled = $true; $chBtnStop.Enabled = $false
    Update-ChSummary
}
$script:ChTimer.Add_Tick({
    $j = $script:ChJob; if (-not $j) { $script:ChTimer.Stop(); return }
    foreach ($x in $j.Jobs) {
        if ($x.Done -or -not $x.Handle.IsCompleted) { continue }
        $x.Done = $true
        $out = $null; try { $out = @($x.PS.EndInvoke($x.Handle))[0] } catch { }
        if ($j.Action) {
            if (-not $out) { $out = [pscustomobject]@{ Host = $x.Host; Ok = $false; Text = 'No answer' } }
            $j.Results.Add($out)
        } else {
            if (-not $out) { $out = [pscustomobject]@{ Host = $x.Host; Name = $x.Host; IP = ''; Resolved = $false; Rpc = $false; Ping = $false; WmiError = 'Check failed' } }
            $item = [pscustomobject]@{ Raw = $out; Verdict = (Get-ClientHealthVerdict $out (Get-ChOptions)) }
            $script:ChItems.Add($item); Add-ChRow $item; Update-ChSummary
        }
    }
    $done = @($j.Jobs | Where-Object Done).Count
    $sec = [int]((Get-Date) - $j.Started).TotalSeconds
    if ($done -lt $j.Jobs.Count) {
        Set-ChStatus "$(if ($j.Action) { 'Running ' + $j.Action } else { 'Checking' }): $done of $($j.Jobs.Count) done ($sec s)..."
        return
    }
    $act = $j.Action; $res = $j.Results.ToArray()
    Stop-ChPool
    if ($act) {
        $bad = @($res | Where-Object { -not $_.Ok })
        Set-ChStatus "$act finished: $($res.Count - $bad.Count) OK$(if ($bad.Count) { ", $($bad.Count) failed: " + (@($bad | ForEach-Object { "$($_.Host) ($($_.Text))" }) -join '; ') })" $(if ($bad.Count) { 'Bad' } else { 'Ok' })
    } else {
        Show-ChRows
        Set-ChStatus "Checked $($script:ChItems.Count) machine(s) in $sec s." 'Ok'
    }
})

function Start-ChCheck {
    $hosts = @(ConvertTo-HostList $chTxtHosts.Text)
    if (-not $hosts.Count) { Set-ChStatus 'Paste or import at least one machine name or IP on the left.' 'Bad'; return }
    Save-ChState
    $script:ChItems.Clear(); $chGrid.Rows.Clear()
    Start-ChPool $hosts ''
    Set-ChStatus "Checking $($hosts.Count) machine(s)..."
}
$chBtnRun.Add_Click({ Start-ChCheck })
$chBtnStop.Add_Click({ Stop-ChPool; Set-ChStatus 'Stopped.' })
$chChkProblems.Add_CheckedChanged({ Show-ChRows })
$script:ChRunAs = {
    try {
        $c = Get-Credential -Message 'Account with admin rights on the clients (kept in memory only)'
        if ($c) { $script:ChCred = $c } else { $script:ChCred = $null }
        $t = "Account: $(if ($c) { $c.UserName } else { "$env:USERDOMAIN\$env:USERNAME" })"; $chLblRunAs.Text = $t; $agLblRunAs.Text = $t
    } catch { }
}
$chBtnRunAs.Add_Click($script:ChRunAs); $agBtnRunAs.Add_Click($script:ChRunAs)
function Get-ChSelected {
    $sel = @($chGrid.SelectedRows | ForEach-Object { $_.Tag } | Where-Object { $_ })
    if (-not $sel.Count) { Set-ChStatus 'Select one or more machines in the list first (Ctrl+click for several).' 'Bad' }
    $sel
}
function Invoke-ChAction([string]$Action, [string]$Question, $Items = $null) {
    $sel = if ($null -ne $Items) { @($Items) } else { @(Get-ChSelected) }
    if (-not $sel.Count) { Set-ChStatus 'Select one or more machines in the list first (Ctrl+click for several).' 'Bad'; return }
    $names = @($sel | ForEach-Object { if ($_.Raw.IP -and $_.Raw.Host -match '^\d') { $_.Raw.IP } else { $_.Raw.Host } })
    $msg = "$Question`n`n$((@($sel | ForEach-Object { $_.Raw.Name }) | Select-Object -First 15) -join ', ')$(if ($sel.Count -gt 15) { ' ...' })"
    if ([Windows.Forms.MessageBox]::Show((Get-ChOwner), $msg, 'SCCM client health', 'YesNo', 'Question') -ne 'Yes') { return }
    Start-ChPool $names $Action
}
$chBtnStart.Add_Click({ Invoke-ChAction 'StartService' 'Start the SCCM agent service (CcmExec) on these machines?' })
$chBtnRepair.Add_Click({ Invoke-ChAction 'Repair' 'Repair the SCCM client on these machines? It takes 10-20 minutes; check again afterwards.' })
$chBtnPolicy.Add_Click({ Invoke-ChAction 'Policy' 'Trigger machine policy, policy evaluation and hardware inventory on these machines?' })
function Copy-ChProblems {
    $n = @($script:ChItems | Where-Object { $_.Verdict.Level -ne 'Ok' } | ForEach-Object { $_.Raw.Name })
    if (-not $n.Count) { Set-ChStatus 'No machines with problems.' 'Ok'; return }
    try { [Windows.Forms.Clipboard]::SetText($n -join "`r`n"); Set-ChStatus "$($n.Count) name(s) copied." 'Ok' } catch { Set-ChStatus 'Another program holds the clipboard; try again.' 'Bad' }
}
$chBtnCopy.Add_Click({ Copy-ChProblems })
function Send-ChToPorts {
    $n = @($script:ChItems | Where-Object { $_.Verdict.Level -ne 'Ok' } | ForEach-Object { $_.Raw.Host })
    if (-not $n.Count) { $n = @($script:ChItems | ForEach-Object { $_.Raw.Host }) }
    $ptTxtHosts.Text = $n -join "`r`n"; $chTabs.SelectedTab = $tabPorts
}
$chBtnPorts.Add_Click({ Send-ChToPorts })
function Export-ChReport {
    $d = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'HTML report (*.html)|*.html'; FileName = "SCCM-client-health-$(Get-Date -Format 'yyyyMMdd-HHmm').html"; Title = 'Save the client health report (a CSV with the same name is saved too)' }
    if ($d.ShowDialog((Get-ChOwner)) -ne 'OK') { return }
    $b = Get-ChBrand
    [IO.File]::WriteAllText($d.FileName, (New-HealthHtml $script:ChItems.ToArray() $b.Company $b.Color), (New-Object Text.UTF8Encoding($true)))
    $csv = [IO.Path]::ChangeExtension($d.FileName, '.csv')
    ConvertTo-HealthCsvRows $script:ChItems.ToArray() | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    Set-ChStatus "Saved $($d.FileName) and $([IO.Path]::GetFileName($csv))." 'Ok'
    try { Start-Process $d.FileName } catch { }
}
$chBtnExport.Add_Click({ Export-ChReport })
function Get-ChBrand {
    $b = [pscustomobject]@{ Company = ''; Color = '#1F4E79' }
    $f = Join-Path $script:ChRoot 'branding.json'
    if (Test-Path -LiteralPath $f) { try { $s = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json; if ($s.Company) { $b.Company = $s.Company }; if ($s.Color) { $b.Color = $s.Color } } catch { } }
    $b
}

# ================================================================ tab 3: port check (server -> clients)
$ptCol = New-HostColumn $pp 'Clients to check (name or IP, one per line)' ([string]$script:ChState.PortHosts)
$ptTxtHosts = $ptCol.Text
$ptCol.Text.Height = 170
foreach ($c in $ptCol.Panel.Controls) { if ($c -is [Windows.Forms.Button] -or ($c -is [Windows.Forms.Label] -and $c.Top -gt 200)) { $c.Top -= 80 } }
$y = 238
Add-Ch $ptCol.Panel Label @{ Text = 'Test from'; Location = "2,$y"; AutoSize = $true; Font = $chBold } | Out-Null
$ptRadServer = Add-Ch $ptCol.Panel RadioButton @{ Text = 'SCCM servers, one per line (IP or name):'; Location = "4,$($y + 20)"; Size = '290,22'; Checked = [bool]$script:ChState.FromServer }
$ptTxtServer = Add-Ch $ptCol.Panel TextBox @{ Location = "22,$($y + 44)"; Size = '274,46'; Multiline = $true; ScrollBars = 'Vertical'; Text = ([string]$script:ChState.Server -replace '\r?\n', "`r`n") }
$ptRadLocal = Add-Ch $ptCol.Panel RadioButton @{ Text = "This computer ($env:COMPUTERNAME)"; Location = "4,$($y + 92)"; Size = '290,22'; Checked = -not $script:ChState.FromServer }
$chTip.SetToolTip($ptRadServer, 'The check runs ON each SCCM server (site server, management points, distribution points), so it tests exactly the paths the firewall team must open. Needs WinRM to each server (the account from "Run as...", or yours).')
$chTip.SetToolTip($ptTxtServer, 'One SCCM server per line (or separated by commas): IP address or host name. Every client is checked from every server.')
Add-Ch $ptCol.Panel Label @{ Text = 'Ports (SCCM server to client)'; Location = "2,$($y + 118)"; AutoSize = $true; Font = $chBold } | Out-Null
$ptPorts = Add-Ch $ptCol.Panel CheckedListBox @{ Location = "4,$($y + 138)"; Size = '292,130'; CheckOnClick = $true; IntegralHeight = $false }
function Get-PortItemText($p) { '{0,-16} {1}' -f $p.Label, $p.Name }
foreach ($p in $script:ServerToClientPorts) { [void]$ptPorts.Items.Add((Get-PortItemText $p), (@($script:ChState.Ports) -contains $p.Key)) }
Add-Ch $ptCol.Panel Label @{ Text = 'Timeout (ms):'; Location = "2,$($y + 278)"; AutoSize = $true } | Out-Null
$ptNumTimeout = Add-Ch $ptCol.Panel NumericUpDown @{ Location = "100,$($y + 274)"; Size = '80,23'; Minimum = 500; Maximum = 10000; Increment = 500; Value = [Math]::Max(500, [Math]::Min(10000, [int]$script:ChState.TimeoutMs)) }
$ptBtnRun = Add-Ch $ptCol.Panel Button @{ Text = 'Check ports'; Location = "4,$($y + 306)"; Size = '292,34'; Font = $chBold }

$ptLblSum = Add-Ch $pp Label @{ Text = 'Paste clients on the left, then click "Check ports". Closed ports turn red.'; Location = '320,12'; Size = '760,22'; Anchor = $LR; Font = $chBold; ForeColor = $script:Grey; AutoEllipsis = $true }
$ptChkClosed = Add-Ch $pp CheckBox @{ Text = 'Closed only'; Location = '1100,12'; AutoSize = $true; Anchor = [Windows.Forms.AnchorStyles]'Top, Right' }
$ptGrid = New-ChGrid $pp
$ptGrid.Height = 420
$ptLblTicket = Add-Ch $pp Label @{ Text = 'Ticket text for the security team'; Location = '320,468'; AutoSize = $true; Anchor = $BL; Font = $chBold }
$ptTxtTicket = Add-Ch $pp TextBox @{ Location = '320,488'; Size = '880,112'; Anchor = $BLR; Multiline = $true; ReadOnly = $true; ScrollBars = 'Both'; WordWrap = $false; Font = New-Object Drawing.Font('Consolas', 9); BackColor = [Drawing.Color]::FromArgb(250, 251, 252) }
$ptBtnCopy = Add-Ch $pp Button @{ Text = 'Copy ticket text'; Location = '320,610'; Size = '130,30'; Anchor = $BL; Enabled = $false }
$ptBtnExport = Add-Ch $pp Button @{ Text = 'Export report...'; Location = '454,610'; Size = '120,30'; Anchor = $BL; Enabled = $false }
$ptBtnClient = Add-Ch $pp Button @{ Text = 'Client-side checker...'; Location = '1050,610'; Size = '150,30'; Anchor = $BR }
$chTip.SetToolTip($ptBtnClient, 'Copy the small SCCM Port Checker (one file, no install) to a folder or share. Run it on a client to check the ports from the client to the SCCM servers.')
$script:PtRows = @(); $script:PtPorts = @()

function Show-PtRows {
    $ptGrid.Rows.Clear(); $ptGrid.Columns.Clear()
    $multi = @($script:PtRows | ForEach-Object From | Select-Object -Unique).Count -gt 1
    $cols = @(@('Machine', 'Machine', 130), @('IP', 'IP', 100)); if ($multi) { $cols = @(, @('From', 'From SCCM server', 120)) + $cols }
    foreach ($c in $cols) { [void]$ptGrid.Columns.Add((New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = $c[0]; HeaderText = $c[1]; Width = $c[2] })) }
    foreach ($p in $script:PtPorts) {
        $col = New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = "P_$($p.Key)"; HeaderText = $(if ($p.Kind -eq 'Wmi') { 'RPC dyn.' } elseif ($p.Kind -eq 'Icmp') { 'Ping' } else { [string]$p.Port }); Width = 66 }
        $col.DefaultCellStyle.Alignment = 'MiddleCenter'; $col.ToolTipText = "$($p.Label): $($p.Purpose)"
        [void]$ptGrid.Columns.Add($col)
    }
    [void]$ptGrid.Columns.Add((New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = 'Result'; HeaderText = 'Result'; Width = 150; AutoSizeMode = 'Fill' }))
    foreach ($r in @($script:PtRows | Sort-Object Name, From)) {
        $v = Get-PortScanVerdict $r $script:PtPorts
        if ($ptChkClosed.Checked -and $v.Level -eq 'Ok') { continue }
        $vals = @($r.Name, $(if ($r.IP) { $r.IP } else { '-' })); if ($multi) { $vals = @($r.From) + $vals }
        foreach ($p in $script:PtPorts) { $s = $r.Ports[$p.Key]; $vals += $(if (-not $s) { '-' } elseif ($s.Status -eq 'Open') { 'Open' } elseif ($s.Status -eq 'Closed') { 'Closed' } else { '?' }) }
        $vals += $v.Text
        $i = $ptGrid.Rows.Add($vals); $row = $ptGrid.Rows[$i]
        foreach ($p in $script:PtPorts) {
            $s = $r.Ports[$p.Key]; $cell = $row.Cells["P_$($p.Key)"]
            if (-not $s) { continue }
            Set-LevelStyle $cell $(switch ($s.Status) { 'Open' { 'Ok' } 'Closed' { if ($v.Level -eq 'Offline') { 'Offline' } else { 'Bad' } } default { 'Offline' } })
            $cell.ToolTipText = "$($p.Label) $($p.Name): $($s.Detail)"
        }
        Set-LevelStyle $row.Cells['Result'] $(switch ($v.Level) { 'Ok' { 'Ok' } 'Bad' { 'Bad' } default { 'Offline' } })
    }
    $bad = @($script:PtRows | Where-Object { (Get-PortScanVerdict $_ $script:PtPorts).Level -eq 'Bad' }).Count
    $off = @($script:PtRows | Where-Object { (Get-PortScanVerdict $_ $script:PtPorts).Level -in 'Offline', 'Unknown' }).Count
    $from = @($script:PtRows | ForEach-Object From | Select-Object -Unique)
    $ptLblSum.Text = "$(@($script:PtRows).Count) check(s):  $bad with closed ports,  $(@($script:PtRows).Count - $bad - $off) all open,  $off offline or not found$(if ($from.Count) { '   (from ' + ($from -join ', ') + ')' })"
    $ptLblSum.ForeColor = if ($bad) { $script:Red } elseif ($off) { $script:Amber } else { $script:Green }
    $ptTxtTicket.Text = (New-PortTicketText $script:PtRows $script:PtPorts) -replace "`r?`n", "`r`n"
    $ptBtnCopy.Enabled = $ptBtnExport.Enabled = [bool]@($script:PtRows).Count
    if ($script:PtHook) { try { & $script:PtHook } catch { } }   # the modern window redraws its port view
}

# The scan runs in one background runspace, in batches of 25 clients, so the window stays responsive
# and shows progress. From the SCCM server: one remoting session for all batches.
$script:PtSync = $null
$script:PtTimer = New-Object Windows.Forms.Timer -Property @{ Interval = 300 }
function Start-PtCheck {
    if ($script:PtSync -and -not $script:PtSync.Done) { return }
    $hosts = @(ConvertTo-HostList $ptTxtHosts.Text)
    if (-not $hosts.Count) { Set-ChStatus 'Paste or import at least one client on the left.' 'Bad'; return }
    $ports = @($script:ServerToClientPorts | Where-Object { $ptPorts.CheckedItems -contains (Get-PortItemText $_) })
    if (-not $ports.Count) { Set-ChStatus 'Tick at least one port.' 'Bad'; return }
    $servers = if ($ptRadServer.Checked) { @(ConvertTo-HostList $ptTxtServer.Text) } else { @('') }
    if ($ptRadServer.Checked -and -not $servers.Count) { Set-ChStatus 'Enter at least one SCCM server (IP or name), or choose "This computer".' 'Bad'; return }
    Save-ChState
    $script:PtPorts = $ports; $script:PtRows = @(); Show-PtRows
    $sync = [hashtable]::Synchronized(@{ Done = $false; Rows = (New-Object System.Collections.ArrayList); Count = 0; Total = $hosts.Count * $servers.Count; Error = ''; Errors = (New-Object System.Collections.ArrayList); Cancel = $false; Server = '' })
    $script:PtSync = $sync
    $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript({
        param($Core, $Hosts, $Ports, $Timeout, $Servers, $Cred, $Sync)
        try {
            . $Core
            $done = 0
            # Every client from every SCCM server; a server that cannot be reached is reported and skipped.
            foreach ($Server in $Servers) {
                if ($Sync.Cancel) { break }
                $Sync.Server = $(if ($Server) { $Server } else { $env:COMPUTERNAME })
                $session = $null
                if ($Server) {
                    $p = @{ ComputerName = $Server; ErrorAction = 'Stop' }; if ($Cred) { $p.Credential = $Cred }
                    try { $session = New-PSSession @p }
                    catch { [void]$Sync.Errors.Add("PowerShell remoting to $Server failed: $($_.Exception.Message)"); $done += $Hosts.Count; $Sync.Count = $done; continue }
                }
                try {
                    for ($i = 0; $i -lt $Hosts.Count -and -not $Sync.Cancel; $i += 25) {
                        $batch = @($Hosts[$i..([Math]::Min($i + 24, $Hosts.Count - 1))])
                        foreach ($r in @(Invoke-SccmPortScan $batch $Ports $Timeout $session)) { [void]$Sync.Rows.Add($r) }
                        $Sync.Count = $done + [Math]::Min($i + 25, $Hosts.Count)
                    }
                } catch { [void]$Sync.Errors.Add("Check from $($Sync.Server) failed: $($_.Exception.Message)") }
                finally { if ($session) { Remove-PSSession $session } }
                $done += $Hosts.Count; $Sync.Count = $done
            }
        } catch { $Sync.Error = $_.Exception.Message }
        $Sync.Done = $true
    }).AddArgument($script:ChCore).AddArgument($hosts).AddArgument($ports).AddArgument([int]$ptNumTimeout.Value).AddArgument($servers).AddArgument($script:ChCred).AddArgument($sync)
    $sync.PS = $ps; $sync.Handle = $ps.BeginInvoke(); $sync.Started = Get-Date
    $ptBtnRun.Enabled = $false
    Set-ChStatus "Checking $($hosts.Count) client(s) from $(if ($servers[0]) { $servers -join ', ' } else { $env:COMPUTERNAME })..."
    $script:PtTimer.Start()
}
$ptBtnRun.Add_Click({ Start-PtCheck })
$script:PtTimer.Add_Tick({
    $s = $script:PtSync; if (-not $s) { $script:PtTimer.Stop(); return }
    $sec = [int]((Get-Date) - $s.Started).TotalSeconds
    if (-not $s.Done) { Set-ChStatus "Checking ports from $($s.Server): $($s.Count) of $($s.Total) check(s) done ($sec s)..."; return }
    $script:PtTimer.Stop()
    try { $s.PS.EndInvoke($s.Handle) | Out-Null; $s.PS.Runspace.Close(); $s.PS.Dispose() } catch { }
    $script:PtRows = @($s.Rows.ToArray())
    Show-PtRows
    $ptBtnRun.Enabled = $true
    $errs = @($s.Errors.ToArray())
    if ($s.Error) { Set-ChStatus "Port check stopped: $($s.Error)" 'Bad' }
    elseif ($errs.Count) { Set-ChStatus "Port check done in $sec s, but: $($errs -join ' | ') (choose 'This computer', or enable WinRM on that server)" 'Bad' }
    else { Set-ChStatus "Port check done in $sec s." 'Ok' }
})
$ptChkClosed.Add_CheckedChanged({ Show-PtRows })
function Copy-PtTicket {
    $ok = $false
    for ($i = 0; $i -lt 5 -and -not $ok; $i++) { try { [Windows.Forms.Clipboard]::SetText($ptTxtTicket.Text); $ok = $true } catch { Start-Sleep -Milliseconds 150 } }
    if ($ok) { Set-ChStatus 'Ticket text copied. Paste it into the ticket for the security team.' 'Ok' }
    else { $ptTxtTicket.Focus(); $ptTxtTicket.SelectAll(); Set-ChStatus 'Another program holds the clipboard: the text is selected, press Ctrl+C.' 'Bad' }
}
$ptBtnCopy.Add_Click({ Copy-PtTicket })
function Export-PtReport {
    $d = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'HTML report (*.html)|*.html'; FileName = "SCCM-port-check-$(Get-Date -Format 'yyyyMMdd-HHmm').html"; Title = 'Save the port report (a CSV and the ticket text are saved next to it)' }
    if ($d.ShowDialog((Get-ChOwner)) -ne 'OK') { return }
    $b = Get-ChBrand
    [IO.File]::WriteAllText($d.FileName, (New-PortScanHtml $script:PtRows $script:PtPorts $b.Company $b.Color), (New-Object Text.UTF8Encoding($true)))
    ConvertTo-PortScanCsvRows $script:PtRows $script:PtPorts | Export-Csv -LiteralPath ([IO.Path]::ChangeExtension($d.FileName, '.csv')) -NoTypeInformation -Encoding UTF8
    [IO.File]::WriteAllText([IO.Path]::ChangeExtension($d.FileName, '.txt'), $ptTxtTicket.Text, (New-Object Text.UTF8Encoding($true)))
    Set-ChStatus "Saved $($d.FileName) (+ .csv and .txt)." 'Ok'
    try { Start-Process $d.FileName } catch { }
}
$ptBtnExport.Add_Click({ Export-PtReport })
function Copy-PtClientTool {
    $d = New-Object Windows.Forms.FolderBrowserDialog -Property @{ Description = 'Copy the SCCM Port Checker (client-side tool) to this folder or share. Run SccmPortChecker.cmd on the client.' }
    if ($d.ShowDialog((Get-ChOwner)) -ne 'OK') { return }
    try {
        foreach ($f in 'SccmPortChecker.ps1', 'SccmPortChecker.cmd', 'branding.json') {
            $src = Join-Path $script:ChRoot $f
            if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $d.SelectedPath -Force }
        }
        Set-ChStatus "SCCM Port Checker copied to $($d.SelectedPath). On the client, run SccmPortChecker.cmd and enter the SCCM servers." 'Ok'
        try { Start-Process explorer.exe $d.SelectedPath } catch { }
    } catch { Set-ChStatus "Copy failed: $($_.Exception.Message)" 'Bad' }
}
$ptBtnClient.Add_Click({ Copy-PtClientTool })

# Layout: the left columns keep their width; everything else follows the window.
$hp.Dock = 'Fill'; $pp.Dock = 'Fill'; $ap.Dock = 'Fill'; $chTabs.Dock = 'Fill'
$ap.AutoScroll = $true; $ap.AutoScrollMinSize = New-Object Drawing.Size(1000, 600)
$hp.AutoScroll = $true; $hp.AutoScrollMinSize = New-Object Drawing.Size(1000, 600)
$pp.AutoScroll = $true; $pp.AutoScrollMinSize = New-Object Drawing.Size(1000, 600)
$fit = { }
$chTxtHosts.Add_Leave({ Save-ChState }); $ptTxtHosts.Add_Leave({ Save-ChState })

# Shows sample results (for screenshots and tests, no network needed).
function Show-ChSample($HealthItems, $PortRows, $Ports, $AgentRaw = $null) {
    $script:ChItems.Clear(); foreach ($i in $HealthItems) { $script:ChItems.Add($i) }; Show-ChRows
    $script:PtPorts = $Ports; $script:PtRows = @($PortRows); Show-PtRows
    if ($AgentRaw) { Set-AgRaw $AgentRaw }
}

$script:ChWindowStarted = $true
if (-not $HostPage) {
    Set-Branding $chForm $(if ($PortsOnly) { 'SCCM to Agent Port Checker' } else { 'SCCM agent health' })
    $chForm.Add_FormClosing({ Save-ChState; Stop-ChPool; if ($script:PtSync) { $script:PtSync.Cancel = $true }; $script:AgTimer.Stop() })
    & $fit
    if ($env:SPT_TEST -eq 'clienthealth') { return }
    if (Get-Command Set-CptWindowIdentity -ErrorAction SilentlyContinue) { Set-CptWindowIdentity $chForm $(if ($PortsOnly) { 'SccmPorts' } else { 'Health' }) }   # tool icon in the taskbar
    [void]$chForm.ShowDialog()
} else {
    $chRootCtl.Add_HandleDestroyed({ Save-ChState; Stop-ChPool })
    & $fit
}
