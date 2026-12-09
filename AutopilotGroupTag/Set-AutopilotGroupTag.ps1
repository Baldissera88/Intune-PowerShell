<#
.SYNOPSIS
    Autopilot Group Tag - registers the device in Windows Autopilot, sets the group tag
    and waits for the deployment profile to be assigned.

.DESCRIPTION
    Shows a window where the supporter picks a group tag from a fixed list; free text is
    not allowed. The list is read only from GroupTags.txt next to the script, one group
    tag per line. A line can also be "Name = Tag" to show a site name next to the tag.
    The script then:
    - waits for network and corrects the clock against Microsoft server time
    - authenticates to Microsoft Graph with an app registration (client secret)
    - imports the hardware hash if the device is not registered in Autopilot
    - sets the group tag if it differs
    - waits until Intune assigns a deployment profile after the change
    - restarts, or with -NoRestart lets Windows setup continue to OOBE

    If there is no network, the script tries Wi-Fi profiles named WiFi*.xml next to the script
    (export with: netsh wlan export profile name="SSID" key=clear). The supporter can also
    pick a Wi-Fi network and type its password. Enterprise 802.1X Wi-Fi is not supported.

    Requires the application permission DeviceManagementServiceConfig.ReadWrite.All
    with admin consent. Run as administrator or SYSTEM, not in WinPE.

    The Re-register option deletes the Intune device, the Entra device and the Autopilot
    record for this serial number (after confirmation) and registers the device again from
    its own hardware hash. It also requires DeviceManagementManagedDevices.ReadWrite.All.
    Device.ReadWrite.All is optional and only used to delete the Entra device.

.PARAMETER NoRestart
    Do not restart at the end. Used when started from autounattend.xml (specialize pass).

.EXAMPLE
    Manual, in OOBE (Shift+F10), via Run.cmd on the USB stick:
    powershell.exe -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File .\Set-AutopilotGroupTag.ps1

.EXAMPLE
    From autounattend.xml via Start-GroupTag.ps1:
    powershell.exe -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\Windows\Setup\Scripts\GroupTag\Set-AutopilotGroupTag.ps1 -NoRestart

.NOTES
    Version:  2.7.0
    Author:   Daniel L. Baldissera
    Updated:  2026-12-09

    Release notes
    2.7.0  2026-12-09  Wi-Fi: connects with WiFi*.xml profiles from the USB stick, and a
                       Connect to Wi-Fi button lets the supporter pick a network and password.
                       Clear messages when the import fails, e.g. a device registered in
                       another tenant (808) or a hash already in this tenant (806).
    2.6.1  2026-12-08  Window and taskbar icon from icon.ico next to the script.
    2.6.0  2026-12-08  GroupTags.txt can hold only group tags, one per line. When no line has a
                       name, the list shows just the tag in one column.
    2.5.0  2026-12-07  Re-register option: deletes the Intune device, the Entra device and the
                       Autopilot record for this serial (after confirmation), then registers the
                       device again from its own hardware hash. Warns when duplicates exist.
    2.4.1  2026-12-07  Keeps waiting while Intune reports the profile as pending (Assigning),
                       even though Graph already returns the new profile.
    2.4.0  2026-12-07  Site list only from GroupTags.txt ("Name = Tag" per line, # comments).
                       Built-in list removed; a missing or empty file shows an error.
    2.3.0  2026-12-07  Site list read from GroupTags.csv next to the script (built-in list as
                       fallback). Dropdown shows site name and group tag in two columns.
    2.2.0  2026-12-07  Fixed list of sites again (no free text, no history file). The list shows
                       site name and group tag; only the group tag is sent to Intune.
    2.1.1  2026-12-02  No longer waits on devices that already have the right tag and a profile,
                       even if Intune reports a different intended profile. Logs what Graph
                       reports during the wait.
    2.1.0  2026-12-02  Shows the current group tag and profile. No change and no wait when the
                       tag is already correct. Shows old -> new when changing the tag.
                       Already enrolled devices finish without restart.
    2.0.1  2026-11-30  Group tag label no longer covers the top border of the input box.
    2.0.0  2026-11-30  New script based on Set-AutopilotGroupTag 1.8.0. Group tag is typed in
                       instead of picked from a fixed list. Tags set successfully are saved
                       to GroupTags.txt (newest first) and offered with autocomplete.
    1.8.0  2026-11-26  Retry Graph calls on throttling (429/503/504) with Retry-After.
                       Autopilot sync is optional; a refused sync no longer stops the run.
    1.7.0  2026-11-26  Clock corrected against Microsoft server time before Graph calls.
                       Waiting text shows the current profile and the tag it waits for.
    1.6.0  2026-11-26  USB install support: -NoRestart switch, network wait step,
                       started from autounattend.xml specialize pass.
    1.5.0  2026-11-26  Profile assignment detected via deploymentProfile (status is often
                       "unknown" for app-only calls). Plain-English status texts.
    1.4.0  2026-11-26  Time zone setting, branding (title, colour, banner image),
                       group tags shown in configured order.
    1.3.0  2026-11-26  Windows Forms window: dropdown, step list, progress, log,
                       errors shown in the window. English UI.
    1.2.0  2026-11-26  Wait for profile assignment before restarting.
    1.1.0  2026-11-26  Register the device by hardware hash import if it is missing.
    1.0.0  2026-11-26  Console menu, set group tag via Microsoft Graph.
#>

param(
    [switch]$NoRestart
)

$ScriptVersion = "2.7.0"

# 1. Configuration
$TenantId     = "YOUR-TENANT-ID"
$ClientId     = "YOUR-APP-CLIENT-ID"
$ClientSecret = "YOUR-APP-SECRET"

# Group tags shown in the list come only from GroupTags.txt next to the script.
# One group tag per line. "Name = Tag" also works and shows the name next to the tag.
# Lines starting with # and empty lines are ignored.
$GroupTagFile = Join-Path $PSScriptRoot "GroupTags.txt"
$GroupTags = @()
if (Test-Path $GroupTagFile) {
    $GroupTags = @(Get-Content -Path $GroupTagFile -Encoding UTF8 |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and -not $_.StartsWith("#") } |
        ForEach-Object {
            $Parts = $_ -split "=", 2
            if ($Parts.Count -eq 2) { $Name = $Parts[0].Trim(); $Tag = $Parts[1].Trim() }
            else { $Name = $Parts[0].Trim(); $Tag = $Parts[0].Trim() }
            if ($Tag) { @{ Name = $(if ($Name) { $Name } else { $Tag }); Tag = $Tag } }
        })
}
# Tag-only list: no line has a name that differs from its tag
$TagOnly = -not ($GroupTags | Where-Object { $_.Name -ne $_.Tag })

$TimeZoneId           = "Romance Standard Time"   # Copenhagen. Leave empty to keep the current time zone
# Branding
$BrandTitle      = "Autopilot Group Tag"
$BrandSubtitle   = "Register this device and assign its group tag"
$BrandColor      = "#003366"                             # Header background
$BannerPath      = Join-Path $PSScriptRoot "banner.png"  # PNG/JPG next to the script. Missing file = no banner
$BannerFullWidth = $false                                # $true = image fills the whole header (560x70), $false = logo on the right
$IconPath        = Join-Path $PSScriptRoot "icon.ico"    # Window and taskbar icon. Missing file = default icon

$NetworkTimeoutMinutes = 10
# Wi-Fi profiles next to the script, exported with: netsh wlan export profile name="SSID" key=clear folder=<folder>
$WifiProfilePattern   = "WiFi*.xml"
$WifiConnectSeconds   = 30
$ImportTimeoutMinutes = 15
$AssignTimeoutMinutes = 30
$PollSeconds          = 20
$DeleteTimeoutMinutes = 20

$ReRegisterDefault = $false   # Initial state of the Re-register checkbox
$DeleteEntraDevice = $true    # Re-register also deletes the Entra device (needs Device.ReadWrite.All)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# 2. Hide the console window (no effect in ISE)
try {
    Add-Type -Name Win -Namespace Native -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
'@
    $ConsoleHandle = [Native.Win]::GetConsoleWindow()
    if ($ConsoleHandle -ne [IntPtr]::Zero) { [void][Native.Win]::ShowWindow($ConsoleHandle, 0) }
}
catch { }

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

if ($TimeZoneId) {
    try {
        if ((Get-TimeZone).Id -ne $TimeZoneId) { Set-TimeZone -Id $TimeZoneId }
    }
    catch {
        & tzutil.exe /s $TimeZoneId 2>$null
    }
}

$SerialNumber = (Get-CimInstance -ClassName Win32_BIOS).SerialNumber.Trim()

# Already enrolled in Intune? Then a new profile only applies after an Autopilot reset or wipe
$IsEnrolled = [bool](Get-ChildItem -Path "HKLM:\SOFTWARE\Microsoft\Enrollments" -ErrorAction SilentlyContinue |
    Get-ItemProperty -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderID -eq "MS DM Server" })

# 3. Build the window
$Navy  = [System.Drawing.ColorTranslator]::FromHtml($BrandColor)
$Gray  = [System.Drawing.Color]::FromArgb(110, 110, 110)
$Green = [System.Drawing.Color]::FromArgb(16, 124, 16)
$Red   = [System.Drawing.Color]::FromArgb(196, 43, 28)
$Blue  = [System.Drawing.Color]::FromArgb(0, 103, 184)

$Form = New-Object System.Windows.Forms.Form
$Form.Text            = "$BrandTitle  v$ScriptVersion"
$Form.ClientSize      = New-Object System.Drawing.Size(560, 640)
$Form.StartPosition   = "CenterScreen"
$Form.FormBorderStyle = "FixedDialog"
$Form.MaximizeBox     = $false
$Form.MinimizeBox     = $false
$Form.TopMost         = $true
$Form.Font            = New-Object System.Drawing.Font("Segoe UI", 9)
$Form.BackColor       = [System.Drawing.Color]::White
if ($IconPath -and (Test-Path $IconPath)) {
    try {
        $Form.Icon = New-Object System.Drawing.Icon($IconPath)
        $Form.ShowIcon = $true
    }
    catch { }
}

$Header = New-Object System.Windows.Forms.Panel
$Header.Location  = New-Object System.Drawing.Point(0, 0)
$Header.Size      = New-Object System.Drawing.Size(560, 70)
$Header.BackColor = $Navy

$Title = New-Object System.Windows.Forms.Label
$Title.Text      = $BrandTitle
$Title.ForeColor = [System.Drawing.Color]::White
$Title.Font      = New-Object System.Drawing.Font("Segoe UI Semibold", 16)
$Title.Location  = New-Object System.Drawing.Point(20, 10)
$Title.AutoSize  = $true

$Subtitle = New-Object System.Windows.Forms.Label
$Subtitle.Text      = $BrandSubtitle
$Subtitle.ForeColor = [System.Drawing.Color]::FromArgb(200, 215, 235)
$Subtitle.Location  = New-Object System.Drawing.Point(22, 42)
$Subtitle.AutoSize  = $true

$Header.Controls.AddRange(@($Title, $Subtitle))

if ($BannerPath -and (Test-Path $BannerPath)) {
    try {
        $Banner = New-Object System.Windows.Forms.PictureBox
        $Banner.Image     = [System.Drawing.Image]::FromFile($BannerPath)
        $Banner.SizeMode  = "Zoom"
        $Banner.BackColor = [System.Drawing.Color]::Transparent
        if ($BannerFullWidth) {
            $Banner.Location = New-Object System.Drawing.Point(0, 0)
            $Banner.Size     = New-Object System.Drawing.Size(560, 70)
            $Header.Controls.Clear()
        }
        else {
            $Banner.Location = New-Object System.Drawing.Point(380, 10)
            $Banner.Size     = New-Object System.Drawing.Size(165, 50)
        }
        $Header.Controls.Add($Banner)
    }
    catch { }
}

$SerialCaption = New-Object System.Windows.Forms.Label
$SerialCaption.Text      = "Serial number"
$SerialCaption.ForeColor = $Gray
$SerialCaption.Location  = New-Object System.Drawing.Point(20, 85)
$SerialCaption.AutoSize  = $true

$SerialValue = New-Object System.Windows.Forms.Label
$SerialValue.Text     = $SerialNumber
$SerialValue.Font     = New-Object System.Drawing.Font("Segoe UI Semibold", 11)
$SerialValue.Location = New-Object System.Drawing.Point(20, 103)
$SerialValue.AutoSize = $true

$TagCaption = New-Object System.Windows.Forms.Label
$TagCaption.Text      = $(if ($TagOnly) { "Group tag" } else { "Site and group tag" })
$TagCaption.ForeColor = $Gray
$TagCaption.Location  = New-Object System.Drawing.Point(20, 136)
$TagCaption.AutoSize  = $true

$Combo = New-Object System.Windows.Forms.ComboBox
$Combo.DropDownStyle   = "DropDownList"
$Combo.DrawMode        = "OwnerDrawFixed"
$Combo.ItemHeight      = 26
$Combo.DropDownHeight  = 26 * 15 + 2
$Combo.Font          = New-Object System.Drawing.Font("Segoe UI", 10)
$Combo.Location      = New-Object System.Drawing.Point(20, 160)
$Combo.Size          = New-Object System.Drawing.Size(400, 28)
foreach ($Site in $GroupTags) { [void]$Combo.Items.Add($Site.Name) }

# Two columns: site name, and the group tag in grey aligned in its own column
$TagFont   = New-Object System.Drawing.Font("Segoe UI", 9)
$NameWidth = ($GroupTags | ForEach-Object { [System.Windows.Forms.TextRenderer]::MeasureText($_.Name, $Combo.Font).Width } | Measure-Object -Maximum).Maximum
$TagColumn = [int]$NameWidth + 24

$Combo.Add_DrawItem({
    param($Sender, $E)
    if ($E.Index -lt 0) { return }
    $E.DrawBackground()
    $Site     = $GroupTags[$E.Index]
    $Selected = ($E.State -band [System.Windows.Forms.DrawItemState]::Selected) -ne 0
    $NameColor = if ($Selected) { [System.Drawing.SystemColors]::HighlightText } else { [System.Drawing.Color]::Black }
    $TagColor  = if ($Selected) { [System.Drawing.SystemColors]::HighlightText } else { $Gray }
    $Flags = [System.Windows.Forms.TextFormatFlags]::VerticalCenter -bor [System.Windows.Forms.TextFormatFlags]::SingleLine -bor [System.Windows.Forms.TextFormatFlags]::EndEllipsis
    $NameRect = New-Object System.Drawing.Rectangle(($E.Bounds.X + 6), $E.Bounds.Y, ($TagColumn - 12), $E.Bounds.Height)
    $TagRect  = New-Object System.Drawing.Rectangle(($E.Bounds.X + $TagColumn), $E.Bounds.Y, ($E.Bounds.Width - $TagColumn - 4), $E.Bounds.Height)
    if ($TagOnly) {
        $FullRect = New-Object System.Drawing.Rectangle(($E.Bounds.X + 6), $E.Bounds.Y, ($E.Bounds.Width - 10), $E.Bounds.Height)
        [System.Windows.Forms.TextRenderer]::DrawText($E.Graphics, $Site.Tag, $Combo.Font, $FullRect, $NameColor, $Flags)
    }
    else {
        [System.Windows.Forms.TextRenderer]::DrawText($E.Graphics, $Site.Name, $Combo.Font, $NameRect, $NameColor, $Flags)
        [System.Windows.Forms.TextRenderer]::DrawText($E.Graphics, $Site.Tag, $TagFont, $TagRect, $TagColor, $Flags)
    }
    $E.DrawFocusRectangle()
})

$StartButton = New-Object System.Windows.Forms.Button
$StartButton.Text      = "Start"
$StartButton.Location  = New-Object System.Drawing.Point(430, 158)
$StartButton.Size      = New-Object System.Drawing.Size(110, 30)
$StartButton.Enabled   = $false
$StartButton.FlatStyle = "Flat"
$StartButton.BackColor = $Blue
$StartButton.ForeColor = [System.Drawing.Color]::White

$ReRegisterBox = New-Object System.Windows.Forms.CheckBox
$ReRegisterBox.Text     = "Re-register this device (delete its existing Autopilot record and register it again)"
$ReRegisterBox.Location = New-Object System.Drawing.Point(20, 196)
$ReRegisterBox.Size     = New-Object System.Drawing.Size(520, 24)
$ReRegisterBox.Checked  = $ReRegisterDefault

$Separator = New-Object System.Windows.Forms.Label
$Separator.BorderStyle = "Fixed3D"
$Separator.Location    = New-Object System.Drawing.Point(20, 233)
$Separator.Size        = New-Object System.Drawing.Size(520, 2)

# Step list
$IconPending = [string][char]0x25CB
$IconActive  = [string][char]0x25B6
$IconDone    = [string][char]0x2713
$IconFailed  = [string][char]0x2717

$StepTexts = @(
    "Authenticate with Entra ID"
    "Check Autopilot registration"
    "Register device in Autopilot"
    "Set group tag"
    "Wait for profile assignment"
    $(if ($IsEnrolled) { "Finish (device already enrolled, no restart)" } elseif ($NoRestart) { "Continue Windows setup" } else { "Restart device" })
)
$StepLabels = @()
for ($i = 0; $i -lt $StepTexts.Count; $i++) {
    $L = New-Object System.Windows.Forms.Label
    $L.Text      = "$IconPending  $($StepTexts[$i])"
    $L.ForeColor = $Gray
    $L.Font      = New-Object System.Drawing.Font("Segoe UI Symbol", 10)
    $L.Location  = New-Object System.Drawing.Point(24, (246 + $i * 28))
    $L.Size      = New-Object System.Drawing.Size(510, 24)
    $StepLabels += $L
}

$Progress = New-Object System.Windows.Forms.ProgressBar
$Progress.Location = New-Object System.Drawing.Point(20, 425)
$Progress.Size     = New-Object System.Drawing.Size(520, 10)
$Progress.Style    = "Continuous"

$StatusLabel = New-Object System.Windows.Forms.Label
$StatusLabel.Text     = "Select a group tag and click Start."
$StatusLabel.Font     = New-Object System.Drawing.Font("Segoe UI Semibold", 11)
$StatusLabel.Location = New-Object System.Drawing.Point(20, 448)
$StatusLabel.Size     = New-Object System.Drawing.Size(520, 26)

$DetailLabel = New-Object System.Windows.Forms.Label
$DetailLabel.ForeColor = $Gray
$DetailLabel.Location  = New-Object System.Drawing.Point(20, 476)
$DetailLabel.Size      = New-Object System.Drawing.Size(520, 44)

$LogBox = New-Object System.Windows.Forms.TextBox
$LogBox.Multiline  = $true
$LogBox.ReadOnly   = $true
$LogBox.ScrollBars = "Vertical"
$LogBox.Font       = New-Object System.Drawing.Font("Consolas", 8.5)
$LogBox.Location   = New-Object System.Drawing.Point(20, 522)
$LogBox.Size       = New-Object System.Drawing.Size(520, 80)

$CloseButton = New-Object System.Windows.Forms.Button
$CloseButton.Text         = "Close"
$CloseButton.Location     = New-Object System.Drawing.Point(430, 608)
$CloseButton.Size         = New-Object System.Drawing.Size(110, 28)
$CloseButton.Visible      = $false
$CloseButton.DialogResult = [System.Windows.Forms.DialogResult]::Cancel

$Form.Controls.AddRange(@($Header, $SerialCaption, $SerialValue, $TagCaption, $Combo, $ReRegisterBox, $StartButton, $Separator))
$Combo.BringToFront()
$Form.Controls.AddRange($StepLabels)
$WifiButton = New-Object System.Windows.Forms.Button
$WifiButton.Text      = "Connect to Wi-Fi"
$WifiButton.Location  = New-Object System.Drawing.Point(20, 608)
$WifiButton.Size      = New-Object System.Drawing.Size(150, 28)
$WifiButton.Visible   = $false
$WifiButton.FlatStyle = "Flat"
$WifiButton.BackColor = $Blue
$WifiButton.ForeColor = [System.Drawing.Color]::White

$Form.Controls.AddRange(@($Progress, $StatusLabel, $DetailLabel, $LogBox, $CloseButton, $WifiButton))
$Form.CancelButton = $CloseButton

$Script:Started = $false
$Combo.Add_SelectedIndexChanged({ $StartButton.Enabled = ($Combo.SelectedIndex -ge 0) })
$Form.AcceptButton = $StartButton
$StartButton.Add_Click({ $Script:Started = $true })
$Script:WifiRequested = $false
$WifiButton.Add_Click({
    $Ssid = Show-WifiDialog
    if ($Ssid) {
        Add-Log "Connecting to Wi-Fi: $Ssid"
        $Script:WifiRequested = $true
    }
})

# 4. UI helper functions
function Update-Ui { [System.Windows.Forms.Application]::DoEvents() }

function Add-Log {
    param([string]$Text)
    $LogBox.AppendText("$(Get-Date -Format HH:mm:ss)  $Text`r`n")
}

function Set-Status {
    param([string]$Text, [string]$Detail = "", [switch]$IsError, [switch]$IsSuccess)
    $StatusLabel.Text      = $Text
    $DetailLabel.Text      = $Detail
    $StatusLabel.ForeColor = if ($IsError) { $Red } elseif ($IsSuccess) { $Green } else { [System.Drawing.Color]::Black }
    Add-Log $(if ($Detail) { "$Text $Detail" } else { $Text })
    Update-Ui
}

function Set-Step {
    param([int]$Index, [string]$State, [string]$Text = "")
    if ($Text) { $StepTexts[$Index] = $Text }
    $L = $StepLabels[$Index]
    switch ($State) {
        "pending" { $L.Text = "$IconPending  $($StepTexts[$Index])"; $L.ForeColor = $Gray }
        "active"  { $L.Text = "$IconActive  $($StepTexts[$Index])";  $L.ForeColor = $Blue }
        "done"    { $L.Text = "$IconDone  $($StepTexts[$Index])";    $L.ForeColor = $Green }
        "failed"  { $L.Text = "$IconFailed  $($StepTexts[$Index])";  $L.ForeColor = $Red }
    }
    $Script:CurrentStep = $Index
    Update-Ui
}

function Wait-Seconds {
    param([int]$Seconds)
    $End = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $End) {
        Update-Ui
        Start-Sleep -Milliseconds 100
    }
}

function Stop-WithError {
    param([string]$Text)
    if ($WifiButton) { $WifiButton.Visible = $false }
    if ($null -ne $Script:CurrentStep) { Set-Step -Index $Script:CurrentStep -State "failed" }
    $Progress.Style = "Continuous"
    $Progress.Value = 0
    Set-Status -Text "Something went wrong" -Detail $Text -IsError
    $CloseButton.Visible = $true
    while ($Form.Visible) { Update-Ui; Start-Sleep -Milliseconds 100 }
    exit 1
}

function Get-FriendlyStatus {
    param([string]$Status)
    switch ($Status) {
        "unknown"                  { "Waiting for Intune to process the device" }
        "pending"                  { "Assignment in progress" }
        "notAssigned"              { "No profile targets this device yet" }
        "assignedInSync"           { "Profile assigned" }
        "assignedOutOfSync"        { "Profile assigned, syncing" }
        "assignedUnkownSyncState"  { "Profile assigned, sync state unknown" }
        "assignedUnknownSyncState" { "Profile assigned, sync state unknown" }
        "failed"                   { "Assignment failed" }
        "complete"                 { "Import complete" }
        "partial"                  { "Import partially complete" }
        "error"                    { "Import failed" }
        default                    { if ($Status) { $Status } else { "Waiting for Intune to process the device" } }
    }
}

function Invoke-Graph {
    param(
        [string]$Uri,
        [hashtable]$Headers,
        [string]$Method = "GET",
        [string]$Body
    )
    $MaxAttempts = 6
    for ($Attempt = 1; $Attempt -le $MaxAttempts; $Attempt++) {
        try {
            if ($Body) { return Invoke-RestMethod -Uri $Uri -Headers $Headers -Method $Method -Body $Body }
            return Invoke-RestMethod -Uri $Uri -Headers $Headers -Method $Method
        }
        catch {
            $Code = $null
            if ($_.Exception.Response) { $Code = [int]$_.Exception.Response.StatusCode }
            if ($Code -notin @(429, 503, 504) -or $Attempt -eq $MaxAttempts) { throw }
            $Wait = 10 * $Attempt
            $RetryAfter = $_.Exception.Response.Headers["Retry-After"]
            if ($RetryAfter -and [int]::TryParse($RetryAfter, [ref]$null)) { $Wait = [int]$RetryAfter }
            Add-Log "Microsoft Graph is busy ($Code). Retrying in $Wait seconds..."
            Wait-Seconds $Wait
        }
    }
}

function Start-AutopilotSync {
    # Optional. Intune allows one sync about every 10 minutes, so a refusal is not an error
    try {
        Invoke-RestMethod -Uri "$Graph/windowsAutopilotSettings/sync" -Headers $Headers -Method POST | Out-Null
        Add-Log "Autopilot sync started"
    }
    catch {
        Add-Log "Autopilot sync skipped (Intune allows one sync every 10 minutes). Continuing."
    }
}

function Find-AutopilotDevice {
    param([string]$Serial)
    $Uri = "$DeviceBase`?`$filter=contains(serialNumber,'$Serial')"
    (Invoke-Graph -Uri $Uri -Headers $Headers -Method GET).value | Select-Object -First 1
}

function Find-AutopilotDevices {
    param([string]$Serial)
    $Uri = "$DeviceBase`?`$filter=contains(serialNumber,'$Serial')"
    # contains() can also match longer serial numbers, so keep exact matches only
    @((Invoke-Graph -Uri $Uri -Headers $Headers -Method GET).value | Where-Object { $_.serialNumber -eq $Serial })
}

function Test-RealId {
    param([string]$Id)
    [bool]$Id -and $Id -ne "00000000-0000-0000-0000-000000000000"
}

function Test-Online {
    $Tcp = $null
    try {
        $Tcp  = New-Object System.Net.Sockets.TcpClient
        $Task = $Tcp.ConnectAsync("login.microsoftonline.com", 443)
        return ($Task.Wait(3000) -and $Tcp.Connected)
    }
    catch { return $false }
    finally {
        if ($Tcp) { $Tcp.Dispose() }
    }
}

function Start-WlanService {
    $Service = Get-Service -Name WlanSvc -ErrorAction SilentlyContinue
    if (-not $Service) { return $false }
    if ($Service.Status -ne "Running") {
        try {
            Start-Service -Name WlanSvc
            $Service.WaitForStatus("Running", [TimeSpan]::FromSeconds(10))
        }
        catch {
            Add-Log "Could not start the WLAN service: $($_.Exception.Message)"
        }
    }
    $Service.Refresh()
    return ($Service.Status -eq "Running")
}

function Connect-WifiProfiles {
    $Added = $false
    $Files = @(Get-ChildItem -Path $PSScriptRoot -Filter $WifiProfilePattern -File -ErrorAction SilentlyContinue)
    foreach ($File in $Files) {
        try {
            $Name = ([xml](Get-Content -Raw -Path $File.FullName)).WLANProfile.name
            if (-not $Name) { throw "No profile name in the file." }
            $Result = & netsh.exe wlan add profile filename="$($File.FullName)" user=all 2>&1
            if ($LASTEXITCODE -ne 0) { throw ($Result | Out-String).Trim() }
            Add-Log "Wi-Fi profile added: $Name"
            $Added = $true
            $Result = & netsh.exe wlan connect name="$Name" 2>&1
            if ($LASTEXITCODE -ne 0) { Add-Log "Could not connect to $Name`: $(($Result | Out-String).Trim())" }
            else { Add-Log "Connecting to Wi-Fi: $Name" }
        }
        catch {
            Add-Log "Wi-Fi profile $($File.Name) failed: $($_.Exception.Message)"
        }
    }
    return $Added
}

function Get-WifiNetworks {
    $Networks = @()
    $Current  = $null
    foreach ($Line in (& netsh.exe wlan show networks mode=bssid 2>$null)) {
        $SsidMatch = [regex]::Match([string]$Line, '^SSID \d+ : (.*)$')
        if ($SsidMatch.Success) {
            $Current = [pscustomobject]@{ Ssid = $SsidMatch.Groups[1].Value.Trim(); Auth = "" }
            $Networks += $Current
            continue
        }
        $AuthMatch = [regex]::Match([string]$Line, '^\s+Authentication\s+: (.*)$')
        if ($AuthMatch.Success -and $Current -and -not $Current.Auth) {
            $Current.Auth = $AuthMatch.Groups[1].Value.Trim()
        }
    }
    $Seen = @{}
    foreach ($Network in $Networks) {
        if ($Network.Ssid -and -not $Seen.ContainsKey($Network.Ssid)) {
            $Seen[$Network.Ssid] = $true
            $Network
        }
    }
}

function New-WifiProfileXml {
    param([string]$Ssid, [string]$Auth, [string]$Key)
    if ($Auth -match "Enterprise|802\.1X") {
        throw "Enterprise Wi-Fi (802.1X) is not supported here. Use a network cable."
    }
    if ($Auth -match "WPA3") { $Authentication = "WPA3SAE"; $Encryption = "AES" }
    elseif ($Auth -match "WPA") { $Authentication = "WPA2PSK"; $Encryption = "AES" }
    elseif ($Auth -match "Open") { $Authentication = "open"; $Encryption = "none" }
    else { throw "Wi-Fi security type '$Auth' is not supported here. Use a network cable." }
    $SsidXml = [System.Security.SecurityElement]::Escape($Ssid)
    $SharedKey = ""
    if ($Authentication -ne "open") {
        $KeyXml = [System.Security.SecurityElement]::Escape($Key)
        $SharedKey = "<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>$KeyXml</keyMaterial></sharedKey>"
    }
    return @"
<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>$SsidXml</name>
  <SSIDConfig><SSID><name>$SsidXml</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>auto</connectionMode>
  <MSM><security>
    <authEncryption><authentication>$Authentication</authentication><encryption>$Encryption</encryption><useOneX>false</useOneX></authEncryption>
    $SharedKey
  </security></MSM>
</WLANProfile>
"@
}

function Show-WifiDialog {
    $Dialog = New-Object System.Windows.Forms.Form
    $Dialog.Text            = "Connect to Wi-Fi"
    $Dialog.Owner           = $Form
    $Dialog.TopMost         = $true
    $Dialog.FormBorderStyle = "FixedDialog"
    $Dialog.StartPosition   = "CenterParent"
    $Dialog.ClientSize      = New-Object System.Drawing.Size(380, 220)
    $Dialog.MaximizeBox     = $false
    $Dialog.MinimizeBox     = $false
    $Dialog.ShowInTaskbar   = $false
    $Dialog.Font            = New-Object System.Drawing.Font("Segoe UI", 9)
    $Dialog.Tag             = $null

    $NetworkLabel = New-Object System.Windows.Forms.Label
    $NetworkLabel.Text     = "Network"
    $NetworkLabel.Location = New-Object System.Drawing.Point(15, 14)
    $NetworkLabel.AutoSize = $true

    $NetworkBox = New-Object System.Windows.Forms.ComboBox
    $NetworkBox.DropDownStyle = "DropDownList"
    $NetworkBox.Location      = New-Object System.Drawing.Point(15, 34)
    $NetworkBox.Size          = New-Object System.Drawing.Size(270, 24)

    $RefreshButton = New-Object System.Windows.Forms.Button
    $RefreshButton.Text     = "Refresh"
    $RefreshButton.Location = New-Object System.Drawing.Point(295, 33)
    $RefreshButton.Size     = New-Object System.Drawing.Size(70, 26)

    $PasswordLabel = New-Object System.Windows.Forms.Label
    $PasswordLabel.Text     = "Password"
    $PasswordLabel.Location = New-Object System.Drawing.Point(15, 72)
    $PasswordLabel.AutoSize = $true

    $PasswordBox = New-Object System.Windows.Forms.TextBox
    $PasswordBox.UseSystemPasswordChar = $true
    $PasswordBox.Location = New-Object System.Drawing.Point(15, 92)
    $PasswordBox.Size     = New-Object System.Drawing.Size(350, 24)

    $ErrorLabel = New-Object System.Windows.Forms.Label
    $ErrorLabel.ForeColor = $Red
    $ErrorLabel.Location  = New-Object System.Drawing.Point(15, 126)
    $ErrorLabel.Size      = New-Object System.Drawing.Size(350, 36)

    $ConnectButton = New-Object System.Windows.Forms.Button
    $ConnectButton.Text     = "Connect"
    $ConnectButton.Location = New-Object System.Drawing.Point(195, 180)
    $ConnectButton.Size     = New-Object System.Drawing.Size(80, 28)

    $CancelDialogButton = New-Object System.Windows.Forms.Button
    $CancelDialogButton.Text         = "Cancel"
    $CancelDialogButton.Location     = New-Object System.Drawing.Point(285, 180)
    $CancelDialogButton.Size         = New-Object System.Drawing.Size(80, 28)
    $CancelDialogButton.DialogResult = [System.Windows.Forms.DialogResult]::Cancel

    $Dialog.Controls.AddRange(@($NetworkLabel, $NetworkBox, $RefreshButton, $PasswordLabel, $PasswordBox, $ErrorLabel, $ConnectButton, $CancelDialogButton))
    $Dialog.AcceptButton = $ConnectButton
    $Dialog.CancelButton = $CancelDialogButton

    $FillList = {
        $Found = @(Get-WifiNetworks)
        $NetworkBox.Tag = $Found
        $NetworkBox.Items.Clear()
        foreach ($Network in $Found) {
            $AuthText = if ($Network.Auth) { $Network.Auth } else { "Unknown" }
            [void]$NetworkBox.Items.Add("$($Network.Ssid)  ($AuthText)")
        }
        if ($Found.Count -gt 0) {
            $NetworkBox.SelectedIndex = 0
            $ErrorLabel.Text = ""
        }
        else {
            $ErrorLabel.Text = "No Wi-Fi networks found. Check that the device has a Wi-Fi adapter and driver."
        }
    }

    $NetworkBox.Add_SelectedIndexChanged({
        $Index = $NetworkBox.SelectedIndex
        $IsOpen = ($Index -ge 0 -and $NetworkBox.Tag[$Index].Auth -match "Open")
        $PasswordBox.Visible  = -not $IsOpen
        $PasswordBox.Enabled  = -not $IsOpen
        $PasswordLabel.Visible = -not $IsOpen
    })

    $RefreshButton.Add_Click({
        $RefreshButton.Enabled = $false
        $ErrorLabel.Text = "Scanning..."
        Update-Ui
        [void](& netsh.exe wlan show networks 2>$null)
        Wait-Seconds 3
        & $FillList
        $RefreshButton.Enabled = $true
    })

    $ConnectButton.Add_Click({
        $Index = $NetworkBox.SelectedIndex
        if ($Index -lt 0) { $ErrorLabel.Text = "Select a network."; return }
        $Network = $NetworkBox.Tag[$Index]
        $IsOpen  = ($Network.Auth -match "Open")
        $Length  = $PasswordBox.Text.Length
        if (-not $IsOpen -and ($Length -lt 8 -or $Length -gt 63)) {
            $ErrorLabel.Text = "The password must be 8 to 63 characters."
            return
        }
        $ProfilePath = Join-Path $env:TEMP ([System.IO.Path]::GetRandomFileName() + ".xml")
        try {
            $Xml = New-WifiProfileXml -Ssid $Network.Ssid -Auth $Network.Auth -Key $PasswordBox.Text
            [System.IO.File]::WriteAllText($ProfilePath, $Xml, (New-Object System.Text.UTF8Encoding($false)))
            $Result = & netsh.exe wlan add profile filename="$ProfilePath" user=all 2>&1
            if ($LASTEXITCODE -ne 0) { throw "Could not add the Wi-Fi profile. $(($Result | Out-String).Trim())" }
        }
        catch {
            $ErrorLabel.Text = $_.Exception.Message
            return
        }
        finally {
            Remove-Item -Path $ProfilePath -Force -ErrorAction SilentlyContinue
            $Xml = $null
        }
        [void](& netsh.exe wlan connect name="$($Network.Ssid)" 2>&1)
        $Dialog.Tag = $Network.Ssid
        $Dialog.DialogResult = [System.Windows.Forms.DialogResult]::OK
        $Dialog.Close()
    })

    try {
        $Dialog.Add_Shown({ & $FillList })
        [void]$Dialog.ShowDialog($Form)
        return $Dialog.Tag
    }
    finally {
        $Dialog.Dispose()
    }
}

# 5. Show the window and wait for Start
$Script:CurrentStep = $null
$Form.Show()
if ($GroupTags.Count -eq 0) {
    $Combo.Enabled = $false
    Stop-WithError "No group tags found. Add them to GroupTags.txt next to the script, one group tag per line."
}
Add-Log "Version $ScriptVersion"
Add-Log "Serial number: $SerialNumber"
while (-not $Script:Started) {
    if (-not $Form.Visible) { exit 0 }
    Update-Ui
    Start-Sleep -Milliseconds 100
}

$SelectedSite = $GroupTags[$Combo.SelectedIndex]
$SelectedTag  = $SelectedSite.Tag
$ReRegister = $ReRegisterBox.Checked
$Combo.Enabled         = $false
$ReRegisterBox.Enabled = $false
$StartButton.Enabled   = $false
$Progress.Style        = "Marquee"
Add-Log $(if ($TagOnly) { "Selected group tag: $SelectedTag" } else { "Selected: $($SelectedSite.Name), group tag: $SelectedTag" })
if ($ReRegister) { Add-Log "Re-register is selected" }

try {
    # 6. Authenticate
    Set-Step 0 "active"

    # Wait for network (specialize pass starts before networking is always ready)
    $NetDeadline = (Get-Date).AddMinutes($NetworkTimeoutMinutes)
    $Online = Test-Online
    $WlanPresent = [bool](Get-Service -Name WlanSvc -ErrorAction SilentlyContinue)
    if (-not $Online) {
        [void](Start-WlanService)
        if (Get-ChildItem -Path $PSScriptRoot -Filter $WifiProfilePattern -File -ErrorAction SilentlyContinue) {
            Set-Status "Connecting to Wi-Fi..." "Using the Wi-Fi profile from the USB stick."
            if (Connect-WifiProfiles) {
                $WifiDeadline = (Get-Date).AddSeconds($WifiConnectSeconds)
                do {
                    Wait-Seconds 2
                    $Online = Test-Online
                } while (-not $Online -and (Get-Date) -lt $WifiDeadline)
            }
        }
    }
    while (-not $Online -and (Get-Date) -lt $NetDeadline) {
        if ($WlanPresent) {
            $WifiButton.Visible = $true
            Set-Status "Waiting for network..." "Connect a network cable, or click Connect to Wi-Fi."
        }
        else {
            Set-Status "Waiting for network..." "Connect a network cable. Wi-Fi is not available at this stage."
        }
        Wait-Seconds 5
        if ($Script:WifiRequested) {
            # A network was just picked: give it time to connect
            $Script:WifiRequested = $false
            $WifiDeadline = (Get-Date).AddSeconds($WifiConnectSeconds)
            do {
                Wait-Seconds 2
                $Online = Test-Online
            } while (-not $Online -and (Get-Date) -lt $WifiDeadline)
        }
        else {
            $Online = Test-Online
        }
    }
    $WifiButton.Visible = $false
    if (-not $Online) {
        Stop-WithError "No network connection after $NetworkTimeoutMinutes minutes. Connect a network cable or Wi-Fi, then in OOBE press Shift+F10 and run Run.cmd from the GroupTag folder on the USB stick."
    }
    Add-Log "Network is available"

    # Correct the clock against Microsoft server time (a wrong clock breaks the assignment check)
    try {
        Set-Status "Checking the device clock..."
        $TimeResp   = Invoke-WebRequest -UseBasicParsing -Uri "https://login.microsoftonline.com/$TenantId/v2.0/.well-known/openid-configuration"
        $ServerUtc  = ([datetime]::Parse($TimeResp.Headers["Date"])).ToUniversalTime()
        $ClockDrift = $ServerUtc - (Get-Date).ToUniversalTime()
        if ([math]::Abs($ClockDrift.TotalMinutes) -gt 2) {
            Set-Date -Date ((Get-Date) + $ClockDrift) | Out-Null
            Add-Log "Clock corrected by $([int]$ClockDrift.TotalMinutes) minutes"
        }
    }
    catch {
        Add-Log "Could not check the clock: $($_.Exception.Message)"
    }

    Set-Status "Connecting to Microsoft Entra ID..."
    $TokenBody = @{
        grant_type    = "client_credentials"
        scope         = "https://graph.microsoft.com/.default"
        client_id     = $ClientId
        client_secret = $ClientSecret
    }
    $TokenUri      = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"
    $TokenResponse = Invoke-RestMethod -Uri $TokenUri -Method POST -Body $TokenBody -ContentType "application/x-www-form-urlencoded"

    $Headers = @{
        Authorization  = "Bearer $($TokenResponse.access_token)"
        "Content-Type" = "application/json"
    }
    $Graph      = "https://graph.microsoft.com/beta/deviceManagement"
    $DeviceBase = "$Graph/windowsAutopilotDeviceIdentities"
    $ImportBase = "$Graph/importedWindowsAutopilotDeviceIdentities"
    Set-Step 0 "done"

    # 7. Check registration
    Set-Step 1 "active"
    Set-Status "Checking if the device is registered in Autopilot..."
    $Device = Find-AutopilotDevice -Serial $SerialNumber
    $AllRecords = @(Find-AutopilotDevices -Serial $SerialNumber)
    $HasDuplicates = $false
    $ReRegistered  = $false
    if ($AllRecords.Count -gt 1) {
        $HasDuplicates = $true
        Add-Log "Warning: $($AllRecords.Count) Autopilot records exist for this serial number:"
        foreach ($Record in $AllRecords) {
            $RecTag   = if ($Record.groupTag) { $Record.groupTag } else { "none" }
            $RecState = if ($Record.enrollmentState) { $Record.enrollmentState } else { "unknown" }
            Add-Log "  id $($Record.id), group tag $RecTag, enrollment state $RecState"
        }
    }
    $ChangeTime = $null
    $OldTag     = $null
    if ($Device) {
        $OldTag = $Device.groupTag
        $OldTagText = if ($OldTag) { $OldTag } else { "none" }
        Add-Log "Device is registered in Autopilot. Current group tag: $OldTagText"
        Set-Step 1 "done" "Check Autopilot registration (current tag: $OldTagText)"
    }
    else {
        Set-Step 1 "done" "Check Autopilot registration (not registered)"
    }
    if ($HasDuplicates -and -not $ReRegister) {
        Set-Status "Duplicate Autopilot records found" "$($AllRecords.Count) records exist for this serial number. Tick Re-register to clean them up."
    }

    # 7a. Re-register: delete the old records first
    if ($ReRegister -and $AllRecords.Count -eq 0) {
        Add-Log "Re-register skipped: no existing Autopilot record for this serial number."
    }
    elseif ($ReRegister) {
        # Make sure the hash can be read before anything is deleted
        $HashCheck = Get-CimInstance -Namespace "root/cimv2/mdm/dmmap" -ClassName MDM_DevDetail_Ext01 |
            Where-Object { $_.InstanceID -eq "Ext" -and $_.DeviceHardwareData } |
            Select-Object -First 1
        if (-not $HashCheck.DeviceHardwareData) {
            Stop-WithError "Could not read the hardware hash, so nothing was deleted. Run as administrator in OOBE (Shift+F10), not in WinPE."
        }

        $RecordLines = foreach ($Record in $AllRecords) {
            $RecTag   = if ($Record.groupTag) { $Record.groupTag } else { "none" }
            $RecState = if ($Record.enrollmentState) { $Record.enrollmentState } else { "unknown" }
            $RecMdId  = if (Test-RealId $Record.managedDeviceId) { $Record.managedDeviceId } else { "none" }
            "Serial number: $($Record.serialNumber)`n  Group tag: $RecTag`n  Enrollment state: $RecState`n  Intune device id: $RecMdId"
        }
        $Prompt = "These Autopilot records exist for this device:`n`n" + ($RecordLines -join "`n`n") +
            "`n`nThe Intune device and the Autopilot record will be deleted, and the device will be registered again from its own hardware hash." +
            "`n`nA device that is already enrolled must be reset or reinstalled afterwards.`n`nContinue?"
        $Answer = [System.Windows.Forms.MessageBox]::Show($Form, $Prompt, "Re-register device",
            [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Warning)

        if ($Answer -ne [System.Windows.Forms.DialogResult]::Yes) {
            Add-Log "Re-register cancelled. Continuing without deleting anything."
        }
        else {
            Set-Step 2 "active" "Register device in Autopilot (re-registering)"

            foreach ($Record in $AllRecords) {
                if (Test-RealId $Record.managedDeviceId) {
                    Set-Status "Deleting the Intune device..." "Intune device id: $($Record.managedDeviceId)"
                    try {
                        Invoke-Graph -Uri "https://graph.microsoft.com/beta/deviceManagement/managedDevices/$($Record.managedDeviceId)" -Headers $Headers -Method DELETE | Out-Null
                        Add-Log "Intune device deleted: $($Record.managedDeviceId)"
                    }
                    catch {
                        $HttpCode = $null
                        if ($_.Exception.Response) { $HttpCode = [int]$_.Exception.Response.StatusCode }
                        if ($HttpCode -eq 404) { Add-Log "Intune device was already deleted: $($Record.managedDeviceId)" }
                        elseif ($HttpCode -eq 403) {
                            Stop-WithError "Not allowed to delete the Intune device. The app registration needs the application permission DeviceManagementManagedDevices.ReadWrite.All with admin consent."
                        }
                        else { throw }
                    }
                }

                if ($DeleteEntraDevice -and (Test-RealId $Record.azureActiveDirectoryDeviceId)) {
                    # Best effort: a failure here never stops the re-registration
                    try {
                        $EntraUri   = "https://graph.microsoft.com/v1.0/devices?`$filter=deviceId eq '$($Record.azureActiveDirectoryDeviceId)'"
                        $EntraFound = @((Invoke-Graph -Uri $EntraUri -Headers $Headers -Method GET).value)
                        if ($EntraFound.Count -eq 0) { Add-Log "No Entra device found for $($Record.azureActiveDirectoryDeviceId)" }
                        foreach ($EntraDevice in $EntraFound) {
                            Set-Status "Deleting the Entra device..." "Object id: $($EntraDevice.id)"
                            Invoke-Graph -Uri "https://graph.microsoft.com/v1.0/devices/$($EntraDevice.id)" -Headers $Headers -Method DELETE | Out-Null
                            Add-Log "Entra device deleted: $($EntraDevice.id)"
                        }
                    }
                    catch {
                        $HttpCode = $null
                        if ($_.Exception.Response) { $HttpCode = [int]$_.Exception.Response.StatusCode }
                        if ($HttpCode -eq 403) { Add-Log "Skipped deleting the Entra device (needs Device.ReadWrite.All)" }
                        elseif ($HttpCode -eq 404) { Add-Log "Entra device was already deleted." }
                        else { Add-Log "Could not delete the Entra device: $($_.Exception.Message)" }
                    }
                }
            }

            # Autopilot often refuses while the Intune device is still associated, so retry
            foreach ($Record in $AllRecords) {
                $DeleteStart    = Get-Date
                $DeleteDeadline = $DeleteStart.AddMinutes($DeleteTimeoutMinutes)
                $Deleted        = $false
                $DeleteError    = ""
                Set-Status "Removing the old Autopilot record..." "Record id: $($Record.id)"
                do {
                    try {
                        Invoke-Graph -Uri "$DeviceBase/$($Record.id)" -Headers $Headers -Method DELETE | Out-Null
                        $Deleted = $true
                        Add-Log "Autopilot record deleted: $($Record.id)"
                    }
                    catch {
                        $HttpCode = $null
                        if ($_.Exception.Response) { $HttpCode = [int]$_.Exception.Response.StatusCode }
                        $DeleteError = $_.Exception.Message
                        if ($HttpCode -eq 404) {
                            $Deleted = $true
                            Add-Log "Autopilot record was already deleted: $($Record.id)"
                        }
                        elseif ($HttpCode -eq 403) {
                            Stop-WithError "Not allowed to delete the Autopilot record. The app registration needs the application permission DeviceManagementServiceConfig.ReadWrite.All with admin consent."
                        }
                    }
                    if (-not $Deleted) {
                        $Elapsed = [int]((Get-Date) - $DeleteStart).TotalMinutes
                        Set-Status "Removing the old Autopilot record..." "Autopilot has not accepted the delete yet. Retrying in 30 seconds ($Elapsed of $DeleteTimeoutMinutes min)"
                        Wait-Seconds 30
                    }
                } while (-not $Deleted -and (Get-Date) -lt $DeleteDeadline)

                if (-not $Deleted) {
                    Stop-WithError "The Autopilot record could not be deleted within $DeleteTimeoutMinutes minutes. Last error: $DeleteError"
                }
            }

            $GoneStart    = Get-Date
            $GoneDeadline = $GoneStart.AddMinutes($DeleteTimeoutMinutes)
            do {
                $Remaining = @(Find-AutopilotDevices -Serial $SerialNumber)
                if ($Remaining.Count -eq 0) { break }
                $Elapsed = [int]((Get-Date) - $GoneStart).TotalMinutes
                Set-Status "Waiting for Autopilot to remove the old record..." "($Elapsed of $DeleteTimeoutMinutes min)"
                Wait-Seconds $PollSeconds
            } while ((Get-Date) -lt $GoneDeadline)
            if ($Remaining.Count -gt 0) {
                Stop-WithError "The old Autopilot record is still listed after $DeleteTimeoutMinutes minutes. Check the Autopilot device list in Intune."
            }

            $Device       = $null
            $ReRegistered = $true
            Add-Log "Old Autopilot records removed. The device will be registered again."
        }
    }

    # 8. Register if missing
    if (-not $Device) {
        Set-Step 2 "active"
        Set-Status "Registering device in Autopilot..." "This can take several minutes."

        $DevDetail = Get-CimInstance -Namespace "root/cimv2/mdm/dmmap" -ClassName MDM_DevDetail_Ext01 |
            Where-Object { $_.InstanceID -eq "Ext" -and $_.DeviceHardwareData } |
            Select-Object -First 1
        $Hash = $DevDetail.DeviceHardwareData
        if (-not $Hash) {
            Stop-WithError "Could not read the hardware hash. Run as administrator in OOBE (Shift+F10), not in WinPE."
        }

        $ImportBody = @{
            "@odata.type"      = "#microsoft.graph.importedWindowsAutopilotDeviceIdentity"
            groupTag           = $SelectedTag
            serialNumber       = $SerialNumber
            hardwareIdentifier = $Hash
            state              = @{
                "@odata.type"        = "microsoft.graph.importedWindowsAutopilotDeviceIdentityState"
                deviceImportStatus   = "pending"
                deviceRegistrationId = ""
                deviceErrorCode      = 0
                deviceErrorName      = ""
            }
        } | ConvertTo-Json -Depth 5

        $ChangeTime = (Get-Date).ToUniversalTime()
        $Import     = Invoke-Graph -Uri $ImportBase -Headers $Headers -Method POST -Body $ImportBody
        $Deadline   = (Get-Date).AddMinutes($ImportTimeoutMinutes)

        do {
            Wait-Seconds $PollSeconds
            $Status = Invoke-Graph -Uri "$ImportBase/$($Import.id)" -Headers $Headers -Method GET
            $State  = $Status.state.deviceImportStatus
            $ImportDetail = if ($State -in @("unknown", "pending", $null, "")) { "Uploading hardware hash to Autopilot" } else { Get-FriendlyStatus $State }
            Set-Status "Registering device in Autopilot..." $ImportDetail
        } while ($State -in @("pending", "unknown") -and (Get-Date) -lt $Deadline)

        if ($State -ne "complete") {
            $ErrName = [string]$Status.state.deviceErrorName
            $ErrCode = [string]$Status.state.deviceErrorCode
            Add-Log "Import result: status=$State; error=$ErrName ($ErrCode)"
            if ($ErrCode -eq "808" -or $ErrName -like "*OtherTenant*") {
                Stop-WithError "This device is registered in Autopilot in another organization's tenant. The previous owner or the reseller must deregister it there before it can be added here. (808)"
            }
            elseif ($ErrCode -eq "806" -or $ErrName -like "*AlreadyAssigned*") {
                Stop-WithError "Autopilot already has this hardware hash in this tenant, under another serial number. Remove that record in Intune, then run again. (806)"
            }
            elseif ($State -in @("pending", "unknown")) {
                Stop-WithError "Autopilot did not finish the import within $ImportTimeoutMinutes minutes. Check the Autopilot device list in Intune, then run again."
            }
            else {
                Stop-WithError "Autopilot refused the import: $ErrName ($ErrCode)."
            }
        }

        Start-AutopilotSync

        do {
            Wait-Seconds $PollSeconds
            $Device = Find-AutopilotDevice -Serial $SerialNumber
            Set-Status "Registering device in Autopilot..." "Waiting for the device to appear in the Autopilot list."
        } while (-not $Device -and (Get-Date) -lt $Deadline)

        if (-not $Device) {
            Stop-WithError "Import completed, but the device is not visible yet. Check the Autopilot device list in a few minutes."
        }
        Set-Step 2 "done"
    }
    else {
        Set-Step 2 "done" "Register device in Autopilot (already registered)"
    }

    # 9. Set group tag
    Set-Step 3 "active"
    if ($Device.groupTag -cne $SelectedTag) {
        $FromText = if ($Device.groupTag) { $Device.groupTag } else { "none" }
        Set-Step 3 "active" "Set group tag ($FromText -> $SelectedTag)"
        Set-Status "Changing group tag from '$FromText' to '$SelectedTag'..." "Intune then needs to assign the profile for the new tag."
        $ChangeTime = (Get-Date).ToUniversalTime()
        $UpdateBody = @{ groupTag = $SelectedTag } | ConvertTo-Json
        Invoke-Graph -Uri "$DeviceBase/$($Device.id)/updateDeviceProperties" -Headers $Headers -Method POST -Body $UpdateBody
        Start-AutopilotSync
    }
    if (-not $ChangeTime) {
        Set-Step 3 "done" "Set group tag (already $SelectedTag, no change)"
        Add-Log "Group tag is already $SelectedTag. No change needed."
    }
    else {
        Set-Step 3 "done"
    }

    # 10. Wait for profile assignment
    Set-Step 4 "active"
    Set-Status "Waiting for the Autopilot profile to be assigned..." "This can take several minutes."
    $AssignStart    = Get-Date
    $AssignDeadline = $AssignStart.AddMinutes($AssignTimeoutMinutes)
    $Assigned = $false
    $LastSnapshot = $null

    do {
        try {
            $Current = Invoke-Graph -Uri "$DeviceBase/$($Device.id)?`$expand=deploymentProfile,intendedDeploymentProfile" -Headers $Headers -Method GET
        }
        catch {
            $Current = Invoke-Graph -Uri "$DeviceBase/$($Device.id)" -Headers $Headers -Method GET
        }

        $AssignStatus = $Current.deploymentProfileAssignmentStatus
        $ProfileId    = $Current.deploymentProfile.id
        $ProfileName  = $Current.deploymentProfile.displayName
        $IntendedId   = $Current.intendedDeploymentProfile.id

        # Done when the status says assigned. Some tenants report "unknown" to app-only
        # calls even when assigned, so a linked profile also counts then. While Intune is
        # still assigning (pending), or nothing is assigned, keep waiting.
        $HasProfile = ($AssignStatus -like "assigned*") -or
            ([bool]$ProfileId -and (-not $AssignStatus -or $AssignStatus -eq "unknown"))

        # After a tag change, the assigned profile must match the one Intune intends.
        # When the tag was already correct, any assigned profile is accepted.
        $ProfileMatches = $true
        if ($ChangeTime -and $IntendedId -and $ProfileId) { $ProfileMatches = ($IntendedId -eq $ProfileId) }

        # Log what Graph reports whenever it changes, to make a long wait easy to diagnose
        $IntendedName = $Current.intendedDeploymentProfile.displayName
        $AssignedAtRaw = $Current.deploymentProfileAssignedDateTime
        $Snapshot = "status=$AssignStatus; profile=$ProfileName; intended=$IntendedName; assigned=$AssignedAtRaw"
        if ($Snapshot -ne $LastSnapshot) {
            Add-Log "Graph: $Snapshot"
            $LastSnapshot = $Snapshot
        }

        # Only check the timestamp when Graph returns a real date (not 0001-01-01)
        $Fresh = $true
        if ($ChangeTime -and $Current.deploymentProfileAssignedDateTime) {
            $AssignedAt = ([datetime]$Current.deploymentProfileAssignedDateTime).ToUniversalTime()
            if ($AssignedAt.Year -gt 2000) { $Fresh = $AssignedAt -gt $ChangeTime.AddMinutes(-2) }
        }

        if ($HasProfile -and $ProfileMatches -and $Fresh) {
            $Assigned = $true
            break
        }

        if ($ProfileName -and $AssignStatus -eq "pending") {
            $Detail = "Intune is assigning profile: $ProfileName"
        }
        elseif ($ProfileName) {
            $Detail = "Current profile: $ProfileName. Waiting for Intune to assign the profile for $SelectedTag"
        }
        else {
            $Detail = Get-FriendlyStatus $AssignStatus
        }
        $Elapsed = [int]((Get-Date) - $AssignStart).TotalMinutes
        $Detail  = "$Detail ($Elapsed of $AssignTimeoutMinutes min)"
        Set-Status "Waiting for the Autopilot profile to be assigned..." $Detail
        Wait-Seconds $PollSeconds
    } while ((Get-Date) -lt $AssignDeadline)

    if (-not $Assigned) {
        Stop-WithError "The profile was not assigned within $AssignTimeoutMinutes minutes. The device will not restart. Check group membership and profile assignment in Intune."
    }
    if (-not $ChangeTime -and $ProfileName) {
        Set-Step 4 "done" "Wait for profile assignment (already assigned: $ProfileName)"
    }
    else {
        Set-Step 4 "done"
    }

    # 11a. Already enrolled: nothing to restart
    if ($IsEnrolled) {
        Set-Step 5 "done"
        $Progress.Style = "Continuous"
        $Progress.Value = 100
        $DoneDetail = "Group tag: $SelectedTag."
        if ($ProfileName) { $DoneDetail = "$DoneDetail Profile: $ProfileName." }
        if ($ReRegistered) {
            Set-Status "Done. Profile assigned." "$DoneDetail Device re-registered. Its old Intune device was deleted, so reset or reinstall it now to get the new profile." -IsSuccess
        }
        else {
            Set-Status "Done. Profile assigned." "$DoneDetail This device is already enrolled in Intune, so the profile is used at the next Autopilot reset or wipe. No restart needed." -IsSuccess
        }
        $CloseButton.Visible = $true
        while ($Form.Visible) { Update-Ui; Start-Sleep -Milliseconds 100 }
        exit 0
    }

    # 11. Restart
    Set-Step 5 "active"
    $Progress.Style = "Continuous"
    $Progress.Value = 100
    for ($Seconds = 5; $Seconds -ge 1; $Seconds--) {
        $DoneDetail = "Group tag: $SelectedTag."
        if ($ProfileName) { $DoneDetail = "$DoneDetail Profile: $ProfileName." }
        $Next = if ($NoRestart) { "Continuing Windows setup in $Seconds seconds..." } else { "Restarting in $Seconds seconds..." }
        Set-Status "Done. Profile assigned." "$DoneDetail $Next" -IsSuccess
        Wait-Seconds 1
    }
    Set-Step 5 "done"
    if ($NoRestart) {
        $Form.Close()
        exit 0
    }
    Restart-Computer -Force
}
catch {
    $Message = $_.Exception.Message
    if ($_.ErrorDetails.Message) { $Message = "$Message $($_.ErrorDetails.Message)" }
    Stop-WithError $Message
}