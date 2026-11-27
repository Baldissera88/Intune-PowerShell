<#
.SYNOPSIS
    Autopilot Group Tag - registers the device in Windows Autopilot, sets the group tag
    and waits for the deployment profile to be assigned.

.DESCRIPTION
    Shows a window where the supporter picks a group tag. The script then:
    - waits for network and corrects the clock against Microsoft server time
    - authenticates to Microsoft Graph with an app registration (client secret)
    - imports the hardware hash if the device is not registered in Autopilot
    - sets the group tag if it differs
    - waits until Intune assigns a deployment profile after the change
    - restarts, or with -NoRestart lets Windows setup continue to OOBE

    Requires the application permission DeviceManagementServiceConfig.ReadWrite.All
    with admin consent. Run as administrator or SYSTEM, not in WinPE.

.PARAMETER NoRestart
    Do not restart at the end. Used when started from autounattend.xml (specialize pass).

.EXAMPLE
    Manual, in OOBE (Shift+F10), via Run.cmd on the USB stick:
    powershell.exe -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File .\Set-AutopilotGroupTag.ps1

.EXAMPLE
    From autounattend.xml via Start-GroupTag.ps1:
    powershell.exe -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\Windows\Setup\Scripts\GroupTag\Set-AutopilotGroupTag.ps1 -NoRestart

.NOTES
    Version:  1.8.0
    Author:   Daniel L. Baldissera
    Updated:  2026-11-26

    Release notes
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

$ScriptVersion = "1.8.0"

# 1. Configuration
$TenantId     = "YOUR-TENANT-ID"
$ClientId     = "YOUR-APP-CLIENT-ID"
$ClientSecret = "YOUR-APP-SECRET"

$GroupTags = [ordered]@{
    "1"  = "TALAP"
    "2"  = "TAWRK"
    "3"  = "TILAP"
    "4"  = "TIWRK"
    "5"  = "BPLAP"
    "6"  = "BPWRK"
    "7"  = "NMLAP"
    "8"  = "NMWRK"
    "9"  = "MTLAP"
    "10" = "MTWRK"
    "11" = "ESLAP"
    "12" = "ESWRK"
    "13" = "SVLAP"
    "14" = "SVWRK"
    "15" = "BELAP"
    "16" = "BEWRK"
}



$TimeZoneId           = "Romance Standard Time"   # Copenhagen. Leave empty to keep the current time zone
# Branding
$BrandTitle      = "Autopilot Group Tag"
$BrandSubtitle   = "Register this device and assign its group tag"
$BrandColor      = "#003366"                             # Header background
$BannerPath      = Join-Path $PSScriptRoot "banner.png"  # PNG/JPG next to the script. Missing file = no banner
$BannerFullWidth = $false                                # $true = image fills the whole header (560x70), $false = logo on the right

$NetworkTimeoutMinutes = 10
$ImportTimeoutMinutes = 15
$AssignTimeoutMinutes = 30
$PollSeconds          = 20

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

# 3. Build the window
$Navy  = [System.Drawing.ColorTranslator]::FromHtml($BrandColor)
$Gray  = [System.Drawing.Color]::FromArgb(110, 110, 110)
$Green = [System.Drawing.Color]::FromArgb(16, 124, 16)
$Red   = [System.Drawing.Color]::FromArgb(196, 43, 28)
$Blue  = [System.Drawing.Color]::FromArgb(0, 103, 184)

$Form = New-Object System.Windows.Forms.Form
$Form.Text            = "$BrandTitle  v$ScriptVersion"
$Form.ClientSize      = New-Object System.Drawing.Size(560, 610)
$Form.StartPosition   = "CenterScreen"
$Form.FormBorderStyle = "FixedDialog"
$Form.MaximizeBox     = $false
$Form.MinimizeBox     = $false
$Form.TopMost         = $true
$Form.Font            = New-Object System.Drawing.Font("Segoe UI", 9)
$Form.BackColor       = [System.Drawing.Color]::White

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
$TagCaption.Text      = "Group tag"
$TagCaption.ForeColor = $Gray
$TagCaption.Location  = New-Object System.Drawing.Point(20, 140)
$TagCaption.AutoSize  = $true

$Combo = New-Object System.Windows.Forms.ComboBox
$Combo.DropDownStyle = "DropDownList"
$Combo.Font          = New-Object System.Drawing.Font("Segoe UI", 10)
$Combo.Location      = New-Object System.Drawing.Point(20, 160)
$Combo.Size          = New-Object System.Drawing.Size(400, 28)
$TagList = if ($GroupTags -is [System.Collections.IDictionary]) { @($GroupTags.Values) } else { @($GroupTags) }
foreach ($Tag in $TagList) { [void]$Combo.Items.Add([string]$Tag) }

$StartButton = New-Object System.Windows.Forms.Button
$StartButton.Text      = "Start"
$StartButton.Location  = New-Object System.Drawing.Point(430, 158)
$StartButton.Size      = New-Object System.Drawing.Size(110, 30)
$StartButton.Enabled   = $false
$StartButton.FlatStyle = "Flat"
$StartButton.BackColor = $Blue
$StartButton.ForeColor = [System.Drawing.Color]::White

$Separator = New-Object System.Windows.Forms.Label
$Separator.BorderStyle = "Fixed3D"
$Separator.Location    = New-Object System.Drawing.Point(20, 203)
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
    $(if ($NoRestart) { "Continue Windows setup" } else { "Restart device" })
)
$StepLabels = @()
for ($i = 0; $i -lt $StepTexts.Count; $i++) {
    $L = New-Object System.Windows.Forms.Label
    $L.Text      = "$IconPending  $($StepTexts[$i])"
    $L.ForeColor = $Gray
    $L.Font      = New-Object System.Drawing.Font("Segoe UI Symbol", 10)
    $L.Location  = New-Object System.Drawing.Point(24, (216 + $i * 28))
    $L.Size      = New-Object System.Drawing.Size(510, 24)
    $StepLabels += $L
}

$Progress = New-Object System.Windows.Forms.ProgressBar
$Progress.Location = New-Object System.Drawing.Point(20, 395)
$Progress.Size     = New-Object System.Drawing.Size(520, 10)
$Progress.Style    = "Continuous"

$StatusLabel = New-Object System.Windows.Forms.Label
$StatusLabel.Text     = "Select a group tag and click Start."
$StatusLabel.Font     = New-Object System.Drawing.Font("Segoe UI Semibold", 11)
$StatusLabel.Location = New-Object System.Drawing.Point(20, 418)
$StatusLabel.Size     = New-Object System.Drawing.Size(520, 26)

$DetailLabel = New-Object System.Windows.Forms.Label
$DetailLabel.ForeColor = $Gray
$DetailLabel.Location  = New-Object System.Drawing.Point(20, 446)
$DetailLabel.Size      = New-Object System.Drawing.Size(520, 40)

$LogBox = New-Object System.Windows.Forms.TextBox
$LogBox.Multiline  = $true
$LogBox.ReadOnly   = $true
$LogBox.ScrollBars = "Vertical"
$LogBox.Font       = New-Object System.Drawing.Font("Consolas", 8.5)
$LogBox.Location   = New-Object System.Drawing.Point(20, 492)
$LogBox.Size       = New-Object System.Drawing.Size(520, 80)

$CloseButton = New-Object System.Windows.Forms.Button
$CloseButton.Text         = "Close"
$CloseButton.Location     = New-Object System.Drawing.Point(430, 578)
$CloseButton.Size         = New-Object System.Drawing.Size(110, 28)
$CloseButton.Visible      = $false
$CloseButton.DialogResult = [System.Windows.Forms.DialogResult]::Cancel

$Form.Controls.AddRange(@($Header, $SerialCaption, $SerialValue, $TagCaption, $Combo, $StartButton, $Separator))
$Form.Controls.AddRange($StepLabels)
$Form.Controls.AddRange(@($Progress, $StatusLabel, $DetailLabel, $LogBox, $CloseButton))
$Form.CancelButton = $CloseButton

$Script:Started = $false
$Combo.Add_SelectedIndexChanged({ $StartButton.Enabled = ($Combo.SelectedIndex -ge 0) })
$StartButton.Add_Click({ $Script:Started = $true })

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

# 5. Show the window and wait for Start
$Script:CurrentStep = $null
$Form.Show()
Add-Log "Version $ScriptVersion"
Add-Log "Serial number: $SerialNumber"
while (-not $Script:Started) {
    if (-not $Form.Visible) { exit 0 }
    Update-Ui
    Start-Sleep -Milliseconds 100
}

$SelectedTag = [string]$Combo.SelectedItem
$Combo.Enabled       = $false
$StartButton.Enabled = $false
$Progress.Style      = "Marquee"
Add-Log "Selected group tag: $SelectedTag"

try {
    # 6. Authenticate
    Set-Step 0 "active"

    # Wait for network (specialize pass starts before networking is always ready)
    $NetDeadline = (Get-Date).AddMinutes($NetworkTimeoutMinutes)
    $Online = $false
    do {
        try {
            $Tcp  = New-Object System.Net.Sockets.TcpClient
            $Task = $Tcp.ConnectAsync("login.microsoftonline.com", 443)
            $Online = $Task.Wait(3000) -and $Tcp.Connected
            $Tcp.Close()
        }
        catch { $Online = $false }
        if (-not $Online) {
            Set-Status "Waiting for network..." "Connect a network cable. Wi-Fi is not available at this stage."
            Wait-Seconds 5
        }
    } while (-not $Online -and (Get-Date) -lt $NetDeadline)
    if (-not $Online) {
        Stop-WithError "No network connection after $NetworkTimeoutMinutes minutes. Connect a network cable, then in OOBE press Shift+F10 and run Run.cmd from the GroupTag folder on the USB stick."
    }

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
    $ChangeTime = $null
    Set-Step 1 "done"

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
            Stop-WithError "Import failed or timed out. Status: $State. Error: $($Status.state.deviceErrorName) ($($Status.state.deviceErrorCode))"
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
    if ($Device.groupTag -ne $SelectedTag) {
        Set-Status "Setting group tag to '$SelectedTag'..."
        $ChangeTime = (Get-Date).ToUniversalTime()
        $UpdateBody = @{ groupTag = $SelectedTag } | ConvertTo-Json
        Invoke-Graph -Uri "$DeviceBase/$($Device.id)/updateDeviceProperties" -Headers $Headers -Method POST -Body $UpdateBody
        Start-AutopilotSync
    }
    Set-Step 3 "done"

    # 10. Wait for profile assignment
    Set-Step 4 "active"
    Set-Status "Waiting for the Autopilot profile to be assigned..." "This can take several minutes."
    $AssignStart    = Get-Date
    $AssignDeadline = $AssignStart.AddMinutes($AssignTimeoutMinutes)
    $Assigned = $false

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

        # Profile linked, or status says assigned
        $HasProfile = ($AssignStatus -like "assigned*") -or [bool]$ProfileId

        # If Intune knows which profile it intends, the assigned one must match it
        $Matches = $true
        if ($IntendedId -and $ProfileId) { $Matches = ($IntendedId -eq $ProfileId) }

        # Only check the timestamp when Graph returns a real date (not 0001-01-01)
        $Fresh = $true
        if ($ChangeTime -and $Current.deploymentProfileAssignedDateTime) {
            $AssignedAt = ([datetime]$Current.deploymentProfileAssignedDateTime).ToUniversalTime()
            if ($AssignedAt.Year -gt 2000) { $Fresh = $AssignedAt -gt $ChangeTime.AddMinutes(-2) }
        }

        if ($HasProfile -and $Matches -and $Fresh) {
            $Assigned = $true
            break
        }

        if ($ProfileName) {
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
    Set-Step 4 "done"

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