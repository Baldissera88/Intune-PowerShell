<#PSScriptInfo

.VERSION 1.1.0

.GUID 09f8903f-a82b-4fd7-b674-a28303341791

.AUTHOR Daniel L. Baldissera

.COMPANYNAME

.COPYRIGHT (c) Daniel L. Baldissera. All rights reserved.

.TAGS Intune Autopilot Diagnostics ESP Enrollment Windows

.LICENSEURI

.PROJECTURI https://github.com/Baldissera88/Intune-PowerShell

.ICONURI

.EXTERNALMODULEDEPENDENCIES

.REQUIREDSCRIPTS

.EXTERNALSCRIPTDEPENDENCIES

.RELEASENOTES
1.1.0 Version and author shown in the window. Less event log noise, unmanaged devices
      reported as information, TCP-only test for the delivery endpoint, safe window close.
1.0.0 Initial release.

.PRIVATEDATA

#>

#Requires -Version 5.1

<#
.SYNOPSIS
    Deep diagnostics for Windows Autopilot and Intune enrollment.

.DESCRIPTION
    Reads registry, event logs, IME logs, TPM, join state and network reachability
    and turns them into a list of findings with resolved error codes.
    Works in OOBE (Shift+F10) and in the full OS. No modules and no Graph access needed.
    App names are resolved offline from the IME logs.

    Writes an HTML and a JSON report to the output folder.
    Run elevated.

.PARAMETER OutputPath
    Folder for reports and collected logs.

.PARAMETER Days
    How far back to read event logs.

.PARAMETER MaxEventsPerLog
    Maximum number of events read per log and query.

.PARAMETER SkipNetwork
    Skip endpoint, TLS and time checks.

.PARAMETER Collect
    Also collect raw logs (IME logs, MDM diagnostics cab, event logs, registry exports) into a zip.

.PARAMETER Gui
    Show a window with live progress per check, the findings with recommendations, and buttons
    for the HTML report, all details and log collection. Useful in OOBE.

.PARAMETER PassThru
    Return the report object to the pipeline.

.EXAMPLE
    .\DiagVice.ps1

.EXAMPLE
    .\DiagVice.ps1 -Collect -Days 2
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $env:ProgramData 'DiagVice'),
    [int]$Days = 7,
    [int]$MaxEventsPerLog = 200,
    [switch]$SkipNetwork,
    [switch]$Collect,
    [switch]$Gui,
    [switch]$PassThru
)

$script:Findings = New-Object System.Collections.Generic.List[object]
$script:GuidPattern = '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'

$script:KnownErrors = @{
    '0x80180002' = 'MDM enrollment: device authentication failed'
    '0x80180005' = 'MDM enrollment: device type or platform not supported or blocked by enrollment restriction'
    '0x80180013' = 'MDM enrollment: device limit reached for the user'
    '0x80180014' = 'MDM enrollment: device not allowed to enroll. Often an old Intune device record or a platform restriction'
    '0x80180018' = 'MDM enrollment: user has no valid Intune license'
    '0x8018002b' = 'MDM enrollment: user is outside MDM user scope or UPN is not routable/verified'
    '0x801c0003' = 'Entra join: user not allowed to join devices or device limit reached'
    '0x801c03ea' = 'Entra join: server refused the request. In self-deploying mode typically TPM attestation or TPM not 2.0'
    '0x801c03ed' = 'Entra join: device object missing or disabled in Entra ID, or MFA required for join'
    '0x800705b4' = 'Timeout. In self-deploying/pre-provisioning typically TPM attestation; otherwise ESP timeout'
    '0x80070774' = 'Hybrid join: domain controller not found, or ODJ blob problem (connector, OU permissions, assigned user)'
    '0x81036501' = 'ESP: MDM configuration could not be found or is ambiguous'
    '0x81036502' = 'ESP: a tracked app or policy did not complete in time'
    '0x87d1041c' = 'App not detected after a successful install. Check the detection rule'
    '0x80070643' = 'Fatal error during installation (MSI 1603)'
    '0x80072ee7' = 'Server name could not be resolved (DNS/proxy)'
    '0x80072efd' = 'Could not connect to server (firewall/proxy)'
    '0x80072ee2' = 'Network request timed out'
    '0x80072f8f' = 'TLS/certificate error. Check device time and TLS inspection'
    '0xcaa70004' = 'Entra token broker: server or proxy not found'
    '0xcaa82ee2' = 'Entra token broker: request timed out'
    '0xcaa82ee7' = 'Entra token broker: server name not resolved'
    '0x80090016' = 'Keyset does not exist. Usually TPM keys lost or TPM cleared'
}

function Add-Finding {
    param(
        [ValidateSet('Error', 'Warning', 'Info')][string]$Severity,
        [string]$Area,
        [string]$Message,
        [string]$Recommendation = ''
    )
    $script:Findings.Add([pscustomobject]@{
            Severity       = $Severity
            Area           = $Area
            Message        = $Message
            Recommendation = $Recommendation
        })
}

function Write-Section {
    param([string]$Title, $Data, [switch]$AsList)
    Write-Host ''
    Write-Host $Title
    if ($null -eq $Data -or @($Data).Count -eq 0) {
        Write-Host '  (no data)'
        return
    }
    if ($Data -is [System.Collections.IDictionary]) {
        if ($Data.Count -eq 0) {
            Write-Host '  (no data)'
            return
        }
        $width =($Data.Keys | ForEach-Object { ([string]$_).Length } | Measure-Object -Maximum).Maximum
        foreach ($key in $Data.Keys) {
            Write-Host ('  {0} : {1}' -f ([string]$key).PadRight($width), $Data[$key])
        }
        return
    }
    if ($AsList) { $text = $Data | Format-List | Out-String -Width 200 }
    else { $text = $Data | Format-Table -AutoSize -Wrap | Out-String -Width 200 }
    Write-Host $text.Trim("`r", "`n")
}

function Get-ShortText {
    param([string]$Text, [int]$Length = 300)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $clean = ($Text -replace '\s+', ' ').Trim()
    if ($clean.Length -gt $Length) { return $clean.Substring(0, $Length) + '...' }
    return $clean
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name }
    catch { return $null }
}

function Get-RegistryValues {
    param([string]$Path)
    $result = [ordered]@{}
    if (-not (Test-Path -LiteralPath $Path)) { return $result }
    try {
        $key = Get-Item -LiteralPath $Path -ErrorAction Stop
        foreach ($name in $key.GetValueNames()) {
            $value = $key.GetValue($name)
            if ($value -is [byte[]]) { $value = 'binary ({0} bytes)' -f $value.Length }
            elseif ($value -is [array]) { $value = $value -join '; ' }
            if ($name -eq '') { $name = '(default)' }
            $result[$name] = $value
        }
    }
    catch { }
    return $result
}

function Resolve-ErrorCode {
    param($Code)
    if ($null -eq $Code -or "$Code" -eq '') { return '' }
    $hex = $null
    if ("$Code" -match '^0x([0-9a-fA-F]{1,8})$') {
        $hex = '0x' + $matches[1].PadLeft(8, '0').ToLower()
    }
    else {
        try {
            $number = [int64]$Code
            if ($number -eq 0) { return '0' }
            if ($number -lt 0) { $number += 4294967296 }
            $hex = '0x{0:x8}' -f $number
        }
        catch { return [string]$Code }
    }
    if ($script:KnownErrors.ContainsKey($hex)) { return '{0} ({1})' -f $hex, $script:KnownErrors[$hex] }

    $value = [Convert]::ToUInt32($hex.Substring(2), 16)
    $facility = ($value -shr 16) -band 0x1fff
    $low = [int]($value -band 0xffff)
    if ($facility -eq 25 -and $low -ge 100 -and $low -le 599) { return '{0} (HTTP status {1})' -f $hex, $low }
    if ($facility -eq 7 -or $value -lt 65536) {
        $text = (New-Object System.ComponentModel.Win32Exception($low)).Message
        if ($text -and $text -notmatch '^Unknown error') { return '{0} ({1})' -f $hex, $text }
    }
    return $hex
}

function Get-DeviceInfo {
    $info = [ordered]@{}
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $info['ComputerName'] = $cs.Name
        $info['Manufacturer'] = $cs.Manufacturer
        $info['Model'] = $cs.Model
        $info['PartOfDomain'] = $cs.PartOfDomain
        $info['Domain'] = $cs.Domain
    }
    catch { }
    try { $info['SerialNumber'] = (Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop).SerialNumber } catch { }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $info['OS'] = $os.Caption
        $info['OSBuild'] = '{0}.{1}' -f $os.Version, (Get-RegValue $cv 'UBR')
        $info['DisplayVersion'] = Get-RegValue $cv 'DisplayVersion'
        $info['InstallDate'] = $os.InstallDate.ToString('yyyy-MM-dd HH:mm:ss')
        $info['LastBoot'] = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss')
    }
    catch { }
    try { $info['SecureBoot'] = Confirm-SecureBootUEFI -ErrorAction Stop } catch { $info['SecureBoot'] = 'Unknown (not UEFI or not elevated)' }
    try {
        $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'" -ErrorAction Stop
        $freeGb = [math]::Round($disk.FreeSpace / 1GB, 1)
        $info['SystemDriveFreeGB'] = $freeGb
        if ($freeGb -lt 10) {
            Add-Finding Warning 'Device' "Only $freeGb GB free on the system drive." 'Low disk space makes app installs and feature updates fail during ESP.'
        }
    }
    catch { }
    $info['CurrentUser'] = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $info['OOBEInProgress'] = Get-RegValue 'HKLM:\SYSTEM\Setup' 'OOBEInProgress'
    $info['ImageState'] = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State' 'ImageState'

    $pending = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'WindowsUpdate' }
    if (Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations') { $pending += 'FileRename' }
    $info['PendingReboot'] = if ($pending) { $pending -join ', ' } else { 'No' }
    if ($pending -contains 'CBS' -or $pending -contains 'WindowsUpdate') {
        Add-Finding Info 'Device' "Pending reboot: $($pending -join ', ')." 'A pending reboot can block MSI installs during ESP.'
    }
    return $info
}

function Get-TpmInfo {
    param([bool]$AttestationRequired)
    $info = [ordered]@{}
    try {
        $tpm = Get-Tpm -ErrorAction Stop
        $info['Present'] = $tpm.TpmPresent
        $info['Ready'] = $tpm.TpmReady
        $info['Enabled'] = $tpm.TpmEnabled
        $info['Activated'] = $tpm.TpmActivated
        $info['Owned'] = $tpm.TpmOwned
        $info['Manufacturer'] = $tpm.ManufacturerIdTxt
        $info['ManufacturerVersion'] = $tpm.ManufacturerVersion
        $info['LockedOut'] = $tpm.LockedOut
    }
    catch { $info['Error'] = $_.Exception.Message }
    try {
        $wmi = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction Stop
        $info['SpecVersion'] = $wmi.SpecVersion
    }
    catch { }
    try {
        $ek = Get-TpmEndorsementKeyInfo -ErrorAction Stop
        $info['EKManufacturerCerts'] = @($ek.ManufacturerCertificates).Count
        $info['EKAdditionalCerts'] = @($ek.AdditionalCertificates).Count
    }
    catch { }
    try {
        $tool = & tpmtool.exe getdeviceinformation 2>$null
        foreach ($line in $tool) {
            if ($line -match '^\s*-?\s*([^:]+?)\s*:\s*(.+)$') { $info['tpmtool.' + $matches[1].Trim()] = $matches[2].Trim() }
        }
    }
    catch { }

    if ($info['Present'] -eq $false) {
        Add-Finding Warning 'TPM' 'No TPM detected.' 'Enable the TPM in firmware. Required for self-deploying, pre-provisioning and Windows Hello key protection.'
    }
    elseif ($info['Ready'] -eq $false) {
        Add-Finding Warning 'TPM' 'TPM is present but not ready.' 'Check firmware settings or clear the TPM, then retry.'
    }
    if ($AttestationRequired) {
        if ($info['SpecVersion'] -and $info['SpecVersion'] -notmatch '^2\.0') {
            Add-Finding Error 'TPM' "Profile requires TPM attestation but TPM spec version is $($info['SpecVersion'])." 'Self-deploying and pre-provisioning need TPM 2.0.'
        }
        $capable = $info['tpmtool.Is Capable For Attestation']
        if ($capable -and $capable -match 'false') {
            Add-Finding Error 'TPM' 'TPM reports it is not capable of attestation.' 'Update TPM firmware, clear the TPM, and verify access to the EK certificate endpoints.'
        }
        if ($info.Contains('EKManufacturerCerts') -and ($info['EKManufacturerCerts'] + $info['EKAdditionalCerts']) -eq 0) {
            Add-Finding Warning 'TPM' 'No EK certificate found in the TPM.' 'Attestation needs the EK certificate. It is fetched from the manufacturer endpoint (Intel, AMD, Qualcomm) on first use.'
        }
    }
    return $info
}

function Get-JoinState {
    $info = [ordered]@{}
    try {
        $raw = & dsregcmd.exe /status 2>$null
        foreach ($line in $raw) {
            if ($line -match '^\s*([A-Za-z0-9 ]+?)\s*:\s*(.+)$') { $info[$matches[1].Trim()] = $matches[2].Trim() }
        }
    }
    catch { $info['Error'] = $_.Exception.Message }
    return $info
}

function Get-AutopilotProfile {
    $values = Get-RegistryValues 'HKLM:\SOFTWARE\Microsoft\Provisioning\Diagnostics\AutoPilot'
    $info = [ordered]@{}
    foreach ($key in $values.Keys) { $info[$key] = Get-ShortText ([string]$values[$key]) 200 }

    if ($values.Contains('CloudAssignedOobeConfig')) {
        $oobe = [int]$values['CloudAssignedOobeConfig']
        $flags = [ordered]@{
            'SkipKeyboard'        = 0x400
            'EnablePatchDownload' = 0x200
            'SkipUpgradeUX'       = 0x100
            'TpmRequired'         = 0x80
            'DeviceAuth'          = 0x40
            'TpmAttestation'      = 0x20
            'SkipEula'            = 0x10
            'SkipOemRegistration' = 0x08
            'SkipExpressSettings' = 0x04
            'DisallowLocalAdmin'  = 0x02
        }
        foreach ($flag in $flags.Keys) { $info['Oobe.' + $flag] = (($oobe -band $flags[$flag]) -ne 0) }
        $info['Derived.SelfDeploying'] = (($oobe -band 0xC0) -ne 0)
    }
    if ($values.Contains('CloudAssignedDomainJoinMethod')) {
        $info['Derived.JoinType'] = if ([int]$values['CloudAssignedDomainJoinMethod'] -eq 1) { 'Hybrid Entra join' } else { 'Entra join' }
    }

    $cache = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Provisioning\AutopilotPolicyCache' 'PolicyJsonCache'
    if ($cache) {
        try {
            $json = $cache | ConvertFrom-Json -ErrorAction Stop
            foreach ($property in $json.PSObject.Properties) {
                $info['Cache.' + $property.Name] = Get-ShortText ([string]$property.Value) 200
            }
        }
        catch { $info['Cache.Error'] = 'PolicyJsonCache could not be parsed' }
    }

    if (-not $values.Contains('CloudAssignedTenantId') -and -not $cache) {
        Add-Finding Warning 'Autopilot' 'No Autopilot profile found on the device.' 'Check that the hardware hash is registered, a profile is assigned (and shows Assigned in Intune), and that the device had network access early in OOBE.'
    }
    if ($values.Contains('IsAutoPilotDisabled') -and [int]$values['IsAutoPilotDisabled'] -eq 1) {
        Add-Finding Warning 'Autopilot' 'IsAutoPilotDisabled is 1.' 'The device did not receive a profile from the Autopilot service.'
    }
    return $info
}

function Get-EspCategoryStatus {
    $values = Get-RegistryValues 'HKLM:\SOFTWARE\Microsoft\Provisioning\AutopilotSettings'
    $rows = @()
    foreach ($name in $values.Keys) {
        if ($name -notlike '*Category.Status') { continue }
        $state = ''
        $succeeded = ''
        try {
            $json = [string]$values[$name] | ConvertFrom-Json -ErrorAction Stop
            $state = $json.categoryState
            $succeeded = $json.categorySucceeded
        }
        catch { }
        $rows += [pscustomobject]@{
            Category  = $name -replace '\.Status$', ''
            State     = $state
            Succeeded = $succeeded
            Raw       = Get-ShortText ([string]$values[$name]) 400
        }
        if ($succeeded -eq $false -and "$state" -match 'fail') {
            Add-Finding Error 'ESP' "ESP category $($name -replace '\.Status$', '') failed." 'See ESP tracked items, app state and the event timeline for the failing item.'
        }
    }
    return $rows
}

function Get-MdmEnrollment {
    param([bool]$Unmanaged)
    $rows = @()
    $base = 'HKLM:\SOFTWARE\Microsoft\Enrollments'
    if (-not (Test-Path $base)) { return $rows }
    foreach ($key in Get-ChildItem $base -ErrorAction SilentlyContinue) {
        $provider = $key.GetValue('ProviderID', $null)
        if (-not $provider) { continue }
        $id = $key.PSChildName
        $thumb = $key.GetValue('DMPCertThumbPrint', $null)
        $certState = 'n/a'
        if ($thumb) {
            $cert = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $thumb }
            if (-not $cert) { $certState = 'MISSING' }
            elseif ($cert.NotAfter -lt (Get-Date)) { $certState = 'EXPIRED ' + $cert.NotAfter.ToString('yyyy-MM-dd') }
            else { $certState = 'OK until ' + $cert.NotAfter.ToString('yyyy-MM-dd') }
        }
        $tasks = 0
        try { $tasks = @(Get-ScheduledTask -TaskPath "\Microsoft\Windows\EnterpriseMgmt\$id\" -ErrorAction Stop).Count } catch { }
        $firstSync = Get-RegistryValues (Join-Path $key.PSPath 'FirstSync')
        $lastSync = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\$id\Protected\ConnInfo" 'ServerLastSuccessTime'
        $lastSyncText = [string]$lastSync
        if ($lastSync) {
            try {
                $syncTime = [datetime]::ParseExact([string]$lastSync, 'yyyyMMddTHHmmssZ', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
                $lastSyncText = $syncTime.ToString('yyyy-MM-dd HH:mm:ss')
                if ($provider -eq 'MS DM Server' -and $syncTime -lt (Get-Date).AddDays(-2)) {
                    Add-Finding Warning 'MDM' "Last successful MDM sync was $lastSyncText." 'The device has not synced for more than two days. Trigger a sync and check the DeviceManagement event log.'
                }
            }
            catch { }
        }
        $rows += [pscustomobject]@{
            EnrollmentId    = $id
            ProviderID      = $provider
            UPN             = $key.GetValue('UPN', $null)
            EnrollmentType  = $key.GetValue('EnrollmentType', $null)
            EnrollmentState = $key.GetValue('EnrollmentState', $null)
            TenantId        = $key.GetValue('AADTenantID', $null)
            DiscoveryUrl    = $key.GetValue('DiscoveryServiceFullURL', $null)
            MdmCertificate  = $certState
            ScheduledTasks  = $tasks
            LastSync        = $lastSyncText
            FirstSync      = (($firstSync.Keys | ForEach-Object { '{0}={1}' -f $_, $firstSync[$_] }) -join '; ')
        }
        if ($provider -eq 'MS DM Server') {
            if ($certState -like 'MISSING*' -or $certState -like 'EXPIRED*') {
                Add-Finding Error 'MDM' "Intune MDM certificate is $certState for enrollment $id." 'The device cannot sync. Re-enroll the device.'
            }
            if ($tasks -eq 0) {
                Add-Finding Warning 'MDM' "No EnterpriseMgmt scheduled tasks for enrollment $id." 'Enrollment looks incomplete or damaged.'
            }
        }
    }
    $intune = @($rows | Where-Object { $_.ProviderID -eq 'MS DM Server' })
    if ($intune.Count -eq 0 -and $Unmanaged) {
        Add-Finding Info 'MDM' 'This device is not joined to Entra ID or a domain and is not enrolled in Intune.' 'Nothing to diagnose for enrollment. Expected on an unmanaged device, or in OOBE before the Autopilot profile is downloaded.'
    }
    elseif ($intune.Count -eq 0) {
        Add-Finding Error 'MDM' 'No Intune MDM enrollment found.' 'Check MDM user scope, Intune license, enrollment restrictions and the DeviceManagement event log.'
    }
    elseif ($intune.Count -gt 1) {
        Add-Finding Warning 'MDM' "$($intune.Count) Intune enrollments found." 'Stale enrollment keys from an earlier enrollment can break policy sync.'
    }
    return $rows
}

function Get-ImeAppNames {
    $map = @{}
    $logDir = Join-Path $env:ProgramData 'Microsoft\IntuneManagementExtension\Logs'
    if (-not (Test-Path $logDir)) { return $map }
    $pattern = '"Id":"(' + $script:GuidPattern + ')","Name":"((?:[^"\\]|\\.)*)"'
    foreach ($file in Get-ChildItem $logDir -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(AppWorkload|IntuneManagementExtension)' }) {
        try {
            $text = [System.IO.File]::ReadAllText($file.FullName)
            foreach ($match in [regex]::Matches($text, $pattern)) {
                $map[$match.Groups[1].Value.ToLower()] = $match.Groups[2].Value
            }
        }
        catch { }
    }
    return $map
}

function Get-EspTracking {
    param([hashtable]$NameMap)
    $rows = @()
    $base = 'HKLM:\SOFTWARE\Microsoft\Windows\Autopilot\EnrollmentStatusTracking'
    if (-not (Test-Path $base)) { return $rows }
    $stateNames = @{ 1 = 'NotInstalled'; 2 = 'InProgress'; 3 = 'Completed'; 4 = 'Error' }
    foreach ($key in Get-ChildItem $base -Recurse -ErrorAction SilentlyContinue) {
        $state = $key.GetValue('InstallationState', $null)
        if ($null -eq $state) { continue }
        $relative = $key.Name -replace '^.*\\EnrollmentStatusTracking\\', ''
        $leaf = $key.PSChildName
        $name = $leaf
        if ($leaf -match "($($script:GuidPattern))") {
            $appId = $matches[1].ToLower()
            if ($NameMap.ContainsKey($appId)) { $name = $NameMap[$appId] }
        }
        $stateText = if ($stateNames.ContainsKey([int]$state)) { $stateNames[[int]$state] } else { 'Unknown' }
        $rows += [pscustomobject]@{
            Item  = $name
            State = '{0} ({1})' -f $stateText, $state
            Path  = $relative
        }
        if ([int]$state -eq 4) {
            Add-Finding Error 'ESP' "ESP tracked item failed: $name" "Path: $relative. Check the app state and IME log errors below."
        }
        elseif ([int]$state -eq 2) {
            Add-Finding Warning 'ESP' "ESP tracked item still in progress: $name" 'If ESP is hanging, this is the item it is waiting for.'
        }
    }
    return $rows
}

function Get-EspExpectedItems {
    $rows = @()
    $base = 'HKLM:\SOFTWARE\Microsoft\Windows\Autopilot\EnrollmentStatusTracking\ESPTrackingInfo\Diagnostics'
    if (-not (Test-Path $base)) { return $rows }
    foreach ($key in Get-ChildItem $base -Recurse -ErrorAction SilentlyContinue) {
        if ($key.Name -notmatch '\\Expected') { continue }
        $relative = $key.Name -replace '^.*\\Diagnostics\\', ''
        foreach ($valueName in $key.GetValueNames()) {
            $rows += [pscustomobject]@{
                Category = $relative
                Name     = Get-ShortText $valueName 160
                Value    = Get-ShortText ([string]$key.GetValue($valueName)) 80
            }
        }
    }
    return $rows
}

function Get-MsiAppState {
    $rows = @()
    $base = 'HKLM:\SOFTWARE\Microsoft\EnterpriseDesktopAppManagement'
    if (-not (Test-Path $base)) { return $rows }
    $statusNames = @{
        10 = 'Initialized'; 20 = 'Download in progress'; 25 = 'Pending download retry'; 30 = 'Download failed'
        40 = 'Download completed'; 48 = 'Pending user session'; 50 = 'Enforcement in progress'
        55 = 'Pending enforcement retry'; 60 = 'Enforcement failed'; 70 = 'Enforcement completed'
    }
    $uninstallRoots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    foreach ($context in Get-ChildItem $base -ErrorAction SilentlyContinue) {
        $msiPath = Join-Path $context.PSPath 'MSI'
        if (-not (Test-Path -LiteralPath $msiPath)) { continue }
        foreach ($product in Get-ChildItem -LiteralPath $msiPath -ErrorAction SilentlyContinue) {
            $status = $product.GetValue('Status', $null)
            $lastError = $product.GetValue('LastError', $null)
            $display = $null
            foreach ($root in $uninstallRoots) {
                if (-not $display) { $display = Get-RegValue (Join-Path $root $product.PSChildName) 'DisplayName' }
            }
            $statusText = if ($null -ne $status -and $statusNames.ContainsKey([int]$status)) { $statusNames[[int]$status] } else { 'Unknown' }
            $rows += [pscustomobject]@{
                ProductCode = $product.PSChildName
                Name        = $display
                Context     = $context.PSChildName
                Status      = '{0} ({1})' -f $statusText, $status
                LastError   = Resolve-ErrorCode $lastError
                DownloadUrl = Get-ShortText ([string]$product.GetValue('CurrentDownloadUrl', '')) 100
            }
            if ($status -in 30, 60) {
                Add-Finding Error 'Apps' "MSI (LOB) app $($product.PSChildName) $display : $statusText." "LastError: $(Resolve-ErrorCode $lastError). Mixing LOB MSI and Win32 apps during ESP is a common cause of failures."
            }
        }
    }
    return $rows
}

function Get-StateMessage {
    param([string]$KeyPath, [string]$Name)
    $raw = Get-RegValue $KeyPath $Name
    if (-not $raw) { $raw = Get-RegValue (Join-Path $KeyPath $Name) $Name }
    if (-not $raw) { return $null }
    try { return ([string]$raw | ConvertFrom-Json -ErrorAction Stop) } catch { return $null }
}

function Get-Win32AppState {
    param([hashtable]$NameMap)
    $rows = @()
    $base = 'HKLM:\SOFTWARE\Microsoft\IntuneManagementExtension\Win32Apps'
    if (-not (Test-Path $base)) { return $rows }
    foreach ($userKey in Get-ChildItem $base -ErrorAction SilentlyContinue) {
        if ($userKey.PSChildName -notmatch "^$($script:GuidPattern)$") { continue }
        $context = if ($userKey.PSChildName -eq '00000000-0000-0000-0000-000000000000') { 'Device' } else { $userKey.PSChildName }
        foreach ($appKey in Get-ChildItem -LiteralPath $userKey.PSPath -ErrorAction SilentlyContinue) {
            if ($appKey.PSChildName -notmatch "^($($script:GuidPattern))(?:_\d+)?$") { continue }
            $appId = $matches[1].ToLower()
            $compliance = Get-StateMessage $appKey.PSPath 'ComplianceStateMessage'
            $enforcement = Get-StateMessage $appKey.PSPath 'EnforcementStateMessage'
            $enforcementState = if ($enforcement) { $enforcement.EnforcementState } else { $null }
            $errorCode = if ($enforcement -and $enforcement.ErrorCode) { $enforcement.ErrorCode } elseif ($compliance) { $compliance.ErrorCode } else { $null }
            $phase = ''
            if ($null -ne $enforcementState) {
                $bucket = [math]::Floor([int]$enforcementState / 1000)
                $phase = switch ($bucket) { 1 { 'Success' } 2 { 'In progress' } 3 { 'Requirements not met' } 4 { 'Unknown' } 5 { 'Error' } default { '' } }
            }
            $name = if ($NameMap.ContainsKey($appId)) { $NameMap[$appId] } else { '' }
            $rows += [pscustomobject]@{
                Name        = $name
                AppId       = $appKey.PSChildName
                Context     = $context
                Enforcement = if ($null -ne $enforcementState) { '{0} ({1})' -f $phase, $enforcementState } else { '' }
                Compliance  = if ($compliance) { $compliance.ComplianceState } else { '' }
                Desired     = if ($compliance) { $compliance.DesiredState } else { '' }
                ErrorCode   = Resolve-ErrorCode $errorCode
            }
            if ($phase -eq 'Error') {
                Add-Finding Error 'Apps' "Win32 app failed: $name ($appId), enforcement state $enforcementState." "Error: $(Resolve-ErrorCode $errorCode). Check AppWorkload.log for this app id."
            }
        }
    }
    return $rows
}

function Get-ScriptState {
    $rows = @()
    $base = 'HKLM:\SOFTWARE\Microsoft\IntuneManagementExtension\Policies'
    if (-not (Test-Path $base)) { return $rows }
    foreach ($userKey in Get-ChildItem $base -ErrorAction SilentlyContinue) {
        foreach ($scriptKey in Get-ChildItem -LiteralPath $userKey.PSPath -ErrorAction SilentlyContinue) {
            $result = $scriptKey.GetValue('Result', $null)
            $rows += [pscustomobject]@{
                ScriptId      = $scriptKey.PSChildName
                Context       = $userKey.PSChildName
                Result        = $result
                ErrorCode     = $scriptKey.GetValue('ErrorCode', $null)
                DownloadCount = $scriptKey.GetValue('DownloadCount', $null)
                Details       = Get-ShortText ([string]$scriptKey.GetValue('ResultDetails', '')) 200
            }
            if ($result -eq 'Failed') {
                Add-Finding Warning 'Scripts' "Platform script $($scriptKey.PSChildName) failed." 'See ResultDetails and AgentExecutor.log. A failed script is not retried more than three times.'
            }
        }
    }
    return $rows
}

function Get-ImeStatus {
    $info = [ordered]@{}
    $service = Get-Service -Name IntuneManagementExtension -ErrorAction SilentlyContinue
    if ($service) {
        $info['Service'] = [string]$service.Status
        $exe = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Intune Management Extension\Microsoft.Management.Services.IntuneWindowsAgent.exe'
        if (Test-Path $exe) { $info['Version'] = (Get-Item $exe).VersionInfo.FileVersion }
        if ($service.Status -ne 'Running') {
            Add-Finding Warning 'IME' "Intune Management Extension service is $($service.Status)." 'Win32 apps and scripts will not run. Start the service and check IntuneManagementExtension.log.'
        }
    }
    else {
        $info['Service'] = 'Not installed'
        Add-Finding Info 'IME' 'Intune Management Extension is not installed.' 'Expected only if no Win32 apps, scripts or remediations are assigned, or MDM sync has not delivered it yet.'
    }
    return $info
}

function Get-ImeLogErrors {
    param([int]$Max = 40)
    $rows = @()
    $logDir = Join-Path $env:ProgramData 'Microsoft\IntuneManagementExtension\Logs'
    if (-not (Test-Path $logDir)) { return $rows }
    # Match every entry and filter on type afterwards. Anchoring on type 3 in the pattern
    # would let the lazy message group run across several entries.
    $pattern = '<!\[LOG\[(.*?)\]LOG\]!><time="([^"]+)" date="([^"]+)" component="([^"]*)" context="[^"]*" type="(\d)"'
    $options = [System.Text.RegularExpressions.RegexOptions]::Singleline
    foreach ($file in Get-ChildItem $logDir -Filter '*.log' -ErrorAction SilentlyContinue) {
        try {
            $text = [System.IO.File]::ReadAllText($file.FullName)
            foreach ($match in [regex]::Matches($text, $pattern, $options)) {
                if ($match.Groups[5].Value -ne '3') { continue }
                $stamp = $match.Groups[3].Value + ' ' + ($match.Groups[2].Value -replace '\.\d+.*$', '')
                $parsed = [datetime]::MinValue
                [void][datetime]::TryParse($stamp, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)
                $rows += [pscustomobject]@{
                    Time    = $parsed.ToString('yyyy-MM-dd HH:mm:ss')
                    File    = $file.Name
                    Message = Get-ShortText $match.Groups[1].Value 300
                }
            }
        }
        catch { }
    }
    return @($rows | Sort-Object Time | Select-Object -Last $Max)
}

function Get-DiagEvents {
    param([datetime]$Since, [int]$Max)
    $sources = @(
        @{ Log = 'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin'; Ids = 72, 75, 76 }
        @{ Log = 'Microsoft-Windows-ModernDeployment-Diagnostics-Provider/Autopilot'; All = $true }
        @{ Log = 'Microsoft-Windows-ModernDeployment-Diagnostics-Provider/ManagementService' }
        @{ Log = 'Microsoft-Windows-User Device Registration/Admin'; All = $true }
        @{ Log = 'Microsoft-Windows-AAD/Operational' }
        @{ Log = 'Microsoft-Windows-Shell-Core/Operational'; Ids = 62404, 62407; OnlyIds = $true }
        @{ Log = 'Microsoft-Windows-Provisioning-Diagnostics-Provider/Admin' }
        @{ Log = 'Microsoft-Windows-AppXDeploymentServer/Operational' }
        @{ Log = 'Microsoft-Windows-Time-Service/Operational' }
    )
    $events = @()
    foreach ($source in $sources) {
        $filters = @()
        if ($source.All) { $filters += @{ LogName = $source.Log; StartTime = $Since } }
        else {
            if (-not $source.OnlyIds) { $filters += @{ LogName = $source.Log; Level = 1, 2, 3; StartTime = $Since } }
            if ($source.Ids) { $filters += @{ LogName = $source.Log; Id = $source.Ids; StartTime = $Since } }
        }
        foreach ($filter in $filters) {
            try { $events += Get-WinEvent -FilterHashtable $filter -MaxEvents $Max -ErrorAction Stop } catch { }
        }
    }
    $seen = @{}
    $rows = foreach ($entry in $events) {
        $key = '{0}|{1}' -f $entry.LogName, $entry.RecordId
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        [pscustomobject]@{
            Time    = $entry.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            Level   = $entry.LevelDisplayName
            LevelId = $entry.Level
            Log     = ($entry.LogName -replace '^Microsoft-Windows-', '')
            Id      = $entry.Id
            Message = Get-ShortText $entry.Message 500
        }
    }
    return @($rows | Sort-Object Time)
}

function Get-EventErrorCodes {
    param($Events)
    $counts = @{}
    foreach ($entry in $Events) {
        if ($entry.LevelId -notin 1, 2, 3) { continue }
        if ($entry.Log -like 'AppXDeploymentServer*') { continue }
        foreach ($match in [regex]::Matches([string]$entry.Message, '0x[0-9a-fA-F]{8}')) {
            $code = $match.Value.ToLower()
            if ($code -notmatch '^0x[89cd]') { continue }
            if ($counts.ContainsKey($code)) { $counts[$code]++ } else { $counts[$code] = 1 }
        }
    }
    $rows = foreach ($code in $counts.Keys) {
        [pscustomobject]@{ Code = $code; Count = $counts[$code]; Known = $script:KnownErrors.ContainsKey($code); Meaning = (Resolve-ErrorCode $code) -replace '^0x[0-9a-f]{8}\s*', '' }
    }
    return @($rows | Sort-Object Count -Descending)
}

function Test-TlsEndpoint {
    param([string]$HostName, [string]$Purpose, [int]$Port = 443, [int]$TimeoutMs = 5000, [switch]$TcpOnly)
    $result = [ordered]@{ Host = $HostName; Port = $Port; Purpose = $Purpose; Address = ''; Tcp = $false; Tls = $false; Ms = ''; Issuer = ''; Error = '' }
    try { $result.Address = ([System.Net.Dns]::GetHostAddresses($HostName) | Select-Object -First 1).IPAddressToString }
    catch {
        $result.Error = 'DNS: ' + $_.Exception.Message
        return [pscustomobject]$result
    }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $async = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($TimeoutMs)) { throw 'TCP connect timeout' }
        $client.EndConnect($async)
        $result.Tcp = $true
        $result.Ms = $watch.ElapsedMilliseconds
        if ($TcpOnly) {
            $result.Tls = 'n/a'
            return [pscustomobject]$result
        }
        $callback = [System.Net.Security.RemoteCertificateValidationCallback] { $true }
        $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, $callback)
        $ssl.AuthenticateAsClient($HostName, $null, [System.Security.Authentication.SslProtocols]::Tls12, $false)
        $certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $result.Tls = $true
        $result.Issuer = $certificate.Issuer
        $ssl.Dispose()
    }
    catch { $result.Error = Get-ShortText $_.Exception.Message 150 }
    finally { $client.Close() }
    return [pscustomobject]$result
}

function Get-NetworkState {
    $info = [ordered]@{}
    try {
        $adapters = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' -ErrorAction Stop
        $index = 0
        foreach ($adapter in $adapters) {
            $index++
            $info["Adapter$index"] = '{0} | IP {1} | GW {2} | DNS {3}' -f $adapter.Description, ($adapter.IPAddress -join ','), ($adapter.DefaultIPGateway -join ','), ($adapter.DNSServerSearchOrder -join ',')
        }
    }
    catch { }
    try { $info['WinHttpProxy'] = Get-ShortText ((& netsh.exe winhttp show proxy) -join ' ') 200 } catch { }

    try {
        $time = (& w32tm.exe /stripchart /computer:time.windows.com /samples:1 /dataonly 2>&1) -join ' '
        if ($time -match ',\s*([+-]\d+\.\d+)s') {
            $offset = [double]::Parse($matches[1], [Globalization.CultureInfo]::InvariantCulture)
            $info['TimeOffsetSeconds'] = [math]::Round($offset, 1)
            if ([math]::Abs($offset) -gt 300) {
                Add-Finding Error 'Network' "Device clock is off by $([math]::Round($offset)) seconds." 'Token and TLS validation fail with large clock skew. Fix time sync (UDP 123 to time.windows.com) or the firmware clock.'
            }
        }
        else {
            $info['TimeOffsetSeconds'] = 'No NTP answer'
            Add-Finding Warning 'Network' 'No NTP answer from time.windows.com.' 'UDP 123 may be blocked. Wrong time breaks sign-in and TPM attestation.'
        }
    }
    catch { }
    return $info
}

function Test-Endpoints {
    $targets = @(
        @{ Host = 'login.microsoftonline.com'; Purpose = 'Entra sign-in' }
        @{ Host = 'device.login.microsoftonline.com'; Purpose = 'Entra device auth' }
        @{ Host = 'enterpriseregistration.windows.net'; Purpose = 'Device registration' }
        @{ Host = 'ztd.dds.microsoft.com'; Purpose = 'Autopilot service' }
        @{ Host = 'cs.dds.microsoft.com'; Purpose = 'Autopilot service' }
        @{ Host = 'login.live.com'; Purpose = 'Autopilot / device identity' }
        @{ Host = 'enrollment.manage.microsoft.com'; Purpose = 'Intune enrollment' }
        @{ Host = 'manage.microsoft.com'; Purpose = 'Intune service' }
        @{ Host = 'dl.delivery.mp.microsoft.com'; Purpose = 'Windows Update / Delivery Optimization'; Port = 80; TcpOnly = $true }
        @{ Host = 'ekop.intel.com'; Purpose = 'TPM EK certificate (Intel)' }
        @{ Host = 'ekcert.spserv.microsoft.com'; Purpose = 'TPM EK certificate (Qualcomm)' }
        @{ Host = 'ftpm.amd.com'; Purpose = 'TPM EK certificate (AMD)' }
    )
    $knownIssuers = 'Microsoft|DigiCert|Baltimore|GlobalSign|Sectigo|USERTrust|Entrust|Amazon|Google|IdenTrust|Let.s Encrypt|GoDaddy|Intel|Advanced Micro|AMD|Qualcomm'
    $rows = @()
    foreach ($target in $targets) {
        $port = if ($target.Port) { $target.Port } else { 443 }
        $row = Test-TlsEndpoint -HostName $target.Host -Purpose $target.Purpose -Port $port -TcpOnly:([bool]$target.TcpOnly)
        $rows += $row
        $tpmOnly = $target.Purpose -like 'TPM*'
        if (-not $row.Tcp) {
            $severity = if ($tpmOnly) { 'Info' } else { 'Error' }
            Add-Finding $severity 'Network' "Cannot reach $($target.Host):$port ($($target.Purpose)). $($row.Error)" 'The test connects directly. If the network requires a proxy, compare with the WinHTTP proxy setting; otherwise open the endpoint in the firewall.'
        }
        elseif ($target.TcpOnly) { }
        elseif (-not $row.Tls) {
            Add-Finding Warning 'Network' "TLS handshake failed to $($target.Host) ($($target.Purpose)). $($row.Error)" 'Something on the path interferes with TLS.'
        }
        elseif ($row.Issuer -notmatch $knownIssuers) {
            Add-Finding Warning 'Network' "Unexpected certificate issuer for $($target.Host): $($row.Issuer)" 'Looks like TLS inspection. Microsoft requires these endpoints to be excluded from inspection.'
        }
    }
    return $rows
}

function Get-HybridJoinState {
    param([bool]$ProfileIsHybrid, $Device)
    $info = [ordered]@{}
    $info['ProfileIsHybrid'] = $ProfileIsHybrid
    $info['PartOfDomain'] = $Device['PartOfDomain']
    $info['Domain'] = $Device['Domain']
    if ($Device['PartOfDomain']) {
        try {
            $dc = (& nltest.exe "/dsgetdc:$($Device['Domain'])" 2>&1) -join ' '
            $info['DcLocator'] = Get-ShortText $dc 300
            if ($dc -notmatch 'DC:\s*\\\\') {
                Add-Finding Warning 'Hybrid' "No domain controller located for $($Device['Domain'])." 'User sign-in after hybrid join needs line of sight to a DC (LAN or pre-logon VPN), unless the profile skips the connectivity check.'
            }
        }
        catch { }
    }
    elseif ($ProfileIsHybrid) {
        Add-Finding Error 'Hybrid' 'Profile is hybrid join but the device is not domain joined.' 'Check the Domain Join profile assignment, the Intune Connector for AD (service, event log, OU delegation) and the ODJ events in the timeline.'
    }
    $netsetup = Join-Path $env:windir 'debug\NetSetup.LOG'
    if (Test-Path $netsetup) {
        $tail = Get-Content $netsetup -Tail 15 -ErrorAction SilentlyContinue
        $info['NetSetupTail'] = Get-ShortText ($tail -join ' | ') 1200
    }
    return $info
}

function Get-MiscState {
    $info = [ordered]@{}
    try {
        $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        $info['BitLocker'] = '{0}, {1}, {2}, protectors: {3}' -f $volume.ProtectionStatus, $volume.VolumeStatus, $volume.EncryptionMethod, (($volume.KeyProtector | ForEach-Object { $_.KeyProtectorType }) -join ',')
    }
    catch { }
    try {
        $do = @(Get-DeliveryOptimizationStatus -ErrorAction Stop)
        $http = ($do | Measure-Object -Property BytesFromHttp -Sum).Sum
        $peers = ($do | Measure-Object -Property BytesFromPeers -Sum).Sum
        $info['DeliveryOptimization'] = '{0} files, {1} MB from HTTP, {2} MB from peers' -f $do.Count, [math]::Round($http / 1MB), [math]::Round($peers / 1MB)
    }
    catch { }
    return $info
}

function Invoke-LogCollection {
    param([string]$Folder)
    New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    $imeLogs = Join-Path $env:ProgramData 'Microsoft\IntuneManagementExtension\Logs'
    if (Test-Path $imeLogs) { Copy-Item $imeLogs (Join-Path $Folder 'IME') -Recurse -Force -ErrorAction SilentlyContinue }
    foreach ($file in (Join-Path $env:windir 'debug\NetSetup.LOG'), (Join-Path $env:windir 'Panther\UnattendGC\setupact.log'), (Join-Path $env:windir 'Panther\setupact.log')) {
        if (Test-Path $file) { Copy-Item $file (Join-Path $Folder ((Split-Path $file -Parent | Split-Path -Leaf) + '_' + (Split-Path $file -Leaf))) -Force -ErrorAction SilentlyContinue }
    }
    & dsregcmd.exe /status 2>&1 | Out-File (Join-Path $Folder 'dsregcmd.txt')
    & mdmdiagnosticstool.exe -area 'Autopilot;DeviceEnrollment;DeviceProvisioning;TPM' -cab (Join-Path $Folder 'MdmDiagnostics.cab') 2>&1 | Out-Null
    $logs = 'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin',
    'Microsoft-Windows-ModernDeployment-Diagnostics-Provider/Autopilot',
    'Microsoft-Windows-ModernDeployment-Diagnostics-Provider/ManagementService',
    'Microsoft-Windows-User Device Registration/Admin',
    'Microsoft-Windows-AAD/Operational',
    'Microsoft-Windows-Shell-Core/Operational',
    'Microsoft-Windows-Provisioning-Diagnostics-Provider/Admin'
    foreach ($log in $logs) {
        $target = Join-Path $Folder (($log -replace '[/ ]', '_') + '.evtx')
        & wevtutil.exe epl $log $target /ow:true 2>&1 | Out-Null
    }
    $keys = @{
        'Enrollments'              = 'HKLM\SOFTWARE\Microsoft\Enrollments'
        'Provisioning'             = 'HKLM\SOFTWARE\Microsoft\Provisioning'
        'EnrollmentStatusTracking' = 'HKLM\SOFTWARE\Microsoft\Windows\Autopilot\EnrollmentStatusTracking'
        'IntuneManagementExtension' = 'HKLM\SOFTWARE\Microsoft\IntuneManagementExtension'
        'EnterpriseDesktopAppManagement' = 'HKLM\SOFTWARE\Microsoft\EnterpriseDesktopAppManagement'
    }
    foreach ($name in $keys.Keys) {
        & reg.exe export $keys[$name] (Join-Path $Folder "$name.reg") /y 2>&1 | Out-Null
    }
}

function ConvertTo-HtmlSection {
    param([string]$Title, $Data)
    $html = '<h2>{0}</h2>' -f [System.Net.WebUtility]::HtmlEncode($Title)
    if ($null -eq $Data -or @($Data).Count -eq 0) { return $html + '<p>No data</p>' }
    if ($Data -is [System.Collections.IDictionary]) {
        $Data = foreach ($key in $Data.Keys) { [pscustomobject]@{ Name = $key; Value = [string]$Data[$key] } }
    }
    return $html + (($Data | ConvertTo-Html -Fragment) -join "`n")
}

function Show-ReportWindow {
    param($Report, $Titles)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "DiagVice - $env:COMPUTERNAME"
    $form.Width = 1200
    $form.Height = 750
    $form.StartPosition = 'CenterScreen'
    $form.TopMost = $true
    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    foreach ($key in $Titles.Keys) {
        if (-not $Report.Contains($key)) { continue }
        $data = $Report[$key]
        if ($data -is [System.Collections.IDictionary]) {
            $data = foreach ($name in $data.Keys) { [pscustomobject]@{ Name = $name; Value = [string]$data[$name] } }
        }
        $rows = @($data)
        $page = New-Object System.Windows.Forms.TabPage
        $page.Text = '{0} ({1})' -f $Titles[$key], $rows.Count
        $grid = New-Object System.Windows.Forms.DataGridView
        $grid.Dock = 'Fill'
        $grid.ReadOnly = $true
        $grid.AllowUserToAddRows = $false
        $grid.RowHeadersVisible = $false
        $grid.SelectionMode = 'FullRowSelect'
        $grid.AutoSizeColumnsMode = 'Fill'
        $grid.AutoSizeRowsMode = 'DisplayedCells'
        $grid.DefaultCellStyle.WrapMode = 'True'
        if ($key -eq 'Findings') {
            $grid.Add_DataBindingComplete({
                    foreach ($gridRow in $this.Rows) {
                        switch ([string]$gridRow.Cells['Severity'].Value) {
                            'Error' { $gridRow.DefaultCellStyle.BackColor = [System.Drawing.Color]::MistyRose }
                            'Warning' { $gridRow.DefaultCellStyle.BackColor = [System.Drawing.Color]::LemonChiffon }
                        }
                    }
                })
        }
        if ($rows.Count -gt 0) {
            $table = New-Object System.Data.DataTable
            $columns = @($rows[0].PSObject.Properties.Name)
            foreach ($column in $columns) { [void]$table.Columns.Add($column) }
            foreach ($row in $rows) {
                $values = foreach ($column in $columns) { [string]$row.$column }
                [void]$table.Rows.Add([object[]]@($values))
            }
            $grid.DataSource = $table
        }
        $page.Controls.Add($grid)
        $tabs.TabPages.Add($page)
    }
    $form.Controls.Add($tabs)
    [void]$form.ShowDialog()
}

function New-DiagWindow {
    param([string]$Title, [string]$Color, [string]$SubTitle, [string]$Credit, [string[]]$StepNames)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $form = New-Object System.Windows.Forms.Form
    $form.Text = $Title
    $form.ClientSize = New-Object System.Drawing.Size(780, 640)
    $form.StartPosition = 'CenterScreen'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.TopMost = $true
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $form.BackColor = [System.Drawing.Color]::White

    $header = New-Object System.Windows.Forms.Panel
    $header.Location = New-Object System.Drawing.Point(0, 0)
    $header.Size = New-Object System.Drawing.Size(780, 58)
    $header.BackColor = [System.Drawing.ColorTranslator]::FromHtml($Color)
    $titleLabel = New-Object System.Windows.Forms.Label
    $titleLabel.Text = $Title
    $titleLabel.ForeColor = [System.Drawing.Color]::White
    $titleLabel.Font = New-Object System.Drawing.Font('Segoe UI', 14)
    $titleLabel.Location = New-Object System.Drawing.Point(13, 6)
    $titleLabel.AutoSize = $true
    $subLabel = New-Object System.Windows.Forms.Label
    $subLabel.Text = $SubTitle
    $subLabel.ForeColor = [System.Drawing.Color]::White
    $subLabel.Location = New-Object System.Drawing.Point(16, 34)
    $subLabel.AutoSize = $true
    $creditLabel = New-Object System.Windows.Forms.Label
    $creditLabel.Text = $Credit
    $creditLabel.ForeColor = [System.Drawing.Color]::White
    $creditLabel.TextAlign = 'TopRight'
    $creditLabel.Location = New-Object System.Drawing.Point(480, 12)
    $creditLabel.Size = New-Object System.Drawing.Size(285, 36)
    $header.Controls.AddRange(@($titleLabel, $subLabel, $creditLabel))
    $form.Controls.Add($header)

    $stepLabels = @()
    $y = 72
    foreach ($name in $StepNames) {
        $label = New-Object System.Windows.Forms.Label
        $label.Text = '{0}  {1}' -f [char]0x25CB, $name
        $label.ForeColor = [System.Drawing.Color]::Gray
        $label.Location = New-Object System.Drawing.Point(15, $y)
        $label.Size = New-Object System.Drawing.Size(225, 20)
        $form.Controls.Add($label)
        $stepLabels += $label
        $y += 22
    }

    $detail = New-Object System.Windows.Forms.TextBox
    $detail.Multiline = $true
    $detail.ReadOnly = $true
    $detail.ScrollBars = 'Vertical'
    $detail.BackColor = [System.Drawing.Color]::White
    $detail.Location = New-Object System.Drawing.Point(250, 348)
    $detail.Size = New-Object System.Drawing.Size(515, 78)
    $detail.Text = 'Select a finding to see the recommendation.'

    $list = New-Object System.Windows.Forms.ListView
    $list.View = 'Details'
    $list.FullRowSelect = $true
    $list.HideSelection = $false
    $list.MultiSelect = $false
    $list.ShowItemToolTips = $true
    $list.Location = New-Object System.Drawing.Point(250, 72)
    $list.Size = New-Object System.Drawing.Size(515, 270)
    [void]$list.Columns.Add('Severity', 70)
    [void]$list.Columns.Add('Area', 80)
    [void]$list.Columns.Add('Finding', 340)
    $list.Tag = $detail
    $list.Add_SelectedIndexChanged({
            if ($this.SelectedItems.Count -gt 0) { $this.Tag.Text = [string]$this.SelectedItems[0].Tag }
        })

    $progress = New-Object System.Windows.Forms.ProgressBar
    $progress.Location = New-Object System.Drawing.Point(15, 438)
    $progress.Size = New-Object System.Drawing.Size(750, 10)
    $progress.Maximum = [math]::Max(1, $StepNames.Count)

    $status = New-Object System.Windows.Forms.Label
    $status.Location = New-Object System.Drawing.Point(15, 454)
    $status.Size = New-Object System.Drawing.Size(750, 20)
    $status.Text = 'Starting...'

    $log = New-Object System.Windows.Forms.TextBox
    $log.Multiline = $true
    $log.ReadOnly = $true
    $log.ScrollBars = 'Vertical'
    $log.BackColor = [System.Drawing.Color]::White
    $log.Font = New-Object System.Drawing.Font('Consolas', 8.5)
    $log.Location = New-Object System.Drawing.Point(15, 478)
    $log.Size = New-Object System.Drawing.Size(750, 104)

    $buttons = @{}
    $x = 15
    foreach ($text in 'Open report', 'All details', 'Collect logs', 'Close') {
        $button = New-Object System.Windows.Forms.Button
        $button.Text = $text
        $button.Size = New-Object System.Drawing.Size(150, 30)
        if ($text -eq 'Close') { $x = 615 }
        $button.Location = New-Object System.Drawing.Point($x, 596)
        $button.Enabled = ($text -eq 'Close')
        $form.Controls.Add($button)
        $buttons[$text] = $button
        $x += 160
    }
    $buttons['Close'].Add_Click({ $this.FindForm().Close() })

    $form.Controls.AddRange(@($list, $detail, $progress, $status, $log))
    $form.Show()
    [System.Windows.Forms.Application]::DoEvents()

    return @{
        Form = $form; StepLabels = $stepLabels; StepNames = $StepNames; List = $list; Detail = $detail
        Progress = $progress; Status = $status; Log = $log; Buttons = $buttons; Accent = $header.BackColor
    }
}

function Set-DiagStep {
    param($Ui, [int]$Index, [string]$State)
    if ($Ui.Form.IsDisposed) { return }
    $label = $Ui.StepLabels[$Index]
    $name = $Ui.StepNames[$Index]
    switch ($State) {
        'active' {
            $label.Text = '{0}  {1}' -f [char]0x25B6, $name
            $label.ForeColor = $Ui.Accent
            $Ui.Status.Text = "Checking: $name..."
        }
        'done' {
            $label.Text = '{0}  {1}' -f [char]0x2713, $name
            $label.ForeColor = [System.Drawing.Color]::FromArgb(16, 124, 16)
            $Ui.Progress.Value = [math]::Min($Ui.Progress.Maximum, $Index + 1)
        }
        'failed' {
            $label.Text = '{0}  {1}' -f [char]0x2715, $name
            $label.ForeColor = [System.Drawing.Color]::Firebrick
            $Ui.Progress.Value = [math]::Min($Ui.Progress.Maximum, $Index + 1)
        }
    }
    [System.Windows.Forms.Application]::DoEvents()
}

function Add-DiagLog {
    param($Ui, [string]$Text)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.Log.AppendText(('{0}  {1}' -f (Get-Date -Format 'HH:mm:ss'), $Text) + "`r`n")
    [System.Windows.Forms.Application]::DoEvents()
}

# Main

$ScriptVersion = '1.1.0'
$ScriptAuthor = 'Daniel L. Baldissera'
$BrandTitle = 'DiagVice'
$BrandColor = '#0067b8'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Add-Finding Warning 'Script' 'Not running elevated.' 'TPM, BitLocker, some registry keys and event logs will be incomplete. Run from an elevated prompt.'
}

$since = (Get-Date).AddDays(-$Days)
$report = [ordered]@{}
$report['Generated'] = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
$report['Tool'] = "DiagVice $ScriptVersion by $ScriptAuthor"
$device = [ordered]@{}
$autopilot = [ordered]@{}
$join = [ordered]@{}
$appNames = @{}
$events = @()
$errorCodes = @()
$selfDeploying = $false
$profileIsHybrid = $false

# Each step is dot-sourced below so its variables land in script scope.
$steps = @(
    @{ Name = 'Device'; Action = {
            $device = Get-DeviceInfo
            $report['Device'] = $device
        }
    }
    @{ Name = 'Autopilot profile'; Action = {
            $autopilot = Get-AutopilotProfile
            $report['AutopilotProfile'] = $autopilot
            $selfDeploying = [bool]$autopilot['Derived.SelfDeploying']
            $profileIsHybrid = ($autopilot['Derived.JoinType'] -eq 'Hybrid Entra join')
        }
    }
    @{ Name = 'Join state'; Action = {
            $join = Get-JoinState
            $report['JoinState'] = $join
            if ($join['DeviceAuthStatus'] -and $join['DeviceAuthStatus'] -notmatch 'SUCCESS') {
                Add-Finding Warning 'Join' "DeviceAuthStatus is $($join['DeviceAuthStatus'])." 'The device object is missing, disabled or not yet synced in Entra ID.'
            }
            if ($join['AzureAdJoined'] -eq 'NO' -and $join['DomainJoined'] -eq 'YES') {
                Add-Finding Warning 'Join' 'Device is domain joined but not yet hybrid Entra joined.' 'Hybrid join completes after Entra Connect syncs the computer object. Check the User Device Registration log and that the OU is in sync scope.'
            }
        }
    }
    @{ Name = 'Hybrid join'; Action = { $report['Hybrid'] = Get-HybridJoinState -ProfileIsHybrid $profileIsHybrid -Device $device } }
    @{ Name = 'TPM'; Action = { $report['Tpm'] = Get-TpmInfo -AttestationRequired $selfDeploying } }
    @{ Name = 'MDM enrollment'; Action = {
            $unmanaged = ($join['AzureAdJoined'] -eq 'NO' -and $join['DomainJoined'] -eq 'NO' -and -not $autopilot.Contains('CloudAssignedTenantId'))
            $report['MdmEnrollment'] = @(Get-MdmEnrollment -Unmanaged $unmanaged)
        }
    }
    @{ Name = 'Enrollment Status Page'; Action = {
            $report['EspCategories'] = @(Get-EspCategoryStatus)
            $appNames = Get-ImeAppNames
            $report['EspTracking'] = @(Get-EspTracking -NameMap $appNames)
            $report['EspExpectedItems'] = @(Get-EspExpectedItems)
        }
    }
    @{ Name = 'Apps and scripts'; Action = {
            $report['Ime'] = Get-ImeStatus
            $report['Win32Apps'] = @(Get-Win32AppState -NameMap $appNames)
            $report['MsiApps'] = @(Get-MsiAppState)
            $report['Scripts'] = @(Get-ScriptState)
            $report['ImeLogErrors'] = @(Get-ImeLogErrors)
        }
    }
    @{ Name = 'Network and time'; Network = $true; Action = { $report['Network'] = Get-NetworkState } }
    @{ Name = 'Endpoints and TLS'; Network = $true; Action = { $report['Endpoints'] = @(Test-Endpoints) } }
    @{ Name = 'BitLocker and delivery'; Action = { $report['Misc'] = Get-MiscState } }
    @{ Name = 'Event logs'; Action = {
            $events = @(Get-DiagEvents -Since $since -Max $MaxEventsPerLog)
            $report['Events'] = @($events | Select-Object Time, Level, Log, Id, Message)
            $errorCodes = @(Get-EventErrorCodes -Events $events)
            $report['EventErrorCodes'] = $errorCodes
            foreach ($code in ($errorCodes | Select-Object -First 5)) {
                $severity = if ($code.Known) { 'Warning' } else { 'Info' }
                Add-Finding $severity 'Events' "Error code $($code.Code) seen $($code.Count) time(s) in event logs. $($code.Meaning)" 'Find the code in the event timeline to see which component reported it.'
            }
        }
    }
)
if ($SkipNetwork) { $steps = @($steps | Where-Object { -not $_.Network }) }

$ui = $null
if ($Gui) {
    try {
        $serial = ''
        try { $serial = (Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop).SerialNumber } catch { }
        $ui = New-DiagWindow -Title $BrandTitle -Color $BrandColor -SubTitle ('{0}   Serial number: {1}' -f $env:COMPUTERNAME, $serial) -Credit ("Version $ScriptVersion`r`n$ScriptAuthor") -StepNames @($steps | ForEach-Object { $_.Name })
    }
    catch {
        Write-Warning "Could not open the window, continuing in the console: $($_.Exception.Message)"
        $ui = $null
    }
}

$stepIndex = 0
foreach ($step in $steps) {
    $before = $script:Findings.Count
    if ($ui) { Set-DiagStep $ui $stepIndex 'active' }
    else { Write-Progress -Activity $BrandTitle -Status $step.Name -PercentComplete (100 * $stepIndex / $steps.Count) }
    $state = 'done'
    try { . $step.Action }
    catch {
        $state = 'failed'
        Add-Finding Warning 'Script' "The check '$($step.Name)' stopped with an error: $($_.Exception.Message)" 'The other checks are unaffected. Report this as a script bug.'
    }
    if ($ui) {
        Set-DiagStep $ui $stepIndex $state
        Add-DiagLog $ui ('{0}: {1} finding(s)' -f $step.Name, ($script:Findings.Count - $before))
    }
    $stepIndex++
}
if (-not $ui) { Write-Progress -Activity $BrandTitle -Completed }

$order = @{ Error = 0; Warning = 1; Info = 2 }
$findings = @($script:Findings | Sort-Object { $order[$_.Severity] }, Area)
$report['Findings'] = $findings

# Console output

Write-Section 'Device' $device
Write-Section 'Autopilot profile' $autopilot
Write-Section 'Join state (dsregcmd)' $join
Write-Section 'Hybrid join' $report['Hybrid']
Write-Section 'TPM' $report['Tpm']
Write-Section 'MDM enrollment' $report['MdmEnrollment'] -AsList
Write-Section 'ESP categories' ($report['EspCategories'] | Select-Object Category, State, Succeeded)
Write-Section 'ESP tracked items' ($report['EspTracking'] | Select-Object Item, State)
Write-Section 'Intune Management Extension' $report['Ime']
Write-Section 'Win32 apps' ($report['Win32Apps'] | Select-Object Name, Context, Enforcement, ErrorCode)
Write-Section 'MSI (LOB) apps' ($report['MsiApps'] | Select-Object Name, ProductCode, Status, LastError)
Write-Section 'Platform scripts' ($report['Scripts'] | Select-Object ScriptId, Result, ErrorCode)
Write-Section 'IME log errors (latest 10)' ($report['ImeLogErrors'] | Select-Object -Last 10)
if (-not $SkipNetwork) {
    Write-Section 'Network' $report['Network']
    Write-Section 'Endpoints' ($report['Endpoints'] | Select-Object Host, Port, Tcp, Tls, Ms, Error)
}
Write-Section 'Other' $report['Misc']
Write-Section 'Event timeline, warnings and errors (latest 25)' ($events | Where-Object { $_.LevelId -in 1, 2, 3 } | Select-Object -Last 25 | Select-Object Time, Log, Id, Message)
Write-Section 'Error codes in events' $errorCodes

Write-Host ''
Write-Host 'Findings'
if ($findings.Count -eq 0) { Write-Host '  No problems detected.' }
foreach ($finding in $findings) {
    $color = switch ($finding.Severity) { 'Error' { 'Red' } 'Warning' { 'Yellow' } default { 'Gray' } }
    Write-Host ('  [{0}] {1}: {2}' -f $finding.Severity.ToUpper(), $finding.Area, $finding.Message) -ForegroundColor $color
    if ($finding.Recommendation) { Write-Host ('      {0}' -f $finding.Recommendation) }
}

# Reports

$titles = [ordered]@{
    Findings = 'Findings'; Device = 'Device'; AutopilotProfile = 'Autopilot profile'; JoinState = 'Join state (dsregcmd)'
    Hybrid = 'Hybrid join'; Tpm = 'TPM'; MdmEnrollment = 'MDM enrollment'; EspCategories = 'ESP categories'
    EspTracking = 'ESP tracked items'; EspExpectedItems = 'ESP expected items'; Ime = 'Intune Management Extension'
    Win32Apps = 'Win32 apps'; MsiApps = 'MSI (LOB) apps'; Scripts = 'Platform scripts'; ImeLogErrors = 'IME log errors'
    Network = 'Network'; Endpoints = 'Endpoints'; Misc = 'Other'; EventErrorCodes = 'Error codes in events'; Events = 'Event timeline'
}

$stamp =Get-Date -Format 'yyyyMMdd-HHmmss'
$baseName = '{0}_{1}' -f $env:COMPUTERNAME, $stamp
try {
    New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop | Out-Null
    $jsonPath = Join-Path $OutputPath "$baseName.json"
    $htmlPath = Join-Path $OutputPath "$baseName.html"
    $report | ConvertTo-Json -Depth 6 | Out-File -FilePath $jsonPath -Encoding utf8

    $body = '<h1>DiagVice: {0}</h1><p>{1}<br>{2}</p>' -f [System.Net.WebUtility]::HtmlEncode($env:COMPUTERNAME), $report['Generated'], $report['Tool']
    foreach ($key in $titles.Keys) {
        if ($report.Contains($key)) { $body += ConvertTo-HtmlSection -Title $titles[$key] -Data $report[$key] }
    }
    $style = 'body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;margin:24px}h2{margin-top:28px;border-bottom:1px solid #ccc}table{border-collapse:collapse}td,th{border:1px solid #ddd;padding:3px 8px;text-align:left;vertical-align:top}th{background:#f3f3f3}'
    "<!DOCTYPE html><html><head><meta charset='utf-8'><title>DiagVice</title><style>$style</style></head><body>$body</body></html>" |
        Out-File -FilePath $htmlPath -Encoding utf8

    Write-Host ''
    Write-Host "Report: $htmlPath"
    Write-Host "JSON:   $jsonPath"

    if ($Collect) {
        $collectFolder = Join-Path $OutputPath "$baseName-logs"
        Invoke-LogCollection -Folder $collectFolder
        Copy-Item $jsonPath, $htmlPath $collectFolder -Force
        $zipPath = "$collectFolder.zip"
        Compress-Archive -Path (Join-Path $collectFolder '*') -DestinationPath $zipPath -Force
        Write-Host "Logs:   $zipPath"
    }
}
catch {
    Write-Warning "Could not write reports to $OutputPath : $($_.Exception.Message)"
}

if ($ui -and $ui.Form.IsDisposed) {
    Write-Host 'The window was closed before the checks finished. The results are in the console and the report.'
}
elseif ($ui) {
    foreach ($finding in $findings) {
        $item = New-Object System.Windows.Forms.ListViewItem($finding.Severity)
        [void]$item.SubItems.Add($finding.Area)
        [void]$item.SubItems.Add($finding.Message)
        $item.Tag = $finding.Message + "`r`n`r`n" + $finding.Recommendation
        $item.ToolTipText = $finding.Message
        switch ($finding.Severity) {
            'Error' { $item.BackColor = [System.Drawing.Color]::MistyRose }
            'Warning' { $item.BackColor = [System.Drawing.Color]::LemonChiffon }
        }
        [void]$ui.List.Items.Add($item)
    }
    $errorCount = @($findings | Where-Object { $_.Severity -eq 'Error' }).Count
    $warningCount = @($findings | Where-Object { $_.Severity -eq 'Warning' }).Count
    $ui.Status.Text = "Done. $errorCount error(s), $warningCount warning(s)."
    if ($findings.Count -eq 0) { $ui.Detail.Text = 'No problems detected.' }
    $reportExists = ($htmlPath -and (Test-Path $htmlPath))
    if ($reportExists) { Add-DiagLog $ui "Report: $htmlPath" }

    $ui.Buttons['Open report'].Add_Click({
            try { Start-Process $htmlPath -ErrorAction Stop }
            catch { Add-DiagLog $ui 'Could not open the report here. Use All details instead.' }
        })
    $ui.Buttons['All details'].Add_Click({ Show-ReportWindow -Report $report -Titles $titles })
    $ui.Buttons['Collect logs'].Add_Click({
            $this.Enabled = $false
            Add-DiagLog $ui 'Collecting logs, this takes a minute...'
            try {
                $folder = Join-Path $OutputPath "$baseName-logs"
                Invoke-LogCollection -Folder $folder
                Copy-Item $jsonPath, $htmlPath $folder -Force -ErrorAction SilentlyContinue
                $zip = $folder + '.zip'
                Compress-Archive -Path (Join-Path $folder '*') -DestinationPath $zip -Force
                Add-DiagLog $ui "Logs: $zip"
            }
            catch {
                Add-DiagLog $ui "Collection failed: $($_.Exception.Message)"
                $this.Enabled = $true
            }
        })
    $ui.Buttons['Open report'].Enabled = $reportExists
    $ui.Buttons['All details'].Enabled = $true
    $ui.Buttons['Collect logs'].Enabled = $true

    while ($ui.Form.Visible) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 50
    }
}

if ($PassThru) { [pscustomobject]$report }
