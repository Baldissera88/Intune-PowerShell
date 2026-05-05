<#
.SYNOPSIS
    Production-safe bulk assignment of Autopilot GroupTag with support for exact and prefix matching.

.DESCRIPTION
    This script connects to Microsoft Graph using App Registration (Client Credentials)
    and assigns a specified GroupTag to Windows Autopilot devices.

    It is designed for controlled and safe bulk operations and supports:

    - Exact serial number matching (full serial)
    - Prefix-based matching (bulk targeting)
    - Test mode (dry-run execution)
    - Production mode with controlled execution
    - Exclusion list (always ignored)
    - Limit-based processing for validation

    Matching behavior:
    - UseExactMatch = $true  → Only devices matching the full serial number are targeted
    - UseExactMatch = $false → Devices matching the serial prefix are targeted

    The script only targets devices WITHOUT an existing GroupTag unless modified.

    This ensures safe segmentation of Autopilot devices for Intune enrollment profiles,
    dynamic group assignment, and deployment staging scenarios.

.PARAMETER SerialFilter
    Defines the serial number or prefix used for targeting devices.

.PARAMETER UseExactMatch
    Controls matching mode:
    - $true  = exact serial match
    - $false = prefix match

.PARAMETER TestMode
    If enabled ($true), the script will simulate actions without making changes.

.PARAMETER MaxDevices
    Limits number of processed devices in TestMode for safety validation.

.REQUIREMENTS
    - Microsoft Graph PowerShell SDK
    - App Registration with:
        DeviceManagementServiceConfig.ReadWrite.All
    - Permissions to manage Windows Autopilot devices in Intune

.SECURITY NOTES
    - Client Secret is sensitive and should be stored securely (Key Vault recommended)
    - Avoid running in production without TestMode validation first
    - Ensure GroupTag strategy aligns with Intune dynamic group logic

.WARNING
    This script modifies Autopilot device metadata.
    Incorrect usage may impact Autopilot enrollment behavior and device assignment.

.EXAMPLE
    Test mode with prefix matching:
    $TestMode = $true
    $UseExactMatch = $false
    $SerialFilter = "ABCDEFG"

.EXAMPLE
    Production exact match:
    $TestMode = $false
    $UseExactMatch = $true
    $SerialFilter = "ABCDEFG"

.NOTES
    Author: Daniel Baldissera
    Company: Mansoft
    Version: 3.0
    Created: 2026-05-04
    Purpose: Autopilot GroupTag bulk assignment automation
#>

# ==============================
# CONFIG
# ==============================
$GroupTag = "FIX-GroupTag"

$SerialFilter   = ""
$UseExactMatch  = $false
$TestMode       = $true
$MaxDevices     = 200

# ==============================
# EXCLUSIONS
# ==============================
$ExcludeSerials = @(
    "AAAAAAAA",
    "BBBBBBBB",
    "CCCCCCCC",
    "DDDDDDDD",
    "EEEEEEEE",
    "FFFFFFFF"

)

# ==============================
# LOGGING
# ==============================
$LogPath = "C:\Windows\Logs\Autopilot-GroupTag-Bulk.log"

$LogFolder = Split-Path $LogPath
if (-not (Test-Path $LogFolder)) {
    New-Item -Path $LogFolder -ItemType Directory -Force | Out-Null
}

function Write-Log {
    param (
        [string]$Message,
        [string]$Level = "INFO"
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "$timestamp [$Level] $Message"

    Write-Output $line
    Add-Content -Path $LogPath -Value $line -Force
}

Write-Log "===================================="
Write-Log "Script started"
Write-Log "TestMode: $TestMode"
Write-Log "ExactMatch: $UseExactMatch"
Write-Log "Filter: $SerialFilter"
Write-Log "Excluded: $($ExcludeSerials -join ', ')"
Write-Log "===================================="

# ==============================
# CONNECT TO GRAPH
# ==============================
$ClientId     = "<Your-App-ClientId>"
$TenantId     = "<Your-TenantId>"
$ClientSecret = ConvertTo-SecureString "<Stored securely - e.g. Key Vault>" -AsPlainText -Force

$Credential = New-Object System.Management.Automation.PSCredential (
    $ClientId,
    $ClientSecret
)

try {
    Connect-MgGraph -TenantId $TenantId -ClientSecretCredential $Credential -NoWelcome | Out-Null
    Write-Log "Connected to Microsoft Graph"
}
catch {
    Write-Log "Graph connection failed: $($_.Exception.Message)" "ERROR"
    exit 1
}

# ==============================
# GET DEVICES
# ==============================
$devices = Get-AutopilotDevice | Where-Object {
    [string]::IsNullOrWhiteSpace($_.groupTag)
}

# ==============================
# FILTER (EXACT / PREFIX)
# ==============================
if ($SerialFilter -ne "") {

    if ($UseExactMatch) {
        $devices = $devices | Where-Object {
            $_.serialNumber -eq $SerialFilter
        }
    }
    else {
        $devices = $devices | Where-Object {
            $_.serialNumber -like "$SerialFilter*"
        }
    }
}

# ==============================
# EXCLUSION FILTER (NEW)
# ==============================
if ($ExcludeSerials.Count -gt 0) {

    $devices = $devices | Where-Object {
        $_.serialNumber -notin $ExcludeSerials
    }

    Write-Log "Excluded devices applied: $($ExcludeSerials -join ', ')" "INFO"
}

# ==============================
# TEST LIMIT
# ==============================
if ($TestMode) {
    $devices = $devices | Select-Object -First $MaxDevices
}

Write-Log "Devices selected: $($devices.Count)"

# ==============================
# PROCESS DEVICES
# ==============================
foreach ($device in $devices) {

    Write-Log "Processing: $($device.serialNumber)"

    try {
        if ($TestMode) {
            Write-Log "[TEST] Would set GroupTag '$GroupTag'" "TEST"
        }
        else {
            Set-AutopilotDevice -Id $device.id -GroupTag $GroupTag
            Write-Log "UPDATED: $($device.serialNumber)" "SUCCESS"
        }
    }
    catch {
        Write-Log "FAILED: $($device.serialNumber) - $($_.Exception.Message)" "ERROR"
    }
}

# ==============================
# CLEAN EXIT
# ==============================
Disconnect-MgGraph | Out-Null

Write-Log "Script completed"
Write-Log "===================================="