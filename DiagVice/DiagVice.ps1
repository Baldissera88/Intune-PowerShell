<#PSScriptInfo

.VERSION 1.3.1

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
1.3.1 Finds a failed Enrollment Status Page from the category state, lists earlier failed MDM
      English only: the other four languages were removed to keep the script small.
      enrollment attempts, flags a stale ESP failure on a device that has since enrolled, and
      reads IME logs that are in use so app names are resolved.
1.3.0 Save the log package to a USB drive, or send it to Azure Blob Storage with a write-only SAS
      (-UploadUrl or DiagVice.config.json).
1.2.0 The window is now the default; -Console gives console output only. Plain-language verdict
      with numbered steps, five phases, copy to ticket, a simple and a detailed window view,
      and five languages (da, en, de, fr, it).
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

    Gives a verdict in plain language with the steps to take, in Danish, English, German,
    French or Italian, and writes an HTML report, a JSON report and a plain-text summary for
    tickets to the output folder.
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

.PARAMETER Console
    Do not open the window; write everything to the console. The window is the default: it shows
    live progress per check, a verdict with the steps to take, the phases of the Autopilot flow,
    and buttons to copy a summary to a ticket, show details and collect logs. The console is also
    used automatically when the session is not interactive or the window cannot be opened.

.PARAMETER Gui
    Kept for compatibility. The window is already the default.

.PARAMETER Advanced
    Open the window with the details (findings list, log, report buttons) expanded.

.PARAMETER UploadUrl
    Azure Blob Storage container address with a SAS token, used by "Send to support" and by
    -Console -Collect. The SAS must be write-only (permissions c, w or a; no read, list or delete),
    https and not expired, otherwise upload is disabled. Can also be set as UploadUrl in a
    DiagVice.config.json next to the script or in the output folder. Never put the address in the script.

.PARAMETER Language
    Kept for compatibility. The tool is English only.

.PARAMETER PassThru
    Return the report object to the pipeline.

.EXAMPLE
    .\DiagVice.ps1

.EXAMPLE
    .\DiagVice.ps1 -Advanced

.EXAMPLE
    .\DiagVice.ps1 -Console -Collect -Days 2
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $env:ProgramData 'DiagVice'),
    [int]$Days = 7,
    [int]$MaxEventsPerLog = 200,
    [switch]$SkipNetwork,
    [switch]$Collect,
    [switch]$Console,
    [switch]$Gui,
    [switch]$Advanced,
    [string]$UploadUrl,
    [ValidateSet('auto', 'da', 'en', 'de', 'fr', 'it')][string]$Language = 'auto',
    [switch]$PassThru
)

$script:Findings = New-Object System.Collections.Generic.List[object]
$script:GuidPattern = '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'

$script:KnownErrors = @{
    '0x80180002' = 'MDM enrollment: device authentication failed'
    '0x80180005' = 'MDM enrollment: the management server refused or failed the request. With Autopilot often pre-provisioning or self-deploying on a profile that does not allow it, or a stale device record'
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

$script:Lang = 'en'
$script:LanguageCodes = @('en')
$script:LanguageNames = @('English')

# Lower number = more likely the root cause. Info findings and event codes come last.
$script:FindingPriority = @{
    'Network.ClockSkew'              = 10
    'Network.EndpointUnreachable'    = 12
    'Network.TlsFailed'              = 14
    'Network.TlsInspection'          = 16
    'Network.NoNtp'                  = 18
    'Tpm.SpecVersion'                = 20
    'Tpm.NoAttestation'              = 22
    'Tpm.NoEkCert'                   = 24
    'Tpm.NotPresent'                 = 26
    'Tpm.NotReady'                   = 28
    'Autopilot.NoProfile'            = 30
    'Autopilot.Disabled'             = 32
    'Hybrid.NotDomainJoined'         = 40
    'Join.DeviceAuth'                = 42
    'Join.DomainNotHybrid'           = 44
    'Hybrid.NoDc'                    = 46
    'Mdm.NotEnrolled'                = 50
    'Mdm.CertInvalid'                = 52
    'Mdm.NoTasks'                    = 54
    'Mdm.MultipleEnrollments'        = 56
    'Mdm.SyncStale'                  = 58
    'Mdm.AttemptsFailed'             = 51
    'Esp.StaleFailure'               = 59
    'Esp.CategoryFailed'             = 60
    'Esp.ItemFailed'                 = 62
    'Esp.ItemInProgress'             = 66
    'Apps.Win32Failed'               = 70
    'Apps.MsiFailed'                 = 72
    'Scripts.PlatformFailed'         = 80
    'Ime.ServiceNotRunning'          = 84
    'Device.LowDisk'                 = 90
    'Script.CheckFailed'             = 91
    'Script.NotElevated'             = 93
    'Events.KnownCode'               = 95
    'Ime.NotInstalled'               = 96
    'Mdm.Unmanaged'                  = 97
    'Device.PendingReboot'           = 98
    'Network.TpmEndpointUnreachable' = 99
    'Events.UnknownCode'             = 100
}

$script:Text = @{
    en = @{
        Ui = @{
            Running = 'Checking the device...'
            VerdictRed = 'A problem was found'
            VerdictYellow = 'Things to check'
            VerdictGreen = 'No problems found'
            VerdictGreenText = 'No errors or warnings were found. If the device still does not work as expected, send the report to second-line support.'
            VerdictUnmanaged = 'This device is not managed'
            DoNow = 'Do this now'
            PhaseProfile = 'Profile'
            PhaseJoin = 'Join'
            PhaseEnrollment = 'Enrollment'
            PhaseDeviceSetup = 'Device setup'
            PhaseUserSetup = 'User setup'
            StatusOk = 'OK'
            StatusFailed = 'Failed'
            StatusPending = 'Pending'
            StatusUnknown = 'Unknown'
            StatusStarting = 'Starting...'
            StatusChecking = 'Checking: {0}...'
            StatusDone = 'Done. {0} error(s), {1} warning(s).'
            SevError = 'Error'
            SevWarning = 'Warning'
            SevInfo = 'Info'
            ColSeverity = 'Severity'
            ColArea = 'Area'
            ColFinding = 'Finding'
            StepDevice = 'Device'
            StepAutopilot = 'Autopilot profile'
            StepJoin = 'Join state'
            StepHybrid = 'Hybrid join'
            StepTpm = 'TPM'
            StepMdm = 'MDM enrollment'
            StepEsp = 'Enrollment Status Page'
            StepApps = 'Apps and scripts'
            StepNetwork = 'Network and time'
            StepEndpoints = 'Endpoints and TLS'
            StepMisc = 'BitLocker and delivery'
            StepEvents = 'Event logs'
            BtnCopy = 'Copy to ticket'
            BtnShowDetails = 'Show details'
            BtnHideDetails = 'Hide details'
            BtnCollect = 'Collect logs'
            BtnClose = 'Close'
            BtnOpenReport = 'Open report'
            BtnAllDetails = 'All details'
            SelectFinding = 'Select a finding to see what to do.'
            NoFindings = 'No problems detected.'
            SerialNumber = 'Serial number'
            Version = 'Version'
            LogStepDone = '{0}: {1} finding(s)'
            LogReport = 'Report: {0}'
            LogTicketFile = 'Ticket text: {0}'
            LogOpenFailed = 'Could not open the report here. Use All details instead.'
            LogCollecting = 'Collecting logs, this takes a minute...'
            LogCollected = 'Logs: {0}'
            LogCollectFailed = 'Collection failed: {0}'
            LogCopied = 'The summary was copied to the clipboard.'
            LogCopyFailed = 'Could not copy to the clipboard: {0}'
            BtnUsb = 'Save to USB'
            BtnSend = 'Send to support'
            LogUsbNone = 'No USB drive found. Insert a USB drive and try again.'
            LogUsbSaved = 'Saved to USB: {0}'
            LogUsbFailed = 'Could not save to USB: {0}'
            LogSending = 'Sending logs to {0}...'
            LogSent = 'Sent to support: {0}'
            LogSendFailed = 'Could not send the logs: {0}'
            LogUploadRejected = 'Upload is disabled: {0}'
            UploadNotHttps = 'the upload address is not a valid https address.'
            UploadNotBlob = 'the upload address is not an Azure Blob Storage address.'
            UploadPermissions = 'the SAS must be write-only (permissions c, w or a) and signed.'
            UploadExpired = 'the SAS has expired.'
            ConsoleFindings = 'Findings'
            ConsolePhases = 'Phases'
            ConsoleWindowClosed = 'The window was closed before the checks finished. The results are in the console and the report.'
            ConsoleReport = 'Report'
            ConsoleJson = 'JSON'
            ConsoleTicket = 'Ticket text'
            ConsoleLogs = 'Logs'
            TicketTime = 'Date and time'
            TicketComputer = 'Computer'
            TicketModel = 'Model'
            TicketOsBuild = 'OS build'
            TicketPhases = 'Phases'
            TicketFindings = 'Errors and warnings'
            TicketNone = 'None'
            TicketReport = 'Report'
        }
        Findings = @{
            'Device.LowDisk' = @{
                Message = 'Only {0} GB are free on the system drive, which can make app installs fail.'
                Steps   = @(
                    'Free up space on the system drive until at least 10 GB are free.'
                    'Delete files that are not needed, then run the check again.'
                    'If it still fails, send the report to second-line support.'
                )
            }
            'Device.PendingReboot' = @{
                Message = 'A restart is pending ({0}).'
                Steps   = @(
                    'Restart the device when it is safe to do so, then run the check again. A pending restart can block MSI installs during the Enrollment Status Page.'
                )
            }
            'Tpm.NotPresent' = @{
                Message = 'No TPM was detected on this device.'
                Steps   = @(
                    'Open the firmware settings (BIOS/UEFI) and enable the TPM (fTPM or PTT).'
                    'Start the device again and run the check. A TPM is needed for self-deploying, pre-provisioning and Windows Hello key protection.'
                    'If the device has no TPM at all, send the report to second-line support.'
                )
            }
            'Tpm.NotReady' = @{
                Message = 'The TPM is present but not ready.'
                Steps   = @(
                    'Check the TPM settings in the firmware (BIOS/UEFI).'
                    'Clear the TPM in the firmware or in Windows Security, then restart the device and try again.'
                    'If it still fails, send the report to second-line support.'
                )
            }
            'Tpm.SpecVersion' = @{
                Message = 'The Autopilot profile requires TPM attestation, but the TPM version is {0}.'
                Steps   = @(
                    'Self-deploying and pre-provisioning need TPM 2.0.'
                    'Check in the firmware (BIOS/UEFI) whether the TPM can be switched to version 2.0.'
                    'If it cannot, send the report to second-line support. The device needs another deployment mode or another device.'
                )
            }
            'Tpm.NoAttestation' = @{
                Message = 'The TPM reports that it cannot do attestation.'
                Steps   = @(
                    'Update the TPM firmware and the BIOS/UEFI of the device.'
                    'Clear the TPM, then restart the device and try again.'
                    'Check that the device can reach the TPM certificate endpoints (Intel, AMD, Qualcomm). If it still fails, send the report to second-line support.'
                )
            }
            'Tpm.NoEkCert' = @{
                Message = 'No EK certificate was found in the TPM.'
                Steps   = @(
                    'Make sure the device is online. The EK certificate is fetched from the TPM manufacturer (Intel, AMD, Qualcomm) on first use.'
                    'Run the check again after a few minutes.'
                    'If it still fails, send the report to second-line support.'
                )
            }
            'Autopilot.NoProfile' = @{
                Message = 'No Autopilot profile was found on the device.'
                Steps   = @(
                    'Check that the device is connected to the internet early in OOBE.'
                    'In Intune, check that the hardware hash is registered and that a profile is assigned (status Assigned).'
                    'Restart the device and try again.'
                    'If it still fails, send the report to second-line support.'
                )
            }
            'Autopilot.Disabled' = @{
                Message = 'IsAutoPilotDisabled is set to 1, so the device did not get a profile from the Autopilot service.'
                Steps   = @(
                    'In Intune, check that the device is registered in Autopilot and has a profile assigned.'
                    'Make sure the device has internet access, then restart it and try again.'
                    'If it still fails, send the report to second-line support.'
                )
            }
            'Mdm.AttemptsFailed' = @{
                Message = 'MDM enrollment failed {0} time(s) with {1}. Latest attempt: {2}.'
                Steps   = @(
                    'Check in Intune that the user has an Intune license and is in the MDM user scope.'
                    'Check the enrollment restrictions, and look for an old device record with this serial number in Intune and Entra ID.'
                    'Send the report to second-line support.'
                )
            }
            'Esp.StaleFailure' = @{
                Message = 'The Enrollment Status Page stopped on an earlier failure ({0}), but the device has since been enrolled in Intune.'
                Steps   = @(
                    'The Enrollment Status Page does not continue from this state. Reset the device and start Autopilot again.'
                    'If the same error comes back on a clean attempt, check the Intune license, the enrollment restrictions and old device records for this serial number.'
                    'Send the report to second-line support.'
                )
            }
            'Esp.CategoryFailed' = @{
                Message = 'The Enrollment Status Page category {0} failed.'
                Steps   = @(
                    'Open "All details" and look at the ESP tracked items and the app lists for the item that failed.'
                    'Write down the name of the failing item.'
                    'Send the report to second-line support.'
                )
            }
            'Mdm.SyncStale' = @{
                Message = 'The last successful Intune sync was {0}.'
                Steps   = @(
                    'Make sure the device is online.'
                    'Start a sync: Settings, Accounts, Access work or school, select the account, Info, Sync.'
                    'If it still fails, send the report to second-line support.'
                )
            }
            'Mdm.CertInvalid' = @{
                Message = 'The Intune MDM certificate is {0} for enrollment {1}.'
                Steps   = @(
                    'The device cannot sync with Intune without a valid certificate and must be enrolled again.'
                    'Send the report to second-line support.'
                )
            }
            'Mdm.NoTasks' = @{
                Message = 'No EnterpriseMgmt scheduled tasks were found for enrollment {0}.'
                Steps   = @(
                    'The enrollment looks incomplete or damaged. Restart the device and run the check again.'
                    'If the tasks are still missing, send the report to second-line support.'
                )
            }
            'Mdm.Unmanaged' = @{
                Message = 'This device is not joined to Entra ID or a domain and is not enrolled in Intune.'
                Steps   = @(
                    'There is nothing to diagnose for enrollment on an unmanaged device.'
                    'If the device should be managed, make sure it is online in OOBE so the Autopilot profile can be downloaded, then run the check again.'
                )
            }
            'Mdm.NotEnrolled' = @{
                Message = 'No Intune MDM enrollment was found on the device.'
                Steps   = @(
                    'In Intune, check that the user has an Intune license and is allowed to enroll (MDM user scope, enrollment restrictions).'
                    'Restart the device and try again.'
                    'If it still fails, send the report to second-line support. They can check the DeviceManagement event log.'
                )
            }
            'Mdm.MultipleEnrollments' = @{
                Message = '{0} Intune enrollments were found on the device.'
                Steps   = @(
                    'Old enrollment entries from an earlier enrollment can break policy sync. Send the report to second-line support so they can be cleaned up.'
                )
            }
            'Esp.ItemFailed' = @{
                Message = 'The Enrollment Status Page item failed: {0}.'
                Steps   = @(
                    'Open "All details" and check the state of this item (path: {1}).'
                    'Look at the Win32 app list, the MSI app list and the IME log errors for the same item.'
                    'Send the report to second-line support.'
                )
            }
            'Esp.ItemInProgress' = @{
                Message = 'The Enrollment Status Page is still waiting for: {0}.'
                Steps   = @(
                    'Wait a few minutes. Large apps can take a long time to install.'
                    'If the Enrollment Status Page is still stuck after 15 minutes, send the report to second-line support. This item is what it is waiting for.'
                )
            }
            'Apps.MsiFailed' = @{
                Message = 'The MSI (LOB) app {1} ({0}) failed: {2}.'
                Steps   = @(
                    'Write down the error: {3}.'
                    'Check whether both MSI (LOB) apps and Win32 apps are assigned during setup. Mixing them during the Enrollment Status Page is a common cause of failures.'
                    'Send the report to second-line support.'
                )
            }
            'Apps.Win32Failed' = @{
                Message = 'The Win32 app {0} failed (enforcement state {2}).'
                Steps   = @(
                    'Write down the error: {3}.'
                    'Send the report to second-line support and mention the app id {1}.'
                )
            }
            'Scripts.PlatformFailed' = @{
                Message = 'The platform script {0} failed.'
                Steps   = @(
                    'Open "All details" and look at the platform scripts for the result details.'
                    'A failed script is not retried more than three times, so it will not fix itself.'
                    'Send the report to second-line support.'
                )
            }
            'Ime.ServiceNotRunning' = @{
                Message = 'The Intune Management Extension service is {0}.'
                Steps   = @(
                    'Win32 apps and scripts cannot run while the service is not running.'
                    'Start the service "Microsoft Intune Management Extension" in Services (services.msc) or restart the device.'
                    'If it stops again, send the report to second-line support.'
                )
            }
            'Ime.NotInstalled' = @{
                Message = 'The Intune Management Extension is not installed.'
                Steps   = @(
                    'This is normal if no Win32 apps, scripts or remediations are assigned to the device.'
                    'If some are assigned, wait for the next Intune sync and run the check again.'
                )
            }
            'Network.ClockSkew' = @{
                Message = 'The clock on this device is off by {0} seconds, which breaks sign-in and TLS.'
                Steps   = @(
                    'Correct the date, time and time zone in Settings, or in the BIOS/UEFI.'
                    'Make sure UDP port 123 to time.windows.com is not blocked.'
                    'Restart the device and run the check again.'
                )
            }
            'Network.NoNtp' = @{
                Message = 'There was no answer from the time server time.windows.com.'
                Steps   = @(
                    'Check that the date and time are correct. A wrong time breaks sign-in and TPM attestation.'
                    'Ask the network team to allow UDP port 123 to time.windows.com.'
                    'If it still fails, send the report to second-line support.'
                )
            }
            'Network.EndpointUnreachable' = @{
                Message = 'The device cannot reach {0}:{1} ({2}). {3}'
                Steps   = @(
                    'Check the network cable or Wi-Fi and that the internet works.'
                    'Ask the network team to open {0} on port {1} in the firewall.'
                    'The test connects directly without a proxy. If the network requires a proxy, or it still fails, send the report to second-line support.'
                )
            }
            'Network.TpmEndpointUnreachable' = @{
                Message = 'The TPM certificate endpoint {0} ({2}) cannot be reached. {3}'
                Steps   = @(
                    'This only matters if the Autopilot profile uses TPM attestation (self-deploying or pre-provisioning).'
                    'In that case, ask the network team to allow {0} on port {1}.'
                )
            }
            'Network.TlsFailed' = @{
                Message = 'The TLS handshake to {0} ({1}) failed. {2}'
                Steps   = @(
                    'Something on the network path interferes with TLS, for example a firewall or proxy that inspects traffic.'
                    'Ask the network team to exclude {0} from TLS inspection.'
                    'Check that the date and time are correct. If it still fails, send the report to second-line support.'
                )
            }
            'Network.TlsInspection' = @{
                Message = 'The certificate for {0} comes from an unexpected issuer: {1}.'
                Steps   = @(
                    'This looks like TLS inspection. Microsoft requires these endpoints to be excluded from inspection.'
                    'Ask the network team to exclude {0} from TLS inspection.'
                    'Send the report to second-line support.'
                )
            }
            'Hybrid.NoDc' = @{
                Message = 'No domain controller could be found for {0}.'
                Steps   = @(
                    'Connect the device to the company network (LAN or pre-logon VPN) and run the check again.'
                    'User sign-in after hybrid join needs a connection to a domain controller, unless the profile skips the connectivity check.'
                    'If it still fails, send the report to second-line support.'
                )
            }
            'Hybrid.NotDomainJoined' = @{
                Message = 'The profile is set to hybrid join, but the device is not joined to the domain.'
                Steps   = @(
                    'Connect the device to the company network (LAN or VPN) and try again.'
                    'Send the report to second-line support. They should check the Domain Join profile assignment, the Intune Connector for Active Directory (service, event log, OU permissions) and the ODJ events in the timeline.'
                )
            }
            'Join.DeviceAuth' = @{
                Message = 'The device authentication status is {0}.'
                Steps   = @(
                    'Wait a few minutes and run the check again.'
                    'Send the report to second-line support. They should check that the device object exists, is enabled and is synced in Entra ID.'
                )
            }
            'Join.DomainNotHybrid' = @{
                Message = 'The device is joined to the domain but not yet hybrid Entra joined.'
                Steps   = @(
                    'Wait a while and run the check again. Hybrid join completes after Entra Connect has synced the computer object.'
                    'If it still fails, send the report to second-line support. They should check that the OU is in the Entra Connect sync scope and look at the User Device Registration log.'
                )
            }
            'Events.KnownCode' = @{
                Message = 'The error code {0} was seen {1} time(s) in the event logs. {2}'
                Steps   = @(
                    'Open "All details" and find the code in the event timeline to see which component reported it.'
                    'Send the report to second-line support.'
                )
            }
            'Events.UnknownCode' = @{
                Message = 'The error code {0} was seen {1} time(s) in the event logs. {2}'
                Steps   = @(
                    'Open "All details" and find the code in the event timeline to see which component reported it.'
                    'Send the report to second-line support.'
                )
            }
            'Script.CheckFailed' = @{
                Message = 'The check "{0}" stopped with an error: {1}'
                Steps   = @(
                    'The other checks are not affected.'
                    'Send the report to second-line support. This is a bug in the tool.'
                )
            }
            'Script.NotElevated' = @{
                Message = 'The tool is not running as administrator.'
                Steps   = @(
                    'Close the tool and start it again from an elevated prompt (Run as administrator).'
                    'Without administrator rights the TPM, BitLocker, some registry keys and event logs are incomplete.'
                )
            }
        }
    }
}

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][ValidateSet('Error', 'Warning', 'Info')][string]$Severity,
        [Parameter(Mandatory)][string]$Area,
        [object[]]$Values = @()
    )
    $priority = 100
    if ($script:FindingPriority.ContainsKey($Id)) { $priority = $script:FindingPriority[$Id] }
    $script:Findings.Add([pscustomobject]@{
            Id       = $Id
            Severity = $Severity
            Area     = $Area
            Values   = @($Values)
            Priority = $priority
        })
}

function Get-UiText {
    param([string]$Key, [string]$Language = $script:Lang)
    foreach ($code in $Language, 'en') {
        if ($script:Text.ContainsKey($code)) {
            $table = $script:Text[$code].Ui
            if ($table.ContainsKey($Key)) { return [string]$table[$Key] }
        }
    }
    return $Key
}

function Resolve-DiagLanguage {
    param([string]$Requested)
    if ($Requested -and $Requested -ne 'auto' -and $script:Text.ContainsKey($Requested)) { return $Requested }
    $code = 'en'
    try { $code = (Get-UICulture).TwoLetterISOLanguageName } catch { }
    if ($script:Text.ContainsKey($code)) { return $code }
    return 'en'
}

function Get-FindingText {
    param($Finding, [string]$Language = $script:Lang)
    $entry = $null
    foreach ($code in $Language, 'en') {
        if ($null -eq $entry -and $script:Text.ContainsKey($code)) {
            $table = $script:Text[$code].Findings
            if ($table.ContainsKey($Finding.Id)) { $entry = $table[$Finding.Id] }
        }
    }
    if ($null -eq $entry) {
        return [pscustomobject]@{ Message = [string]$Finding.Id; Steps = [string[]]@() }
    }
    $values = @($Finding.Values)
    $message = [string]$entry.Message
    try { $message = ([string]$entry.Message -f $values).Trim() } catch { }
    $stepList = New-Object System.Collections.Generic.List[string]
    foreach ($template in @($entry.Steps)) {
        $text = [string]$template
        try { $text = ([string]$template -f $values).Trim() } catch { }
        $stepList.Add($text)
    }
    return [pscustomobject]@{ Message = $message; Steps = $stepList.ToArray() }
}

function Get-FindingRows {
    param($Findings, [string]$Language = $script:Lang)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($finding in @($Findings)) {
        if ($null -eq $finding) { continue }
        $text = Get-FindingText -Finding $finding -Language $Language
        $rows.Add([pscustomobject]@{
                Id       = $finding.Id
                Severity = $finding.Severity
                Area     = $finding.Area
                Priority = $finding.Priority
                Message  = $text.Message
                Steps    = $text.Steps
                Values   = @($finding.Values)
            })
    }
    return $rows.ToArray()
}

function ConvertTo-FindingTable {
    param($Rows)
    $table = New-Object System.Collections.Generic.List[object]
    foreach ($row in @($Rows)) {
        if ($null -eq $row) { continue }
        $table.Add([pscustomobject]@{
                Severity = $row.Severity
                Area     = $row.Area
                Message  = $row.Message
                Steps    = (@($row.Steps) -join ' | ')
            })
    }
    return $table.ToArray()
}

function Format-NumberedSteps {
    param([string[]]$Steps)
    $lines = New-Object System.Collections.Generic.List[string]
    $number = 1
    foreach ($entry in @($Steps)) {
        if ([string]::IsNullOrEmpty($entry)) { continue }
        $lines.Add(('{0}. {1}' -f $number, $entry))
        $number++
    }
    return ($lines -join "`r`n")
}

function Get-Verdict {
    param($Findings, [string]$Language = $script:Lang)
    $list = @($Findings | Where-Object { $null -ne $_ })
    $level = 'Green'
    $top = $null
    foreach ($severity in 'Error', 'Warning') {
        if ($null -eq $top) {
            $candidates = @($list | Where-Object { $_.Severity -eq $severity } | Sort-Object Priority, Area, Id)
            if ($candidates.Count -gt 0) {
                $top = $candidates[0]
                if ($severity -eq 'Error') { $level = 'Red' } else { $level = 'Yellow' }
            }
        }
    }
    $unmanaged = $list | Where-Object { $_.Id -eq 'Mdm.Unmanaged' } | Select-Object -First 1
    if ($unmanaged -and $level -ne 'Red') {
        $text = Get-FindingText -Finding $unmanaged -Language $Language
        return [pscustomobject]@{
            Level     = 'Green'
            Neutral   = $true
            FindingId = $unmanaged.Id
            Headline  = Get-UiText 'VerdictUnmanaged' $Language
            Message   = $text.Message
            Steps     = [string[]]@()
        }
    }
    if ($null -eq $top) {
        return [pscustomobject]@{
            Level     = 'Green'
            Neutral   = $false
            FindingId = ''
            Headline  = Get-UiText 'VerdictGreen' $Language
            Message   = Get-UiText 'VerdictGreenText' $Language
            Steps     = [string[]]@()
        }
    }
    $text = Get-FindingText -Finding $top -Language $Language
    $headlineKey = 'VerdictYellow'
    if ($level -eq 'Red') { $headlineKey = 'VerdictRed' }
    return [pscustomobject]@{
        Level     = $level
        Neutral   = $false
        FindingId = $top.Id
        Headline  = Get-UiText $headlineKey $Language
        Message   = $text.Message
        Steps     = $text.Steps
    }
}

function Test-FindingId {
    param($Findings, [string]$Pattern, [string]$Severity = '')
    foreach ($finding in @($Findings)) {
        if ($null -eq $finding) { continue }
        if ($finding.Id -like $Pattern -and ($Severity -eq '' -or $finding.Severity -eq $Severity)) { return $true }
    }
    return $false
}

function Get-PhaseStatus {
    param($Report, $Findings)
    $device = $Report['Device']
    $autopilot = $Report['AutopilotProfile']
    $join = $Report['JoinState']
    $hybrid = $Report['Hybrid']
    $mdm = @($Report['MdmEnrollment'] | Where-Object { $null -ne $_ })
    $categories = @($Report['EspCategories'] | Where-Object { $null -ne $_ })
    $tracking = @($Report['EspTracking'] | Where-Object { $null -ne $_ })
    $win32 = @($Report['Win32Apps'] | Where-Object { $null -ne $_ })
    $msi = @($Report['MsiApps'] | Where-Object { $null -ne $_ })

    # Profile
    $profileStatus = 'Pending'
    if ($null -eq $autopilot) { $profileStatus = 'Unknown' }
    else {
        $hasCache = $false
        foreach ($key in $autopilot.Keys) {
            if (([string]$key).StartsWith('Cache.')) { $hasCache = $true }
        }
        if ($autopilot.Contains('CloudAssignedTenantId') -or $hasCache) { $profileStatus = 'Ok' }
        elseif ((Test-FindingId $Findings 'Autopilot.NoProfile') -and "$($device['OOBEInProgress'])" -eq '1') { $profileStatus = 'Failed' }
    }

    # Join
    $joinStatus = 'Pending'
    $profileIsHybrid = ($null -ne $hybrid -and $hybrid['ProfileIsHybrid'] -eq $true)
    $azureJoined = ($null -ne $join -and $join['AzureAdJoined'] -eq 'YES')
    $domainJoined = ($null -ne $join -and $join['DomainJoined'] -eq 'YES')
    if ($azureJoined -and (-not $profileIsHybrid -or $domainJoined)) { $joinStatus = 'Ok' }
    elseif ((Test-FindingId $Findings 'Join.*' 'Error') -or (Test-FindingId $Findings 'Hybrid.*' 'Error')) { $joinStatus = 'Failed' }
    elseif ($null -eq $join -or $join.Count -eq 0) { $joinStatus = 'Unknown' }

    # Enrollment
    $enrollmentStatus = 'Pending'
    $intune = @($mdm | Where-Object { $_.ProviderID -eq 'MS DM Server' })
    $mdmError = Test-FindingId $Findings 'Mdm.*' 'Error'
    if ($intune.Count -gt 0 -and -not $mdmError) { $enrollmentStatus = 'Ok' }
    elseif ($mdmError) { $enrollmentStatus = 'Failed' }
    elseif ($null -eq $Report['MdmEnrollment']) { $enrollmentStatus = 'Unknown' }

    # Device setup
    $deviceFailed = $false
    $deviceSucceeded = $false
    foreach ($row in $categories) {
        if ("$($row.Category)" -like '*Device*') {
            if ($row.Succeeded -eq $false -and "$($row.State)" -match 'fail') { $deviceFailed = $true }
            if ($row.Succeeded -eq $true) { $deviceSucceeded = $true }
        }
    }
    foreach ($row in $win32) {
        if ($row.Context -eq 'Device' -and "$($row.Enforcement)" -like 'Error*') { $deviceFailed = $true }
    }
    foreach ($row in $msi) {
        if ($row.Context -eq 'S-1-5-18' -and "$($row.Status)" -match '^(Download failed|Enforcement failed)') { $deviceFailed = $true }
    }
    $trackingBusy = $false
    foreach ($row in $tracking) {
        if ("$($row.State)" -like 'Error*' -and "$($row.Path)" -like 'Device*') { $deviceFailed = $true }
        if ("$($row.State)" -like 'Error*' -or "$($row.State)" -like 'InProgress*') { $trackingBusy = $true }
    }
    $deviceStatus = 'Pending'
    if ($deviceFailed) { $deviceStatus = 'Failed' }
    elseif ($deviceSucceeded) { $deviceStatus = 'Ok' }
    elseif ($enrollmentStatus -eq 'Ok' -and -not $trackingBusy) { $deviceStatus = 'Ok' }

    # User setup
    $userFailed = $false
    $userSucceeded = $false
    foreach ($row in $categories) {
        if ("$($row.Category)" -like 'Account*' -or "$($row.Category)" -like 'User*') {
            if ($row.Succeeded -eq $false -and "$($row.State)" -match 'fail') { $userFailed = $true }
            if ($row.Succeeded -eq $true) { $userSucceeded = $true }
        }
    }
    $userStatus = 'Pending'
    if ($userFailed) { $userStatus = 'Failed' }
    elseif ($userSucceeded) { $userStatus = 'Ok' }
    elseif ($categories.Count -eq 0 -and $tracking.Count -eq 0) { $userStatus = 'Unknown' }

    $entries = @(
        @{ Key = 'Profile'; Status = $profileStatus }
        @{ Key = 'Join'; Status = $joinStatus }
        @{ Key = 'Enrollment'; Status = $enrollmentStatus }
        @{ Key = 'DeviceSetup'; Status = $deviceStatus }
        @{ Key = 'UserSetup'; Status = $userStatus }
    )
    $result = New-Object System.Collections.Generic.List[object]
    $failedSeen = $false
    foreach ($entry in $entries) {
        $status = $entry.Status
        if ($failedSeen) { $status = 'Pending' }
        if ($status -eq 'Failed') { $failedSeen = $true }
        $result.Add([pscustomobject]@{ Key = $entry.Key; Status = $status })
    }
    return $result.ToArray()
}

function Get-PhaseLine {
    param($Phases, [string]$Language = $script:Lang)
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($phase in @($Phases)) {
        if ($null -eq $phase) { continue }
        $name = Get-UiText ('Phase' + $phase.Key) $Language
        $status = Get-UiText ('Status' + $phase.Status) $Language
        $parts.Add(('{0}: {1}' -f $name, $status))
    }
    return ($parts -join ' | ')
}

function Get-PhaseGlyph {
    param([string]$Status)
    switch ($Status) {
        'Ok' { return [string][char]0x2713 }
        'Failed' { return [string][char]0x2715 }
        default { return [string][char]0x25CB }
    }
}

function Get-DeviceValue {
    param($Device, [string]$Name, [string]$Default = '')
    if ($null -ne $Device -and $Device.Contains($Name) -and $null -ne $Device[$Name]) { return [string]$Device[$Name] }
    return $Default
}

function Get-TicketText {
    param($Report, $Findings, $Phases, [string]$ReportPath, [string]$Language = $script:Lang)
    $device = $Report['Device']
    $verdict = Get-Verdict -Findings $Findings -Language $Language
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add([string]$Report['Tool'])
    $lines.Add(('{0}: {1}' -f (Get-UiText 'TicketTime' $Language), (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
    $lines.Add(('{0}: {1}' -f (Get-UiText 'TicketComputer' $Language), (Get-DeviceValue $device 'ComputerName' $env:COMPUTERNAME)))
    $lines.Add(('{0}: {1}' -f (Get-UiText 'SerialNumber' $Language), (Get-DeviceValue $device 'SerialNumber')))
    $lines.Add(('{0}: {1}' -f (Get-UiText 'TicketModel' $Language), (Get-DeviceValue $device 'Model')))
    $lines.Add(('{0}: {1}' -f (Get-UiText 'TicketOsBuild' $Language), (Get-DeviceValue $device 'OSBuild')))
    $lines.Add('')
    $lines.Add($verdict.Headline)
    $lines.Add($verdict.Message)
    $lines.Add('')
    $lines.Add(('{0}: {1}' -f (Get-UiText 'TicketPhases' $Language), (Get-PhaseLine -Phases $Phases -Language $Language)))
    if (@($verdict.Steps).Count -gt 0) {
        $lines.Add('')
        $lines.Add(('{0}:' -f (Get-UiText 'DoNow' $Language)))
        $lines.Add((Format-NumberedSteps $verdict.Steps))
    }
    $lines.Add('')
    $lines.Add(('{0}:' -f (Get-UiText 'TicketFindings' $Language)))
    $count = 0
    foreach ($finding in @($Findings)) {
        if ($null -eq $finding -or $finding.Severity -eq 'Info') { continue }
        $text = Get-FindingText -Finding $finding -Language $Language
        $word = (Get-UiText ('Sev' + $finding.Severity) $Language).ToUpper()
        $lines.Add(('[{0}] {1}: {2}' -f $word, $finding.Area, $text.Message))
        $count++
    }
    if ($count -eq 0) { $lines.Add((Get-UiText 'TicketNone' $Language)) }
    if ($ReportPath) {
        $lines.Add('')
        $lines.Add(('{0}: {1}' -f (Get-UiText 'TicketReport' $Language), $ReportPath))
    }
    return ($lines -join "`r`n")
}

function Write-ConsoleFindings {
    param($Findings, $Verdict, $Phases, [string]$Language = $script:Lang)
    $color = 'Green'
    if ($Verdict.Neutral) { $color = 'Gray' }
    elseif ($Verdict.Level -eq 'Red') { $color = 'Red' }
    elseif ($Verdict.Level -eq 'Yellow') { $color = 'Yellow' }
    Write-Host ''
    Write-Host (Get-UiText 'ConsoleFindings' $Language)
    Write-Host ('  {0}' -f $Verdict.Headline) -ForegroundColor $color
    Write-Host ('  {0}' -f $Verdict.Message)
    Write-Host ('  {0}: {1}' -f (Get-UiText 'ConsolePhases' $Language), (Get-PhaseLine -Phases $Phases -Language $Language))
    if (@($Verdict.Steps).Count -gt 0) {
        Write-Host ''
        Write-Host ('  {0}' -f (Get-UiText 'DoNow' $Language))
        $number = 1
        foreach ($entry in @($Verdict.Steps)) {
            Write-Host ('    {0}. {1}' -f $number, $entry)
            $number++
        }
    }
    Write-Host ''
    if (@($Findings).Count -eq 0) { Write-Host ('  {0}' -f (Get-UiText 'NoFindings' $Language)) }
    foreach ($finding in @($Findings)) {
        if ($null -eq $finding) { continue }
        $text = Get-FindingText -Finding $finding -Language $Language
        $word = (Get-UiText ('Sev' + $finding.Severity) $Language).ToUpper()
        $rowColor = switch ($finding.Severity) { 'Error' { 'Red' } 'Warning' { 'Yellow' } default { 'Gray' } }
        Write-Host ('  [{0}] {1}: {2}' -f $word, $finding.Area, $text.Message) -ForegroundColor $rowColor
        $number = 1
        foreach ($entry in @($text.Steps)) {
            Write-Host ('      {0}. {1}' -f $number, $entry)
            $number++
        }
    }
}

function ConvertTo-HtmlSummary {
    param($Verdict, $Phases, [string]$Language = $script:Lang)
    $class = 'ok'
    if ($Verdict.Neutral) { $class = 'neutral' }
    elseif ($Verdict.Level -eq 'Red') { $class = 'bad' }
    elseif ($Verdict.Level -eq 'Yellow') { $class = 'warn' }
    $html = "<div class='verdict $class'>"
    $html += '<h2>{0}</h2>' -f [System.Net.WebUtility]::HtmlEncode([string]$Verdict.Headline)
    $html += '<p>{0}</p>' -f [System.Net.WebUtility]::HtmlEncode([string]$Verdict.Message)
    $html += '<p>{0}</p>' -f [System.Net.WebUtility]::HtmlEncode((Get-PhaseLine -Phases $Phases -Language $Language))
    if (@($Verdict.Steps).Count -gt 0) {
        $html += '<p><b>{0}</b></p><ol>' -f [System.Net.WebUtility]::HtmlEncode((Get-UiText 'DoNow' $Language))
        foreach ($entry in @($Verdict.Steps)) { $html += '<li>{0}</li>' -f [System.Net.WebUtility]::HtmlEncode([string]$entry) }
        $html += '</ol>'
    }
    return $html + '</div>'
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
            Add-Finding -Id 'Device.LowDisk' -Severity Warning -Area 'Device' -Values @($freeGb)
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
        Add-Finding -Id 'Device.PendingReboot' -Severity Info -Area 'Device' -Values @(($pending -join ', '))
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
        Add-Finding -Id 'Tpm.NotPresent' -Severity Warning -Area 'TPM'
    }
    elseif ($info['Ready'] -eq $false) {
        Add-Finding -Id 'Tpm.NotReady' -Severity Warning -Area 'TPM'
    }
    if ($AttestationRequired) {
        if ($info['SpecVersion'] -and $info['SpecVersion'] -notmatch '^2\.0') {
            Add-Finding -Id 'Tpm.SpecVersion' -Severity Error -Area 'TPM' -Values @($info['SpecVersion'])
        }
        $capable = $info['tpmtool.Is Capable For Attestation']
        if ($capable -and $capable -match 'false') {
            Add-Finding -Id 'Tpm.NoAttestation' -Severity Error -Area 'TPM'
        }
        if ($info.Contains('EKManufacturerCerts') -and ($info['EKManufacturerCerts'] + $info['EKAdditionalCerts']) -eq 0) {
            Add-Finding -Id 'Tpm.NoEkCert' -Severity Warning -Area 'TPM'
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
        Add-Finding -Id 'Autopilot.NoProfile' -Severity Warning -Area 'Autopilot'
    }
    if ($values.Contains('IsAutoPilotDisabled') -and [int]$values['IsAutoPilotDisabled'] -eq 1) {
        Add-Finding -Id 'Autopilot.Disabled' -Severity Warning -Area 'Autopilot'
    }
    return $info
}

function Get-EspCategoryStatus {
    param([bool]$Enrolled)
    $values = Get-RegistryValues 'HKLM:\SOFTWARE\Microsoft\Provisioning\AutopilotSettings'
    $rows = @()
    foreach ($name in $values.Keys) {
        if ($name -notlike '*Category.Status') { continue }
        $category = $name -replace '\.Status$', ''
        $state = ''
        $failedKey = ''
        $failedText = ''
        try {
            $json = [string]$values[$name] | ConvertFrom-Json -ErrorAction Stop
            $state = [string]$json.categoryState
            foreach ($property in $json.PSObject.Properties) {
                if (-not $failedKey -and $property.Value -and [string]$property.Value.subcategoryState -eq 'failed') {
                    $failedKey = [string]$property.Name
                    $failedText = [string]$property.Value.subcategoryStatusText
                }
            }
        }
        catch { }
        $rows += [pscustomobject]@{
            Category   = $category
            State      = $state
            Succeeded  = ($state -eq 'succeeded')
            FailedStep = $failedText
            Raw        = Get-ShortText ([string]$values[$name]) 400
        }
        if ($state -eq 'failed') {
            $detail = $category
            if ($failedText) { $detail = '{0}: {1}' -f $category, $failedText }
            Add-Finding -Id 'Esp.CategoryFailed' -Severity Error -Area 'ESP' -Values @($detail)
            # The page keeps an old enrollment failure even when a later attempt enrolled the device.
            if ($Enrolled -and $failedKey -like '*MdmEnrollment*') {
                Add-Finding -Id 'Esp.StaleFailure' -Severity Error -Area 'ESP' -Values @($failedText)
            }
        }
    }
    return $rows
}

# Every MDM enrollment attempt that failed leaves a key with the error code and the time.
function Get-EnrollmentAttempts {
    $rows = @()
    $base = 'HKLM:\SOFTWARE\Microsoft\Provisioning\Diagnostics\Enrollment'
    if (-not (Test-Path $base)) { return $rows }
    foreach ($key in Get-ChildItem $base -ErrorAction SilentlyContinue) {
        $code = $key.GetValue('Error', $null)
        $failed = $false
        $errorText = ''
        if ($null -ne $code -and [int64]$code -ne 0) {
            $failed = $true
            $errorText = Resolve-ErrorCode $code
        }
        $rows += [pscustomobject]@{
            Time   = [string]$key.GetValue('Time', '')
            Failed = $failed
            Error  = $errorText
            Id     = $key.PSChildName
        }
    }
    return @($rows | Sort-Object Time)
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
                $syncTime = [datetime]::ParseExact([string]$lastSync, 'yyyyMMddTHHmmssZ', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None)
                $lastSyncText = $syncTime.ToString('yyyy-MM-dd HH:mm:ss')
                if ($provider -eq 'MS DM Server' -and $syncTime -lt (Get-Date).AddDays(-2)) {
                    Add-Finding -Id 'Mdm.SyncStale' -Severity Warning -Area 'MDM' -Values @($lastSyncText)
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
                Add-Finding -Id 'Mdm.CertInvalid' -Severity Error -Area 'MDM' -Values @($certState, $id)
            }
            if ($tasks -eq 0) {
                Add-Finding -Id 'Mdm.NoTasks' -Severity Warning -Area 'MDM' -Values @($id)
            }
        }
    }
    $intune = @($rows | Where-Object { $_.ProviderID -eq 'MS DM Server' })
    if ($intune.Count -eq 0 -and $Unmanaged) {
        Add-Finding -Id 'Mdm.Unmanaged' -Severity Info -Area 'MDM'
    }
    elseif ($intune.Count -eq 0) {
        Add-Finding -Id 'Mdm.NotEnrolled' -Severity Error -Area 'MDM'
    }
    elseif ($intune.Count -gt 1) {
        Add-Finding -Id 'Mdm.MultipleEnrollments' -Severity Warning -Area 'MDM' -Values @($intune.Count)
    }
    return $rows
}

# IME keeps its logs open for writing, so they must be opened with shared access.
function Read-SharedText {
    param([string]$Path)
    $share = [System.IO.FileShare]'ReadWrite, Delete'
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        $reader = New-Object System.IO.StreamReader($stream)
        return $reader.ReadToEnd()
    }
    finally { $stream.Dispose() }
}

function Get-ImeAppNames {
    $map = @{}
    $logDir = Join-Path $env:ProgramData 'Microsoft\IntuneManagementExtension\Logs'
    if (-not (Test-Path $logDir)) { return $map }
    $pattern = '"Id":"(' + $script:GuidPattern + ')","Name":"((?:[^"\\]|\\.)*)"'
    foreach ($file in Get-ChildItem $logDir -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(AppWorkload|IntuneManagementExtension)' }) {
        try {
            $text = Read-SharedText -Path $file.FullName
            foreach ($match in [regex]::Matches($text, $pattern)) {
                $map[$match.Groups[1].Value.ToLower()] = $match.Groups[2].Value
            }
        }
        catch { }
    }
    return $map
}

function Get-EspTracking {
    param([hashtable]$NameMap, [bool]$EspFailed)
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
            Add-Finding -Id 'Esp.ItemFailed' -Severity Error -Area 'ESP' -Values @($name, $relative)
        }
        elseif ([int]$state -eq 2 -and -not $EspFailed) {
            Add-Finding -Id 'Esp.ItemInProgress' -Severity Warning -Area 'ESP' -Values @($name)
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
                $appLabel = if ($display) { $display } else { $product.PSChildName }
                Add-Finding -Id 'Apps.MsiFailed' -Severity Error -Area 'Apps' -Values @($product.PSChildName, $appLabel, $statusText, (Resolve-ErrorCode $lastError))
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
                $appLabel = if ($name) { $name } else { $appId }
                Add-Finding -Id 'Apps.Win32Failed' -Severity Error -Area 'Apps' -Values @($appLabel, $appId, $enforcementState, (Resolve-ErrorCode $errorCode))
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
                Add-Finding -Id 'Scripts.PlatformFailed' -Severity Warning -Area 'Scripts' -Values @($scriptKey.PSChildName)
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
            Add-Finding -Id 'Ime.ServiceNotRunning' -Severity Warning -Area 'IME' -Values @([string]$service.Status)
        }
    }
    else {
        $info['Service'] = 'Not installed'
        Add-Finding -Id 'Ime.NotInstalled' -Severity Info -Area 'IME'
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
            $text = Read-SharedText -Path $file.FullName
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
                Add-Finding -Id 'Network.ClockSkew' -Severity Error -Area 'Network' -Values @([math]::Round($offset))
            }
        }
        else {
            $info['TimeOffsetSeconds'] = 'No NTP answer'
            Add-Finding -Id 'Network.NoNtp' -Severity Warning -Area 'Network'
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
            if ($tpmOnly) { Add-Finding -Id 'Network.TpmEndpointUnreachable' -Severity Info -Area 'Network' -Values @($target.Host, $port, $target.Purpose, $row.Error) }
            else { Add-Finding -Id 'Network.EndpointUnreachable' -Severity Error -Area 'Network' -Values @($target.Host, $port, $target.Purpose, $row.Error) }
        }
        elseif ($target.TcpOnly) { }
        elseif (-not $row.Tls) {
            Add-Finding -Id 'Network.TlsFailed' -Severity Warning -Area 'Network' -Values @($target.Host, $target.Purpose, $row.Error)
        }
        elseif ($row.Issuer -notmatch $knownIssuers) {
            Add-Finding -Id 'Network.TlsInspection' -Severity Warning -Area 'Network' -Values @($target.Host, $row.Issuer)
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
                Add-Finding -Id 'Hybrid.NoDc' -Severity Warning -Area 'Hybrid' -Values @($Device['Domain'])
            }
        }
        catch { }
    }
    elseif ($ProfileIsHybrid) {
        Add-Finding -Id 'Hybrid.NotDomainJoined' -Severity Error -Area 'Hybrid'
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
        if ($key -eq 'Findings') { $data = ConvertTo-FindingTable -Rows $data }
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

function Get-VerdictColor {
    param($Verdict)
    if ($Verdict.Neutral) { return [System.Drawing.Color]::Gray }
    switch ($Verdict.Level) {
        'Red' { return [System.Drawing.Color]::Firebrick }
        'Yellow' { return [System.Drawing.Color]::DarkOrange }
        default { return [System.Drawing.Color]::FromArgb(16, 124, 16) }
    }
}

function Get-PhaseColor {
    param([string]$Status)
    switch ($Status) {
        'Ok' { return [System.Drawing.Color]::FromArgb(16, 124, 16) }
        'Failed' { return [System.Drawing.Color]::Firebrick }
        default { return [System.Drawing.Color]::Gray }
    }
}

function New-DiagWindow {
    param(
        [string]$Title,
        [string]$Color,
        [string]$Computer,
        [string]$Serial,
        [string]$Version,
        [string]$Author,
        [string[]]$StepKeys,
        [bool]$Advanced = $false
    )
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $form = New-Object System.Windows.Forms.Form
    $form.Text = $Title
    $form.ClientSize = New-Object System.Drawing.Size(780, 430)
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
    $subLabel.ForeColor = [System.Drawing.Color]::White
    $subLabel.Location = New-Object System.Drawing.Point(16, 34)
    $subLabel.AutoSize = $true
    $creditLabel = New-Object System.Windows.Forms.Label
    $creditLabel.ForeColor = [System.Drawing.Color]::White
    $creditLabel.AutoSize = $false
    $creditLabel.TextAlign = 'TopRight'
    $creditLabel.Location = New-Object System.Drawing.Point(600, 10)
    $creditLabel.Size = New-Object System.Drawing.Size(165, 38)
    $combo = New-Object System.Windows.Forms.ComboBox
    $combo.Visible = $false
    $combo.DropDownStyle = 'DropDownList'
    $combo.Location = New-Object System.Drawing.Point(470, 17)
    $combo.Size = New-Object System.Drawing.Size(120, 24)
    foreach ($name in $script:LanguageNames) { [void]$combo.Items.Add($name) }
    $combo.SelectedIndex = [array]::IndexOf($script:LanguageCodes, $script:Lang)
    $combo.Add_SelectedIndexChanged({
            $state = $this.FindForm().Tag
            if ($state -and $this.SelectedIndex -ge 0) {
                $script:Lang = $script:LanguageCodes[$this.SelectedIndex]
                Update-DiagLanguage -Ui $state
            }
        })
    $header.Controls.AddRange(@($titleLabel, $subLabel, $combo, $creditLabel))
    $form.Controls.Add($header)

    $stepLabels = @()
    $y = 72
    foreach ($key in $StepKeys) {
        $label = New-Object System.Windows.Forms.Label
        $label.Location = New-Object System.Drawing.Point(15, $y)
        $label.Size = New-Object System.Drawing.Size(225, 20)
        $form.Controls.Add($label)
        $stepLabels += $label
        $y += 22
    }

    $verdictPanel = New-Object System.Windows.Forms.Panel
    $verdictPanel.Location = New-Object System.Drawing.Point(250, 72)
    $verdictPanel.Size = New-Object System.Drawing.Size(515, 80)
    $verdictPanel.BackColor = [System.Drawing.Color]::FromArgb(243, 243, 243)
    $verdictBar = New-Object System.Windows.Forms.Panel
    $verdictBar.Location = New-Object System.Drawing.Point(0, 0)
    $verdictBar.Size = New-Object System.Drawing.Size(10, 80)
    $verdictBar.BackColor = [System.Drawing.Color]::Gray
    $verdictHeadline = New-Object System.Windows.Forms.Label
    $verdictHeadline.AutoSize = $false
    $verdictHeadline.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 12)
    $verdictHeadline.Location = New-Object System.Drawing.Point(22, 6)
    $verdictHeadline.Size = New-Object System.Drawing.Size(485, 26)
    $verdictText = New-Object System.Windows.Forms.Label
    $verdictText.AutoSize = $false
    $verdictText.Location = New-Object System.Drawing.Point(22, 34)
    $verdictText.Size = New-Object System.Drawing.Size(485, 44)
    $verdictPanel.Controls.AddRange(@($verdictBar, $verdictHeadline, $verdictText))

    $phaseKeys = @('Profile', 'Join', 'Enrollment', 'DeviceSetup', 'UserSetup')
    $phasePanel = New-Object System.Windows.Forms.Panel
    $phasePanel.Location = New-Object System.Drawing.Point(250, 158)
    $phasePanel.Size = New-Object System.Drawing.Size(515, 22)
    $phaseLabels = @()
    $x = 0
    foreach ($key in $phaseKeys) {
        $label = New-Object System.Windows.Forms.Label
        $label.AutoSize = $false
        $label.AutoEllipsis = $true
        $label.Font = New-Object System.Drawing.Font('Segoe UI', 8.5)
        $label.Location = New-Object System.Drawing.Point($x, 0)
        $label.Size = New-Object System.Drawing.Size(103, 22)
        $label.TextAlign = 'MiddleLeft'
        $phasePanel.Controls.Add($label)
        $phaseLabels += $label
        $x += 103
    }

    $stepsHeading = New-Object System.Windows.Forms.Label
    $stepsHeading.AutoSize = $false
    $stepsHeading.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $stepsHeading.Location = New-Object System.Drawing.Point(250, 188)
    $stepsHeading.Size = New-Object System.Drawing.Size(515, 20)
    $stepsBox = New-Object System.Windows.Forms.TextBox
    $stepsBox.Multiline = $true
    $stepsBox.ReadOnly = $true
    $stepsBox.ScrollBars = 'Vertical'
    $stepsBox.BackColor = [System.Drawing.Color]::White
    $stepsBox.Location = New-Object System.Drawing.Point(250, 210)
    $stepsBox.Size = New-Object System.Drawing.Size(515, 126)

    $progress = New-Object System.Windows.Forms.ProgressBar
    $progress.Location = New-Object System.Drawing.Point(15, 346)
    $progress.Size = New-Object System.Drawing.Size(750, 10)
    $progress.Maximum = [math]::Max(1, @($StepKeys).Count)

    $status = New-Object System.Windows.Forms.Label
    $status.AutoSize = $false
    $status.Location = New-Object System.Drawing.Point(15, 360)
    $status.Size = New-Object System.Drawing.Size(750, 20)

    $buttons = @{}
    foreach ($entry in @(
            @{ Key = 'Copy'; X = 15 }
            @{ Key = 'Toggle'; X = 141 }
            @{ Key = 'Collect'; X = 267 }
            @{ Key = 'Usb'; X = 393 }
            @{ Key = 'Send'; X = 519 }
            @{ Key = 'Close'; X = 645 }
        )) {
        $button = New-Object System.Windows.Forms.Button
        $button.Size = New-Object System.Drawing.Size(120, 30)
        $button.Location = New-Object System.Drawing.Point($entry.X, 390)
        $button.AutoEllipsis = $true
        $button.Enabled = ($entry.Key -eq 'Toggle' -or $entry.Key -eq 'Close')
        if ($entry.Key -eq 'Send') { $button.Visible = $false }
        $form.Controls.Add($button)
        $buttons[$entry.Key] = $button
    }

    # Details area, shown below the simple view when expanded.
    $detailsPanel = New-Object System.Windows.Forms.Panel
    $detailsPanel.Location = New-Object System.Drawing.Point(0, 430)
    $detailsPanel.Size = New-Object System.Drawing.Size(780, 274)
    $detailsPanel.Visible = $false

    $detail = New-Object System.Windows.Forms.TextBox
    $detail.Multiline = $true
    $detail.ReadOnly = $true
    $detail.ScrollBars = 'Vertical'
    $detail.BackColor = [System.Drawing.Color]::White
    $detail.Location = New-Object System.Drawing.Point(15, 120)
    $detail.Size = New-Object System.Drawing.Size(750, 52)

    $list = New-Object System.Windows.Forms.ListView
    $list.View = 'Details'
    $list.FullRowSelect = $true
    $list.HideSelection = $false
    $list.MultiSelect = $false
    $list.ShowItemToolTips = $true
    $list.Location = New-Object System.Drawing.Point(15, 4)
    $list.Size = New-Object System.Drawing.Size(750, 110)
    [void]$list.Columns.Add('', 80)
    [void]$list.Columns.Add('', 90)
    [void]$list.Columns.Add('', 550)
    $list.Tag = $detail
    $list.Add_SelectedIndexChanged({
            if ($this.SelectedItems.Count -gt 0) { $this.Tag.Text = [string]$this.SelectedItems[0].Tag }
        })

    $log = New-Object System.Windows.Forms.TextBox
    $log.Multiline = $true
    $log.ReadOnly = $true
    $log.ScrollBars = 'Vertical'
    $log.BackColor = [System.Drawing.Color]::White
    $log.Font = New-Object System.Drawing.Font('Consolas', 8.5)
    $log.Location = New-Object System.Drawing.Point(15, 178)
    $log.Size = New-Object System.Drawing.Size(750, 56)

    foreach ($entry in @(
            @{ Key = 'OpenReport'; X = 15 }
            @{ Key = 'AllDetails'; X = 175 }
        )) {
        $button = New-Object System.Windows.Forms.Button
        $button.Size = New-Object System.Drawing.Size(150, 30)
        $button.Location = New-Object System.Drawing.Point($entry.X, 240)
        $button.Enabled = $false
        $detailsPanel.Controls.Add($button)
        $buttons[$entry.Key] = $button
    }
    $detailsPanel.Controls.AddRange(@($list, $detail, $log))

    $buttons['Close'].Add_Click({ $this.FindForm().Close() })
    $buttons['Copy'].Add_Click({ Copy-DiagTicket -Ui ($this.FindForm().Tag) })
    $buttons['Toggle'].Add_Click({
            $state = $this.FindForm().Tag
            Set-DiagDetails -Ui $state -Visible (-not $state.DetailsVisible)
        })
    $buttons['Collect'].Add_Click({ Invoke-DiagCollect -Ui ($this.FindForm().Tag) -Button $this })
    $buttons['Usb'].Add_Click({ Invoke-DiagUsb -Ui ($this.FindForm().Tag) -Button $this })
    $buttons['Send'].Add_Click({ Invoke-DiagSend -Ui ($this.FindForm().Tag) -Button $this })
    $buttons['OpenReport'].Add_Click({
            $state = $this.FindForm().Tag
            try { Start-Process $state.HtmlPath -ErrorAction Stop }
            catch { Add-DiagLog $state (Get-UiText 'LogOpenFailed') }
        })
    $buttons['AllDetails'].Add_Click({
            $state = $this.FindForm().Tag
            $state.Report['Findings'] = @(Get-FindingRows -Findings $state.Findings -Language $script:Lang)
            Show-ReportWindow -Report $state.Report -Titles $state.Titles
        })

    $form.Controls.AddRange(@($verdictPanel, $phasePanel, $stepsHeading, $stepsBox, $progress, $status, $detailsPanel))

    $window = @{
        Form = $form; Accent = $header.BackColor
        SubLabel = $subLabel; CreditLabel = $creditLabel; Combo = $combo
        Computer = $Computer; Serial = $Serial; Version = $Version; Author = $Author
        StepLabels = $stepLabels; StepKeys = $StepKeys
        StepStates = [string[]](@('pending') * @($StepKeys).Count); ActiveIndex = -1
        VerdictBar = $verdictBar; VerdictHeadline = $verdictHeadline; VerdictText = $verdictText
        PhaseKeys = $phaseKeys; PhaseLabels = $phaseLabels
        StepsHeading = $stepsHeading; StepsBox = $stepsBox
        List = $list; Detail = $detail; Progress = $progress; Status = $status; Log = $log
        Buttons = $buttons; DetailsPanel = $detailsPanel; DetailsVisible = $false
        Done = $false; Findings = @(); Phases = @(); Report = $null; Titles = $null
        HtmlPath = $null; JsonPath = $null; TxtPath = $null; OutputPath = $null; BaseName = $null
        ZipPath = $null; UploadUrl = $null; UploadTarget = $null
        ErrorCount = 0; WarningCount = 0
    }
    $form.Tag = $window

    Update-DiagLanguage -Ui $window
    if ($Advanced) { Set-DiagDetails -Ui $window -Visible $true }
    $form.Show()
    [System.Windows.Forms.Application]::DoEvents()
    return $window
}

function Update-StepLabel {
    param($Ui, [int]$Index)
    if ($Ui.Form.IsDisposed) { return }
    $label = $Ui.StepLabels[$Index]
    $key = $Ui.StepKeys[$Index]
    $name = Get-UiText $key
    switch ($Ui.StepStates[$Index]) {
        'active' {
            $label.Text = '{0}  {1}' -f [char]0x25B6, $name
            $label.ForeColor = $Ui.Accent
        }
        'done' {
            $label.Text = '{0}  {1}' -f [char]0x2713, $name
            $label.ForeColor = [System.Drawing.Color]::FromArgb(16, 124, 16)
        }
        'failed' {
            $label.Text = '{0}  {1}' -f [char]0x2715, $name
            $label.ForeColor = [System.Drawing.Color]::Firebrick
        }
        default {
            $label.Text = '{0}  {1}' -f [char]0x25CB, $name
            $label.ForeColor = [System.Drawing.Color]::Gray
        }
    }
}

function Update-DiagStatus {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    if ($Ui.Done) {
        $Ui.Status.Text = (Get-UiText 'StatusDone') -f $Ui.ErrorCount, $Ui.WarningCount
    }
    elseif ($Ui.ActiveIndex -ge 0) {
        $key = $Ui.StepKeys[$Ui.ActiveIndex]
        $Ui.Status.Text = (Get-UiText 'StatusChecking') -f (Get-UiText $key)
    }
    else {
        $Ui.Status.Text = Get-UiText 'StatusStarting'
    }
}

function Update-DiagLanguage {
    param($Ui)
    if ($null -eq $Ui -or $Ui.Form.IsDisposed) { return }
    $lang = $script:Lang
    $Ui.SubLabel.Text = '{0}   {1}: {2}' -f $Ui.Computer, (Get-UiText 'SerialNumber' $lang), $Ui.Serial
    $Ui.CreditLabel.Text = '{0} {1}' -f (Get-UiText 'Version' $lang), $Ui.Version
    $Ui.CreditLabel.Text = $Ui.CreditLabel.Text + "`r`n" + $Ui.Author

    for ($i = 0; $i -lt @($Ui.StepKeys).Count; $i++) { Update-StepLabel -Ui $Ui -Index $i }
    Update-DiagStatus -Ui $Ui

    # Verdict, phases and steps
    $stepList = @()
    if ($Ui.Done) {
        $verdict = Get-Verdict -Findings $Ui.Findings -Language $lang
        $Ui.VerdictBar.BackColor = Get-VerdictColor $verdict
        $Ui.VerdictHeadline.Text = $verdict.Headline
        $Ui.VerdictText.Text = $verdict.Message
        $stepList = @($verdict.Steps)
    }
    else {
        $Ui.VerdictBar.BackColor = [System.Drawing.Color]::Gray
        $Ui.VerdictHeadline.Text = Get-UiText 'Running' $lang
        $Ui.VerdictText.Text = ''
    }
    $Ui.StepsHeading.Text = Get-UiText 'DoNow' $lang
    $Ui.StepsHeading.Visible = ($stepList.Count -gt 0)
    $Ui.StepsBox.Text = Format-NumberedSteps $stepList
    for ($i = 0; $i -lt @($Ui.PhaseKeys).Count; $i++) {
        $phaseStatus = 'Pending'
        if ($Ui.Done) {
            foreach ($phase in @($Ui.Phases)) {
                if ($null -ne $phase -and $phase.Key -eq $Ui.PhaseKeys[$i]) { $phaseStatus = $phase.Status }
            }
        }
        $phaseLabel = $Ui.PhaseLabels[$i]
        $phaseName = Get-UiText ('Phase' + $Ui.PhaseKeys[$i]) $lang
        $phaseLabel.Text = '{0} {1}' -f (Get-PhaseGlyph $phaseStatus), $phaseName
        $phaseLabel.ForeColor = Get-PhaseColor $phaseStatus
    }

    # Buttons
    $toggleKey = 'BtnShowDetails'
    if ($Ui.DetailsVisible) { $toggleKey = 'BtnHideDetails' }
    $Ui.Buttons['Copy'].Text = Get-UiText 'BtnCopy' $lang
    $Ui.Buttons['Toggle'].Text = Get-UiText $toggleKey $lang
    $Ui.Buttons['Collect'].Text = Get-UiText 'BtnCollect' $lang
    $Ui.Buttons['Usb'].Text = Get-UiText 'BtnUsb' $lang
    $Ui.Buttons['Send'].Text = Get-UiText 'BtnSend' $lang
    $Ui.Buttons['Close'].Text = Get-UiText 'BtnClose' $lang
    $Ui.Buttons['OpenReport'].Text = Get-UiText 'BtnOpenReport' $lang
    $Ui.Buttons['AllDetails'].Text = Get-UiText 'BtnAllDetails' $lang

    # Findings list
    $Ui.List.Columns[0].Text = Get-UiText 'ColSeverity' $lang
    $Ui.List.Columns[1].Text = Get-UiText 'ColArea' $lang
    $Ui.List.Columns[2].Text = Get-UiText 'ColFinding' $lang
    $selected = -1
    if ($Ui.List.SelectedIndices.Count -gt 0) { $selected = $Ui.List.SelectedIndices[0] }
    $Ui.List.BeginUpdate()
    $Ui.List.Items.Clear()
    if ($Ui.Done) {
        foreach ($finding in @($Ui.Findings)) {
            if ($null -eq $finding) { continue }
            $text = Get-FindingText -Finding $finding -Language $lang
            $word = Get-UiText ('Sev' + $finding.Severity) $lang
            $item = New-Object System.Windows.Forms.ListViewItem($word)
            [void]$item.SubItems.Add($finding.Area)
            [void]$item.SubItems.Add($text.Message)
            $detailText = $text.Message
            if (@($text.Steps).Count -gt 0) { $detailText = $detailText + "`r`n`r`n" + (Format-NumberedSteps $text.Steps) }
            $item.Tag = $detailText
            $item.ToolTipText = $text.Message
            switch ($finding.Severity) {
                'Error' { $item.BackColor = [System.Drawing.Color]::MistyRose }
                'Warning' { $item.BackColor = [System.Drawing.Color]::LemonChiffon }
            }
            [void]$Ui.List.Items.Add($item)
        }
    }
    $Ui.List.EndUpdate()
    if ($Ui.Done -and @($Ui.Findings).Count -eq 0) { $Ui.Detail.Text = Get-UiText 'NoFindings' $lang }
    elseif ($Ui.Done) { $Ui.Detail.Text = Get-UiText 'SelectFinding' $lang }
    else { $Ui.Detail.Text = '' }
    if ($selected -ge 0 -and $selected -lt $Ui.List.Items.Count) { $Ui.List.Items[$selected].Selected = $true }
}

function Set-DiagDetails {
    param($Ui, [bool]$Visible)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.DetailsVisible = $Visible
    $Ui.DetailsPanel.Visible = $Visible
    $height = 430
    if ($Visible) { $height = 704 }
    $Ui.Form.ClientSize = New-Object System.Drawing.Size(780, $height)
    $area = [System.Windows.Forms.Screen]::FromControl($Ui.Form).WorkingArea
    if ($Ui.Form.Bottom -gt $area.Bottom) { $Ui.Form.Top = [math]::Max($area.Top, $area.Bottom - $Ui.Form.Height) }
    $toggleKey = 'BtnShowDetails'
    if ($Visible) { $toggleKey = 'BtnHideDetails' }
    $Ui.Buttons['Toggle'].Text = Get-UiText $toggleKey
}

function Set-DiagStep {
    param($Ui, [int]$Index, [string]$State)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.StepStates[$Index] = $State
    if ($State -eq 'active') { $Ui.ActiveIndex = $Index }
    else { $Ui.Progress.Value = [math]::Min($Ui.Progress.Maximum, $Index + 1) }
    Update-StepLabel -Ui $Ui -Index $Index
    Update-DiagStatus -Ui $Ui
    [System.Windows.Forms.Application]::DoEvents()
}

function Add-DiagLog {
    param($Ui, [string]$Text)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.Log.AppendText(('{0}  {1}' -f (Get-Date -Format 'HH:mm:ss'), $Text) + "`r`n")
    [System.Windows.Forms.Application]::DoEvents()
}

function Copy-DiagTicket {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    try {
        $text = Get-TicketText -Report $Ui.Report -Findings $Ui.Findings -Phases $Ui.Phases -ReportPath $Ui.HtmlPath -Language $script:Lang
        [System.Windows.Forms.Clipboard]::SetText($text)
        Add-DiagLog $Ui (Get-UiText 'LogCopied')
    }
    catch {
        Add-DiagLog $Ui ((Get-UiText 'LogCopyFailed') -f $_.Exception.Message)
    }
}

function Test-UploadUrl {
    param([string]$Url)
    $result = @{ Ok = $false; Reason = ''; Target = '' }
    $uri = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https') {
        $result.Reason = 'UploadNotHttps'
        return $result
    }
    if ($uri.Host -notmatch '\.blob\.core\.windows\.net$') {
        $result.Reason = 'UploadNotBlob'
        return $result
    }
    $query = @{}
    foreach ($pair in $uri.Query.TrimStart('?').Split('&')) {
        $parts = $pair.Split('=', 2)
        if ($parts.Count -eq 2) { $query[$parts[0]] = [Uri]::UnescapeDataString($parts[1]) }
    }
    # Only create, write and add are accepted. A SAS that can read, list or delete is refused.
    if (-not $query['sig'] -or [string]$query['sp'] -notmatch '^[acw]+$') {
        $result.Reason = 'UploadPermissions'
        return $result
    }
    if ($query['se']) {
        $expiry = [datetime]::MinValue
        $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
        if ([datetime]::TryParse([string]$query['se'], [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$expiry) -and $expiry -lt [datetime]::UtcNow) {
            $result.Reason = 'UploadExpired'
            return $result
        }
    }
    $result.Ok = $true
    $result.Target = $uri.Host + $uri.AbsolutePath
    return $result
}

function Hide-UploadSecret {
    param([string]$Text)
    return ($Text -replace 'sig=[^&\s"'']+', 'sig=***')
}

function Send-DiagUpload {
    param([string]$ZipPath, [string]$Url)
    $uri = [Uri]$Url
    $name = Split-Path $ZipPath -Leaf
    $target = '{0}://{1}{2}/{3}{4}' -f $uri.Scheme, $uri.Host, $uri.AbsolutePath.TrimEnd('/'), [Uri]::EscapeDataString($name), $uri.Query
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $target -Method Put -InFile $ZipPath -Headers @{ 'x-ms-blob-type' = 'BlockBlob' } -ContentType 'application/zip' -UseBasicParsing -ErrorAction Stop | Out-Null
    return $name
}

function Copy-DiagToUsb {
    param([string[]]$Files)
    $letters = @()
    try {
        $letters += Get-Disk -ErrorAction Stop | Where-Object { $_.BusType -eq 'USB' } | Get-Partition -ErrorAction Stop |
            Where-Object { $_.DriveLetter } | ForEach-Object { [string]$_.DriveLetter + ':' }
    }
    catch { }
    try { $letters += Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=2' -ErrorAction Stop | ForEach-Object { $_.DeviceID } } catch { }
    $letter = $letters | Where-Object { $_ -and (Test-Path ($_ + '\')) } | Select-Object -Unique | Select-Object -First 1
    if (-not $letter) { return $null }
    $target = Join-Path ($letter + '\') 'DiagVice'
    New-Item -ItemType Directory -Path $target -Force -ErrorAction Stop | Out-Null
    foreach ($file in $Files) {
        if ($file -and (Test-Path $file)) { Copy-Item $file $target -Force -ErrorAction Stop }
    }
    return $target
}

function Get-DiagZip {
    param($Ui)
    if ($Ui.ZipPath -and (Test-Path $Ui.ZipPath)) { return $Ui.ZipPath }
    Add-DiagLog $Ui (Get-UiText 'LogCollecting')
    $folder = Join-Path $Ui.OutputPath ($Ui.BaseName + '-logs')
    Invoke-LogCollection -Folder $folder | Out-Null
    foreach ($path in $Ui.JsonPath, $Ui.HtmlPath, $Ui.TxtPath) {
        if ($path -and (Test-Path $path)) { Copy-Item $path $folder -Force -ErrorAction SilentlyContinue }
    }
    $zip = $folder + '.zip'
    Compress-Archive -Path (Join-Path $folder '*') -DestinationPath $zip -Force
    $Ui.ZipPath = $zip
    Add-DiagLog $Ui ((Get-UiText 'LogCollected') -f $zip)
    return $zip
}

function Invoke-DiagCollect {
    param($Ui, $Button)
    if ($Ui.Form.IsDisposed) { return }
    $Button.Enabled = $false
    try { Get-DiagZip $Ui | Out-Null }
    catch {
        Add-DiagLog $Ui ((Get-UiText 'LogCollectFailed') -f $_.Exception.Message)
        if (-not $Ui.Form.IsDisposed) { $Button.Enabled = $true }
    }
}

function Invoke-DiagUsb {
    param($Ui, $Button)
    if ($Ui.Form.IsDisposed) { return }
    $Button.Enabled = $false
    try {
        $zip = Get-DiagZip $Ui | Select-Object -Last 1
        $target = Copy-DiagToUsb -Files @($zip, $Ui.TxtPath, $Ui.HtmlPath)
        if ($target) { Add-DiagLog $Ui ((Get-UiText 'LogUsbSaved') -f $target) }
        else { Add-DiagLog $Ui (Get-UiText 'LogUsbNone') }
    }
    catch { Add-DiagLog $Ui ((Get-UiText 'LogUsbFailed') -f $_.Exception.Message) }
    if (-not $Ui.Form.IsDisposed) { $Button.Enabled = $true }
}

function Invoke-DiagSend {
    param($Ui, $Button)
    if ($Ui.Form.IsDisposed -or -not $Ui.UploadUrl) { return }
    $Button.Enabled = $false
    try {
        $zip = Get-DiagZip $Ui | Select-Object -Last 1
        Add-DiagLog $Ui ((Get-UiText 'LogSending') -f $Ui.UploadTarget)
        $name = Send-DiagUpload -ZipPath $zip -Url $Ui.UploadUrl
        Add-DiagLog $Ui ((Get-UiText 'LogSent') -f $name)
    }
    catch { Add-DiagLog $Ui ((Get-UiText 'LogSendFailed') -f (Hide-UploadSecret $_.Exception.Message)) }
    if (-not $Ui.Form.IsDisposed) { $Button.Enabled = $true }
}

# Main

$ScriptVersion = '1.3.1'
$ScriptAuthor = 'Daniel L. Baldissera'
$BrandTitle = 'DiagVice'
$BrandColor = '#0067b8'

$script:Lang = Resolve-DiagLanguage -Requested $Language

# The upload address is never stored in the script: parameter first, then a config file.
$uploadAddress = $UploadUrl
$configPaths = @()
if ($PSScriptRoot) { $configPaths += Join-Path $PSScriptRoot 'DiagVice.config.json' }
$configPaths += Join-Path $OutputPath 'DiagVice.config.json'
foreach ($configPath in $configPaths) {
    if (-not $uploadAddress -and (Test-Path $configPath)) {
        try { $uploadAddress = [string](Get-Content $configPath -Raw -ErrorAction Stop | ConvertFrom-Json).UploadUrl } catch { }
    }
}
$uploadCheck = $null
if ($uploadAddress) {
    $uploadCheck = Test-UploadUrl -Url $uploadAddress
    if (-not $uploadCheck.Ok) { Write-Warning ((Get-UiText 'LogUploadRejected') -f (Get-UiText $uploadCheck.Reason)) }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Add-Finding -Id 'Script.NotElevated' -Severity Warning -Area 'Script'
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
$enrolledNow = $false

# Each step is dot-sourced below so its variables land in script scope.
# The step name shown to the user comes from the Ui table with the key 'Step' + Key.
$steps = @(
    @{ Key = 'Device'; Action = {
            $device = Get-DeviceInfo
            $report['Device'] = $device
        }
    }
    @{ Key = 'Autopilot'; Action = {
            $autopilot = Get-AutopilotProfile
            $report['AutopilotProfile'] = $autopilot
            $selfDeploying = [bool]$autopilot['Derived.SelfDeploying']
            $profileIsHybrid = ($autopilot['Derived.JoinType'] -eq 'Hybrid Entra join')
        }
    }
    @{ Key = 'Join'; Action = {
            $join = Get-JoinState
            $report['JoinState'] = $join
            if ($join['DeviceAuthStatus'] -and $join['DeviceAuthStatus'] -notmatch 'SUCCESS') {
                Add-Finding -Id 'Join.DeviceAuth' -Severity Warning -Area 'Join' -Values @($join['DeviceAuthStatus'])
            }
            if ($join['AzureAdJoined'] -eq 'NO' -and $join['DomainJoined'] -eq 'YES') {
                Add-Finding -Id 'Join.DomainNotHybrid' -Severity Warning -Area 'Join'
            }
        }
    }
    @{ Key = 'Hybrid'; Action = { $report['Hybrid'] = Get-HybridJoinState -ProfileIsHybrid $profileIsHybrid -Device $device } }
    @{ Key = 'Tpm'; Action = { $report['Tpm'] = Get-TpmInfo -AttestationRequired $selfDeploying } }
    @{ Key = 'Mdm'; Action = {
            $unmanaged = ($join['AzureAdJoined'] -eq 'NO' -and $join['DomainJoined'] -eq 'NO' -and -not $autopilot.Contains('CloudAssignedTenantId'))
            $report['MdmEnrollment'] = @(Get-MdmEnrollment -Unmanaged $unmanaged)
            $enrolledNow = (@($report['MdmEnrollment'] | Where-Object { $_.ProviderID -eq 'MS DM Server' }).Count -gt 0)
            $report['EnrollmentAttempts'] = @(Get-EnrollmentAttempts)
            $failedAttempts = @($report['EnrollmentAttempts'] | Where-Object { $_.Failed })
            if ($failedAttempts.Count -gt 0) {
                $latestAttempt = $failedAttempts | Select-Object -Last 1
                $attemptSeverity = 'Error'
                if ($enrolledNow) { $attemptSeverity = 'Warning' }
                Add-Finding -Id 'Mdm.AttemptsFailed' -Severity $attemptSeverity -Area 'MDM' -Values @($failedAttempts.Count, $latestAttempt.Error, $latestAttempt.Time)
            }
        }
    }
    @{ Key = 'Esp'; Action = {
            $report['EspCategories'] = @(Get-EspCategoryStatus -Enrolled $enrolledNow)
            $espFailed = (@($report['EspCategories'] | Where-Object { "$($_.State)" -eq 'failed' }).Count -gt 0)
            $appNames = Get-ImeAppNames
            $report['EspTracking'] = @(Get-EspTracking -NameMap $appNames -EspFailed $espFailed)
            $report['EspExpectedItems'] = @(Get-EspExpectedItems)
        }
    }
    @{ Key = 'Apps'; Action = {
            $report['Ime'] = Get-ImeStatus
            $report['Win32Apps'] = @(Get-Win32AppState -NameMap $appNames)
            $report['MsiApps'] = @(Get-MsiAppState)
            $report['Scripts'] = @(Get-ScriptState)
            $report['ImeLogErrors'] = @(Get-ImeLogErrors)
        }
    }
    @{ Key = 'Network'; Network = $true; Action = { $report['Network'] = Get-NetworkState } }
    @{ Key = 'Endpoints'; Network = $true; Action = { $report['Endpoints'] = @(Test-Endpoints) } }
    @{ Key = 'Misc'; Action = { $report['Misc'] = Get-MiscState } }
    @{ Key = 'Events'; Action = {
            $events = @(Get-DiagEvents -Since $since -Max $MaxEventsPerLog)
            $report['Events'] = @($events | Select-Object Time, Level, Log, Id, Message)
            $errorCodes = @(Get-EventErrorCodes -Events $events)
            $report['EventErrorCodes'] = $errorCodes
            foreach ($code in ($errorCodes | Select-Object -First 5)) {
                if ($code.Known) {
                    Add-Finding -Id 'Events.KnownCode' -Severity Warning -Area 'Events' -Values @($code.Code, $code.Count, $code.Meaning)
                }
                else {
                    Add-Finding -Id 'Events.UnknownCode' -Severity Info -Area 'Events' -Values @($code.Code, $code.Count, $code.Meaning)
                }
            }
        }
    }
)
if ($SkipNetwork) { $steps = @($steps | Where-Object { -not $_.Network }) }

$ui = $null
if (-not $Console -and [Environment]::UserInteractive) {
    try {
        $serial = ''
        try { $serial = (Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop).SerialNumber } catch { }
        $stepKeys = @($steps | ForEach-Object { 'Step' + $_.Key })
        $ui = New-DiagWindow -Title $BrandTitle -Color $BrandColor -Computer $env:COMPUTERNAME -Serial $serial -Version $ScriptVersion -Author $ScriptAuthor -StepKeys $stepKeys -Advanced ([bool]$Advanced)
    }
    catch {
        Write-Warning "Could not open the window, continuing in the console: $($_.Exception.Message)"
        $ui = $null
    }
}

$stepIndex = 0
foreach ($step in $steps) {
    $before = $script:Findings.Count
    $stepName = Get-UiText ('Step' + $step.Key)
    if ($ui) { Set-DiagStep $ui $stepIndex 'active' }
    else { Write-Progress -Activity $BrandTitle -Status $stepName -PercentComplete (100 * $stepIndex / $steps.Count) }
    $state = 'done'
    try { . $step.Action }
    catch {
        $state = 'failed'
        Add-Finding -Id 'Script.CheckFailed' -Severity Warning -Area 'Script' -Values @((Get-UiText ('Step' + $step.Key) 'en'), $_.Exception.Message)
    }
    if ($ui) {
        Set-DiagStep $ui $stepIndex $state
        Add-DiagLog $ui ((Get-UiText 'LogStepDone') -f $stepName, ($script:Findings.Count - $before))
    }
    $stepIndex++
}
if (-not $ui) { Write-Progress -Activity $BrandTitle -Completed }

$order = @{ Error = 0; Warning = 1; Info = 2 }
$findings = @($script:Findings | Sort-Object { $order[$_.Severity] }, Priority, Area, Id)
$phases = @(Get-PhaseStatus -Report $report -Findings $findings)
$verdict = Get-Verdict -Findings $findings -Language $script:Lang
$report['Findings'] = @(Get-FindingRows -Findings $findings -Language $script:Lang)
$report['Phases'] = @($phases | ForEach-Object {
        [pscustomobject]@{ Key = $_.Key; Name = (Get-UiText ('Phase' + $_.Key)); Status = $_.Status }
    })
$report['Verdict'] = [ordered]@{
    Level     = $verdict.Level
    Neutral   = $verdict.Neutral
    FindingId = $verdict.FindingId
    Headline  = $verdict.Headline
    Message   = $verdict.Message
    Steps     = @($verdict.Steps)
}

# Console output

Write-Section 'Device' $device
Write-Section 'Autopilot profile' $autopilot
Write-Section 'Join state (dsregcmd)' $join
Write-Section 'Hybrid join' $report['Hybrid']
Write-Section 'TPM' $report['Tpm']
Write-Section 'MDM enrollment' $report['MdmEnrollment'] -AsList
Write-Section 'MDM enrollment attempts' ($report['EnrollmentAttempts'] | Select-Object Time, Error)
Write-Section 'ESP categories' ($report['EspCategories'] | Select-Object Category, State, FailedStep)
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

Write-ConsoleFindings -Findings $findings -Verdict $verdict -Phases $phases -Language $script:Lang

# Reports

$titles = [ordered]@{
    Findings = 'Findings'; Device = 'Device'; AutopilotProfile = 'Autopilot profile'; JoinState = 'Join state (dsregcmd)'
    Hybrid = 'Hybrid join'; Tpm = 'TPM'; MdmEnrollment = 'MDM enrollment'; EnrollmentAttempts = 'MDM enrollment attempts'; EspCategories = 'ESP categories'
    EspTracking = 'ESP tracked items'; EspExpectedItems = 'ESP expected items'; Ime = 'Intune Management Extension'
    Win32Apps = 'Win32 apps'; MsiApps = 'MSI (LOB) apps'; Scripts = 'Platform scripts'; ImeLogErrors = 'IME log errors'
    Network = 'Network'; Endpoints = 'Endpoints'; Misc = 'Other'; EventErrorCodes = 'Error codes in events'; Events = 'Event timeline'
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$baseName = '{0}_{1}' -f $env:COMPUTERNAME, $stamp
$jsonPath = $null
$htmlPath = $null
$txtPath = $null
try {
    New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop | Out-Null
    $jsonPath = Join-Path $OutputPath "$baseName.json"
    $htmlPath = Join-Path $OutputPath "$baseName.html"
    $txtPath = Join-Path $OutputPath "$baseName.txt"
    $report | ConvertTo-Json -Depth 6 | Out-File -FilePath $jsonPath -Encoding utf8

    $body = '<h1>DiagVice: {0}</h1><p>{1}<br>{2}</p>' -f [System.Net.WebUtility]::HtmlEncode($env:COMPUTERNAME), $report['Generated'], $report['Tool']
    $body += ConvertTo-HtmlSummary -Verdict $verdict -Phases $phases -Language $script:Lang
    foreach ($key in $titles.Keys) {
        if (-not $report.Contains($key)) { continue }
        $data = $report[$key]
        if ($key -eq 'Findings') { $data = ConvertTo-FindingTable -Rows $data }
        $body += ConvertTo-HtmlSection -Title $titles[$key] -Data $data
    }
    $style = 'body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;margin:24px}h2{margin-top:28px;border-bottom:1px solid #ccc}table{border-collapse:collapse}td,th{border:1px solid #ddd;padding:3px 8px;text-align:left;vertical-align:top}th{background:#f3f3f3}'
    $style += '.verdict{border-left:6px solid #107c10;padding:6px 14px;margin:12px 0;background:#f7f7f7}.verdict h2{margin:4px 0;border:0}.verdict.bad{border-color:#b22222}.verdict.warn{border-color:#ff8c00}.verdict.neutral{border-color:#888}'
    "<!DOCTYPE html><html><head><meta charset='utf-8'><title>DiagVice</title><style>$style</style></head><body>$body</body></html>" |
        Out-File -FilePath $htmlPath -Encoding utf8

    Get-TicketText -Report $report -Findings $findings -Phases $phases -ReportPath $htmlPath -Language $script:Lang |
        Out-File -FilePath $txtPath -Encoding utf8

    Write-Host ''
    Write-Host ('{0}: {1}' -f (Get-UiText 'ConsoleReport'), $htmlPath)
    Write-Host ('{0}: {1}' -f (Get-UiText 'ConsoleJson'), $jsonPath)
    Write-Host ('{0}: {1}' -f (Get-UiText 'ConsoleTicket'), $txtPath)

    if ($Collect) {
        $collectFolder = Join-Path $OutputPath "$baseName-logs"
        Invoke-LogCollection -Folder $collectFolder
        Copy-Item $jsonPath, $htmlPath, $txtPath $collectFolder -Force
        $zipPath = "$collectFolder.zip"
        Compress-Archive -Path (Join-Path $collectFolder '*') -DestinationPath $zipPath -Force
        Write-Host ('{0}: {1}' -f (Get-UiText 'ConsoleLogs'), $zipPath)
        if ($uploadCheck -and $uploadCheck.Ok) {
            try {
                $sentName = Send-DiagUpload -ZipPath $zipPath -Url $uploadAddress
                Write-Host ((Get-UiText 'LogSent') -f $sentName)
            }
            catch { Write-Warning ((Get-UiText 'LogSendFailed') -f (Hide-UploadSecret $_.Exception.Message)) }
        }
    }
}
catch {
    Write-Warning "Could not write reports to $OutputPath : $($_.Exception.Message)"
}

if ($ui -and $ui.Form.IsDisposed) {
    Write-Host (Get-UiText 'ConsoleWindowClosed')
}
elseif ($ui) {
    $ui.Report = $report
    $ui.Titles = $titles
    $ui.Findings = $findings
    $ui.Phases = $phases
    $ui.HtmlPath = $htmlPath
    $ui.JsonPath = $jsonPath
    $ui.TxtPath = $txtPath
    $ui.OutputPath = $OutputPath
    $ui.BaseName = $baseName
    $ui.ErrorCount = @($findings | Where-Object { $_.Severity -eq 'Error' }).Count
    $ui.WarningCount = @($findings | Where-Object { $_.Severity -eq 'Warning' }).Count
    $ui.Done = $true
    Update-DiagLanguage -Ui $ui

    $reportExists = ($htmlPath -and (Test-Path $htmlPath))
    if ($reportExists) { Add-DiagLog $ui ((Get-UiText 'LogReport') -f $htmlPath) }
    if ($txtPath -and (Test-Path $txtPath)) { Add-DiagLog $ui ((Get-UiText 'LogTicketFile') -f $txtPath) }

    if (-not $ui.Form.IsDisposed) {
        $ui.Buttons['OpenReport'].Enabled = [bool]$reportExists
        $ui.Buttons['AllDetails'].Enabled = $true
        $ui.Buttons['Copy'].Enabled = $true
        $ui.Buttons['Collect'].Enabled = $true
        $ui.Buttons['Usb'].Enabled = $true
        if ($uploadCheck -and $uploadCheck.Ok) {
            $ui.UploadUrl = $uploadAddress
            $ui.UploadTarget = $uploadCheck.Target
            $ui.Buttons['Send'].Visible = $true
            $ui.Buttons['Send'].Enabled = $true
        }
        elseif ($uploadCheck) {
            Add-DiagLog $ui ((Get-UiText 'LogUploadRejected') -f (Get-UiText $uploadCheck.Reason))
        }
    }

    while (-not $ui.Form.IsDisposed -and $ui.Form.Visible) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 50
    }
}

if ($PassThru) { [pscustomobject]$report }
