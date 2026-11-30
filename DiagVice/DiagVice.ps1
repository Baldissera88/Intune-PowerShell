<#PSScriptInfo

.VERSION 1.4.0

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
1.4.0 New window in the style of the other Vice tools: stat cards, tabs (Overview, Findings, Checks, Log),
      three themes (Vice, Light, Dark; -Theme) and language and theme menus in the header.
      The checks run in a second runspace so the window stays responsive, and the endpoint test
      connects to all targets at the same time.
1.3.1 Finds a failed Enrollment Status Page from the category state, lists earlier failed MDM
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
    tabs for the findings, the checks and the log, and buttons to copy a summary to a ticket and
    to collect logs. The console is also
    used automatically when the session is not interactive or the window cannot be opened.

.PARAMETER Gui
    Kept for compatibility. The window is already the default.

.PARAMETER Advanced
    Open the window on the Findings tab instead of the Overview tab.

.PARAMETER UploadUrl
    Azure Blob Storage container address with a SAS token, used by "Send to support" and by
    -Console -Collect. The SAS must be write-only (permissions c, w or a; no read, list or delete),
    https and not expired, otherwise upload is disabled. Can also be set as UploadUrl in a
    DiagVice.config.json next to the script or in the output folder. Never put the address in the script.

.PARAMETER Language
    Language of the window, the console summary and the reports: auto, da, en, de, fr or it.
    Auto uses the Windows display language and falls back to English.

.PARAMETER Theme
    Colours of the window: Vice (default), Light or Dark. Can also be changed with the Theme button
    in the window. Nothing is saved between runs.

.PARAMETER PassThru
    Return the report object to the pipeline.

.PARAMETER WorkerState
    Internal. A synchronized hashtable passed by the window, which runs the checks in a second runspace
    by starting this script with -Console -WorkerState. The script then runs without a window and writes
    its progress and results into the hashtable. Not meant to be used by hand.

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
    [ValidateSet('Vice', 'Light', 'Dark')][string]$Theme = 'Vice',
    [switch]$PassThru,
    [hashtable]$WorkerState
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
$script:LanguageCodes = @('da', 'en', 'de', 'fr', 'it')
$script:LanguageNames = @('Dansk', 'English', 'Deutsch', ('Fran' + [char]0x00E7 + 'ais'), 'Italiano')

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
            BtnCollect = 'Collect logs'
            BtnOpenReport = 'Open report'
            BtnAllDetails = 'All details'
            TabOverview = 'Overview'
            TabFindings = 'Findings'
            TabChecks = 'Checks'
            TabLog = 'Log'
            StatErrors = 'Errors'
            StatWarnings = 'Warnings'
            StatInfo = 'Info'
            NeedsLook = 'Needs a look'
            BtnOpen = 'Open'
            BtnTheme = 'Theme'
            BtnLanguage = 'Language'
            SelectFinding = 'Select a finding to see what to do.'
            NoFindings = 'No problems detected.'
            SerialNumber = 'Serial number'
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
            ConsoleWindowClosed = 'The window was closed before the checks finished.'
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
    da = @{
        Ui = @{
            Running = 'Kontrollerer enheden...'
            VerdictRed = 'Der blev fundet et problem'
            VerdictYellow = 'Ting der bør kontrolleres'
            VerdictGreen = 'Ingen problemer fundet'
            VerdictGreenText = 'Der blev ikke fundet fejl eller advarsler. Hvis enheden stadig ikke virker som forventet, så send rapporten til 2nd level-support.'
            VerdictUnmanaged = 'Enheden er ikke administreret'
            DoNow = 'Gør dette nu'
            PhaseProfile = 'Profil'
            PhaseJoin = 'Tilslutning'
            PhaseEnrollment = 'Tilmelding'
            PhaseDeviceSetup = 'Enhedsopsætning'
            PhaseUserSetup = 'Brugeropsætning'
            StatusOk = 'OK'
            StatusFailed = 'Fejlet'
            StatusPending = 'Afventer'
            StatusUnknown = 'Ukendt'
            StatusStarting = 'Starter...'
            StatusChecking = 'Kontrollerer: {0}...'
            StatusDone = 'Færdig. {0} fejl, {1} advarsler.'
            SevError = 'Fejl'
            SevWarning = 'Advarsel'
            SevInfo = 'Info'
            StepDevice = 'Enhed'
            StepAutopilot = 'Autopilot-profil'
            StepJoin = 'Join-status'
            StepHybrid = 'Hybrid join'
            StepTpm = 'TPM'
            StepMdm = 'MDM-tilmelding'
            StepEsp = 'Enrollment Status Page'
            StepApps = 'Apps og scripts'
            StepNetwork = 'Netværk og tid'
            StepEndpoints = 'Slutpunkter og TLS'
            StepMisc = 'BitLocker og levering'
            StepEvents = 'Hændelseslogs'
            BtnCopy = 'Kopier til sag'
            BtnCollect = 'Indsaml logs'
            BtnOpenReport = 'Åbn rapport'
            BtnAllDetails = 'Alle detaljer'
            TabOverview = 'Overblik'
            TabFindings = 'Fund'
            TabChecks = 'Kontroller'
            TabLog = 'Log'
            StatErrors = 'Fejl'
            StatWarnings = 'Advarsler'
            StatInfo = 'Info'
            NeedsLook = 'Værd at se på'
            BtnOpen = 'Åbn'
            BtnTheme = 'Tema'
            BtnLanguage = 'Sprog'
            SelectFinding = 'Vælg et fund for at se, hvad du skal gøre.'
            NoFindings = 'Ingen problemer fundet.'
            SerialNumber = 'Serienummer'
            LogStepDone = '{0}: {1} fund'
            LogReport = 'Rapport: {0}'
            LogTicketFile = 'Sagstekst: {0}'
            LogOpenFailed = 'Rapporten kunne ikke åbnes her. Brug Alle detaljer i stedet.'
            LogCollecting = 'Indsamler logs, det tager et minut...'
            LogCollected = 'Logs: {0}'
            LogCollectFailed = 'Indsamlingen fejlede: {0}'
            LogCopied = 'Opsummeringen er kopieret til udklipsholderen.'
            LogCopyFailed = 'Kunne ikke kopiere til udklipsholderen: {0}'
            BtnUsb = 'Gem på USB'
            BtnSend = 'Send til support'
            LogUsbNone = 'Ingen USB-nøgle fundet. Sæt en USB-nøgle i, og prøv igen.'
            LogUsbSaved = 'Gemt på USB: {0}'
            LogUsbFailed = 'Kunne ikke gemme på USB: {0}'
            LogSending = 'Sender logs til {0}...'
            LogSent = 'Sendt til support: {0}'
            LogSendFailed = 'Kunne ikke sende logs: {0}'
            LogUploadRejected = 'Upload er slået fra: {0}'
            UploadNotHttps = 'uploadadressen er ikke en gyldig https-adresse.'
            UploadNotBlob = 'uploadadressen er ikke en Azure Blob Storage-adresse.'
            UploadPermissions = 'SAS-nøglen skal være skrive-kun (rettighederne c, w eller a) og signeret.'
            UploadExpired = 'SAS-nøglen er udløbet.'
            ConsoleFindings = 'Fund'
            ConsolePhases = 'Faser'
            ConsoleWindowClosed = 'Vinduet blev lukket, før kontrollerne var færdige.'
            ConsoleReport = 'Rapport'
            ConsoleJson = 'JSON'
            ConsoleTicket = 'Sagstekst'
            ConsoleLogs = 'Logs'
            TicketTime = 'Dato og tid'
            TicketComputer = 'Computer'
            TicketModel = 'Model'
            TicketOsBuild = 'OS-build'
            TicketPhases = 'Faser'
            TicketFindings = 'Fejl og advarsler'
            TicketNone = 'Ingen'
            TicketReport = 'Rapport'
        }
        Findings = @{
            'Device.LowDisk' = @{
                Message = 'Der er kun {0} GB ledig på systemdrevet, og det kan få app-installationer til at fejle.'
                Steps   = @(
                    'Frigør plads på systemdrevet, så der er mindst 10 GB ledig plads.'
                    'Slet filer, der ikke er brug for, og kør kontrollen igen.'
                    'Hvis det stadig fejler, så send rapporten til 2nd level-support.'
                )
            }
            'Device.PendingReboot' = @{
                Message = 'Der afventer en genstart ({0}).'
                Steps   = @(
                    'Genstart enheden, når det er sikkert, og kør kontrollen igen. En afventende genstart kan blokere MSI-installationer under Enrollment Status Page.'
                )
            }
            'Tpm.NotPresent' = @{
                Message = 'Der blev ikke fundet nogen TPM på enheden.'
                Steps   = @(
                    'Åbn firmwareindstillingerne (BIOS/UEFI), og aktivér TPM (fTPM eller PTT).'
                    'Start enheden igen, og kør kontrollen. TPM kræves til self-deploying, pre-provisioning og Windows Hello-nøglebeskyttelse.'
                    'Hvis enheden slet ikke har en TPM, så send rapporten til 2nd level-support.'
                )
            }
            'Tpm.NotReady' = @{
                Message = 'TPM er til stede, men ikke klar.'
                Steps   = @(
                    'Kontrollér TPM-indstillingerne i firmwaren (BIOS/UEFI).'
                    'Ryd TPM i firmwaren eller i Windows-sikkerhed, genstart enheden, og prøv igen.'
                    'Hvis det stadig fejler, så send rapporten til 2nd level-support.'
                )
            }
            'Tpm.SpecVersion' = @{
                Message = 'Autopilot-profilen kræver TPM-attestering, men TPM-versionen er {0}.'
                Steps   = @(
                    'Self-deploying og pre-provisioning kræver TPM 2.0.'
                    'Kontrollér i firmwaren (BIOS/UEFI), om TPM kan skiftes til version 2.0.'
                    'Hvis det ikke kan lade sig gøre, så send rapporten til 2nd level-support. Enheden skal bruge en anden udrulningsmetode eller en anden enhed.'
                )
            }
            'Tpm.NoAttestation' = @{
                Message = 'TPM melder, at den ikke kan udføre attestering.'
                Steps   = @(
                    'Opdater TPM-firmwaren og enhedens BIOS/UEFI.'
                    'Ryd TPM, genstart enheden, og prøv igen.'
                    'Kontrollér, at enheden kan nå TPM-certifikat-slutpunkterne (Intel, AMD, Qualcomm). Hvis det stadig fejler, så send rapporten til 2nd level-support.'
                )
            }
            'Tpm.NoEkCert' = @{
                Message = 'Der blev ikke fundet noget EK-certifikat i TPM.'
                Steps   = @(
                    'Sørg for, at enheden er online. EK-certifikatet hentes fra TPM-producenten (Intel, AMD, Qualcomm) ved første brug.'
                    'Kør kontrollen igen efter nogle minutter.'
                    'Hvis det stadig fejler, så send rapporten til 2nd level-support.'
                )
            }
            'Autopilot.NoProfile' = @{
                Message = 'Der blev ikke fundet nogen Autopilot-profil på enheden.'
                Steps   = @(
                    'Kontrollér, at enheden har internetforbindelse tidligt i OOBE.'
                    'Kontrollér i Intune, at hardware-hashen er registreret, og at en profil er tildelt (status Assigned).'
                    'Genstart enheden, og prøv igen.'
                    'Hvis det stadig fejler, så send rapporten til 2nd level-support.'
                )
            }
            'Autopilot.Disabled' = @{
                Message = 'IsAutoPilotDisabled er sat til 1, så enheden har ikke fået en profil fra Autopilot-tjenesten.'
                Steps   = @(
                    'Kontrollér i Intune, at enheden er registreret i Autopilot og har fået tildelt en profil.'
                    'Sørg for, at enheden har internetadgang, genstart den, og prøv igen.'
                    'Hvis det stadig fejler, så send rapporten til 2nd level-support.'
                )
            }
            'Mdm.AttemptsFailed' = @{
                Message = 'MDM-tilmeldingen fejlede {0} gang(e) med {1}. Seneste forsøg: {2}.'
                Steps   = @(
                    'Kontrollér i Intune, at brugeren har en Intune-licens og er omfattet af MDM-brugeromfanget.'
                    'Kontrollér tilmeldingsbegrænsningerne, og se efter en gammel enhedspost med dette serienummer i Intune og Entra ID.'
                    'Send rapporten til 2nd level-support.'
                )
            }
            'Esp.StaleFailure' = @{
                Message = 'Enrollment Status Page stoppede på en tidligere fejl ({0}), men enheden er siden blevet tilmeldt Intune.'
                Steps   = @(
                    'Enrollment Status Page fortsætter ikke fra denne tilstand. Nulstil enheden, og start Autopilot forfra.'
                    'Kommer samme fejl igen ved et rent forsøg, så kontrollér Intune-licens, tilmeldingsbegrænsninger og gamle enhedsposter for dette serienummer.'
                    'Send rapporten til 2nd level-support.'
                )
            }
            'Esp.CategoryFailed' = @{
                Message = 'Enrollment Status Page-kategorien {0} fejlede.'
                Steps   = @(
                    'Åbn "Alle detaljer", og se ESP-sporede elementer og applisterne for det element, der fejlede.'
                    'Notér navnet på det element, der fejler.'
                    'Send rapporten til 2nd level-support.'
                )
            }
            'Mdm.SyncStale' = @{
                Message = 'Den seneste vellykkede Intune-synkronisering var {0}.'
                Steps   = @(
                    'Sørg for, at enheden er online.'
                    'Start en synkronisering: Indstillinger, Konti, Få adgang til arbejde eller skole, vælg kontoen, Info, Synkroniser.'
                    'Hvis det stadig fejler, så send rapporten til 2nd level-support.'
                )
            }
            'Mdm.CertInvalid' = @{
                Message = 'Intune MDM-certifikatet er {0} for tilmelding {1}.'
                Steps   = @(
                    'Enheden kan ikke synkronisere med Intune uden et gyldigt certifikat og skal tilmeldes igen.'
                    'Send rapporten til 2nd level-support.'
                )
            }
            'Mdm.NoTasks' = @{
                Message = 'Der blev ikke fundet nogen EnterpriseMgmt-planlagte opgaver for tilmelding {0}.'
                Steps   = @(
                    'Tilmeldingen ser ufuldstændig eller beskadiget ud. Genstart enheden, og kør kontrollen igen.'
                    'Hvis opgaverne stadig mangler, så send rapporten til 2nd level-support.'
                )
            }
            'Mdm.Unmanaged' = @{
                Message = 'Enheden er ikke tilsluttet Entra ID eller et domæne og er ikke tilmeldt Intune.'
                Steps   = @(
                    'Der er intet at fejlfinde på tilmelding på en enhed, der ikke er administreret.'
                    'Hvis enheden skal administreres, så sørg for, at den er online i OOBE, så Autopilot-profilen kan hentes, og kør derefter kontrollen igen.'
                )
            }
            'Mdm.NotEnrolled' = @{
                Message = 'Der blev ikke fundet nogen Intune MDM-tilmelding på enheden.'
                Steps   = @(
                    'Kontrollér i Intune, at brugeren har en Intune-licens og må tilmelde sig (MDM-brugeromfang, tilmeldingsbegrænsninger).'
                    'Genstart enheden, og prøv igen.'
                    'Hvis det stadig fejler, så send rapporten til 2nd level-support. De kan kontrollere hændelsesloggen DeviceManagement.'
                )
            }
            'Mdm.MultipleEnrollments' = @{
                Message = 'Der blev fundet {0} Intune-tilmeldinger på enheden.'
                Steps   = @(
                    'Gamle tilmeldingsposter fra en tidligere tilmelding kan ødelægge politiksynkroniseringen. Send rapporten til 2nd level-support, så de kan ryddes op.'
                )
            }
            'Esp.ItemFailed' = @{
                Message = 'Enrollment Status Page-elementet fejlede: {0}.'
                Steps   = @(
                    'Åbn "Alle detaljer", og kontrollér status for dette element (sti: {1}).'
                    'Se listen over Win32-apps, listen over MSI-apps og IME-logfejlene for det samme element.'
                    'Send rapporten til 2nd level-support.'
                )
            }
            'Esp.ItemInProgress' = @{
                Message = 'Enrollment Status Page venter stadig på: {0}.'
                Steps   = @(
                    'Vent nogle minutter. Store apps kan tage lang tid at installere.'
                    'Hvis Enrollment Status Page stadig sidder fast efter 15 minutter, så send rapporten til 2nd level-support. Dette element er det, den venter på.'
                )
            }
            'Apps.MsiFailed' = @{
                Message = 'MSI-appen (LOB) {1} ({0}) fejlede: {2}.'
                Steps   = @(
                    'Notér fejlen: {3}.'
                    'Kontrollér, om både MSI-apps (LOB) og Win32-apps er tildelt under opsætningen. At blande dem under Enrollment Status Page er en almindelig årsag til fejl.'
                    'Send rapporten til 2nd level-support.'
                )
            }
            'Apps.Win32Failed' = @{
                Message = 'Win32-appen {0} fejlede (håndhævelsesstatus {2}).'
                Steps   = @(
                    'Notér fejlen: {3}.'
                    'Send rapporten til 2nd level-support, og oplys app-id {1}.'
                )
            }
            'Scripts.PlatformFailed' = @{
                Message = 'Platformsscriptet {0} fejlede.'
                Steps   = @(
                    'Åbn "Alle detaljer", og se platformsscripts for resultatdetaljerne.'
                    'Et script, der er fejlet, forsøges ikke mere end tre gange, så det retter sig ikke selv.'
                    'Send rapporten til 2nd level-support.'
                )
            }
            'Ime.ServiceNotRunning' = @{
                Message = 'Tjenesten Intune Management Extension er {0}.'
                Steps   = @(
                    'Win32-apps og scripts kan ikke køre, mens tjenesten ikke kører.'
                    'Start tjenesten "Microsoft Intune Management Extension" i Tjenester (services.msc), eller genstart enheden.'
                    'Hvis den stopper igen, så send rapporten til 2nd level-support.'
                )
            }
            'Ime.NotInstalled' = @{
                Message = 'Intune Management Extension er ikke installeret.'
                Steps   = @(
                    'Det er normalt, hvis der ikke er tildelt Win32-apps, scripts eller afhjælpninger til enheden.'
                    'Hvis der er tildelt nogle, så vent på næste Intune-synkronisering, og kør kontrollen igen.'
                )
            }
            'Network.ClockSkew' = @{
                Message = 'Uret på enheden går {0} sekunder forkert, hvilket ødelægger login og TLS.'
                Steps   = @(
                    'Ret dato, klokkeslæt og tidszone i Indstillinger eller i BIOS/UEFI.'
                    'Sørg for, at UDP-port 123 til time.windows.com ikke er blokeret.'
                    'Genstart enheden, og kør kontrollen igen.'
                )
            }
            'Network.NoNtp' = @{
                Message = 'Tidsserveren time.windows.com svarede ikke.'
                Steps   = @(
                    'Kontrollér, at dato og klokkeslæt er korrekte. Forkert tid ødelægger login og TPM-attestering.'
                    'Bed netværksteamet om at tillade UDP-port 123 til time.windows.com.'
                    'Hvis det stadig fejler, så send rapporten til 2nd level-support.'
                )
            }
            'Network.EndpointUnreachable' = @{
                Message = 'Enheden kan ikke nå {0}:{1} ({2}). {3}'
                Steps   = @(
                    'Kontrollér netværkskabel eller Wi-Fi, og at internettet virker.'
                    'Bed netværksteamet om at åbne {0} på port {1} i firewallen.'
                    'Testen forbinder direkte uden proxy. Hvis netværket kræver en proxy, eller det stadig fejler, så send rapporten til 2nd level-support.'
                )
            }
            'Network.TpmEndpointUnreachable' = @{
                Message = 'TPM-certifikat-slutpunktet {0} ({2}) kan ikke nås. {3}'
                Steps   = @(
                    'Det har kun betydning, hvis Autopilot-profilen bruger TPM-attestering (self-deploying eller pre-provisioning).'
                    'I så fald skal du bede netværksteamet om at tillade {0} på port {1}.'
                )
            }
            'Network.TlsFailed' = @{
                Message = 'TLS-handshake til {0} ({1}) fejlede. {2}'
                Steps   = @(
                    'Noget på netværksstien forstyrrer TLS, for eksempel en firewall eller proxy, der inspicerer trafikken.'
                    'Bed netværksteamet om at undtage {0} fra TLS-inspektion.'
                    'Kontrollér, at dato og klokkeslæt er korrekte. Hvis det stadig fejler, så send rapporten til 2nd level-support.'
                )
            }
            'Network.TlsInspection' = @{
                Message = 'Certifikatet for {0} kommer fra en uventet udsteder: {1}.'
                Steps   = @(
                    'Det ligner TLS-inspektion. Microsoft kræver, at disse slutpunkter undtages fra inspektion.'
                    'Bed netværksteamet om at undtage {0} fra TLS-inspektion.'
                    'Send rapporten til 2nd level-support.'
                )
            }
            'Hybrid.NoDc' = @{
                Message = 'Der kunne ikke findes nogen domænecontroller for {0}.'
                Steps   = @(
                    'Tilslut enheden til virksomhedens netværk (LAN eller VPN før login), og kør kontrollen igen.'
                    'Brugerlogin efter hybrid join kræver forbindelse til en domænecontroller, medmindre profilen springer forbindelseskontrollen over.'
                    'Hvis det stadig fejler, så send rapporten til 2nd level-support.'
                )
            }
            'Hybrid.NotDomainJoined' = @{
                Message = 'Profilen er sat til hybrid join, men enheden er ikke tilsluttet domænet.'
                Steps   = @(
                    'Tilslut enheden til virksomhedens netværk (LAN eller VPN), og prøv igen.'
                    'Send rapporten til 2nd level-support. De skal kontrollere tildelingen af Domain Join-profilen, Intune Connector for Active Directory (tjeneste, hændelseslog, OU-rettigheder) og ODJ-hændelserne i tidslinjen.'
                )
            }
            'Join.DeviceAuth' = @{
                Message = 'Enhedens godkendelsesstatus er {0}.'
                Steps   = @(
                    'Vent nogle minutter, og kør kontrollen igen.'
                    'Send rapporten til 2nd level-support. De skal kontrollere, at enhedsobjektet findes, er aktiveret og er synkroniseret i Entra ID.'
                )
            }
            'Join.DomainNotHybrid' = @{
                Message = 'Enheden er tilsluttet domænet, men endnu ikke hybrid Entra-tilsluttet.'
                Steps   = @(
                    'Vent et stykke tid, og kør kontrollen igen. Hybrid join gennemføres, når Entra Connect har synkroniseret computerobjektet.'
                    'Hvis det stadig fejler, så send rapporten til 2nd level-support. De skal kontrollere, at OU''en er i Entra Connects synkroniseringsomfang, og se loggen User Device Registration.'
                )
            }
            'Events.KnownCode' = @{
                Message = 'Fejlkoden {0} blev set {1} gang(e) i hændelseslogs. {2}'
                Steps   = @(
                    'Åbn "Alle detaljer", og find koden i hændelsestidslinjen for at se, hvilken komponent der rapporterede den.'
                    'Send rapporten til 2nd level-support.'
                )
            }
            'Events.UnknownCode' = @{
                Message = 'Fejlkoden {0} blev set {1} gang(e) i hændelseslogs. {2}'
                Steps   = @(
                    'Åbn "Alle detaljer", og find koden i hændelsestidslinjen for at se, hvilken komponent der rapporterede den.'
                    'Send rapporten til 2nd level-support.'
                )
            }
            'Script.CheckFailed' = @{
                Message = 'Kontrollen "{0}" stoppede med en fejl: {1}'
                Steps   = @(
                    'De øvrige kontroller er upåvirkede.'
                    'Send rapporten til 2nd level-support. Det er en fejl i værktøjet.'
                )
            }
            'Script.NotElevated' = @{
                Message = 'Værktøjet kører ikke som administrator.'
                Steps   = @(
                    'Luk værktøjet, og start det igen fra en forhøjet prompt (Kør som administrator).'
                    'Uden administratorrettigheder er TPM, BitLocker, nogle registreringsdatabasenøgler og hændelseslogs ufuldstændige.'
                )
            }
        }
    }
    de = @{
        Ui = @{
            Running = 'Gerät wird geprüft...'
            VerdictRed = 'Es wurde ein Problem gefunden'
            VerdictYellow = 'Bitte prüfen'
            VerdictGreen = 'Keine Probleme gefunden'
            VerdictGreenText = 'Es wurden keine Fehler oder Warnungen gefunden. Funktioniert das Gerät weiterhin nicht wie erwartet, senden Sie den Bericht an den Second-Level-Support.'
            VerdictUnmanaged = 'Dieses Gerät wird nicht verwaltet'
            DoNow = 'Das ist jetzt zu tun'
            PhaseProfile = 'Profil'
            PhaseJoin = 'Beitritt'
            PhaseEnrollment = 'Registrierung'
            PhaseDeviceSetup = 'Geräte-Setup'
            PhaseUserSetup = 'Benutzer-Setup'
            StatusOk = 'OK'
            StatusFailed = 'Fehlgeschlagen'
            StatusPending = 'Ausstehend'
            StatusUnknown = 'Unbekannt'
            StatusStarting = 'Wird gestartet...'
            StatusChecking = 'Prüfe: {0}...'
            StatusDone = 'Fertig. {0} Fehler, {1} Warnungen.'
            SevError = 'Fehler'
            SevWarning = 'Warnung'
            SevInfo = 'Info'
            StepDevice = 'Gerät'
            StepAutopilot = 'Autopilot-Profil'
            StepJoin = 'Beitrittsstatus'
            StepHybrid = 'Hybrid Join'
            StepTpm = 'TPM'
            StepMdm = 'MDM-Registrierung'
            StepEsp = 'Enrollment Status Page'
            StepApps = 'Apps und Skripte'
            StepNetwork = 'Netzwerk und Zeit'
            StepEndpoints = 'Endpunkte und TLS'
            StepMisc = 'BitLocker und Bereitstellung'
            StepEvents = 'Ereignisprotokolle'
            BtnCopy = 'In Ticket kopieren'
            BtnCollect = 'Protokolle sammeln'
            BtnOpenReport = 'Bericht öffnen'
            BtnAllDetails = 'Alle Details'
            TabOverview = 'Übersicht'
            TabFindings = 'Befunde'
            TabChecks = 'Prüfungen'
            TabLog = 'Protokoll'
            StatErrors = 'Fehler'
            StatWarnings = 'Warnungen'
            StatInfo = 'Info'
            NeedsLook = 'Bitte ansehen'
            BtnOpen = 'Öffnen'
            BtnTheme = 'Design'
            BtnLanguage = 'Sprache'
            SelectFinding = 'Wählen Sie einen Befund, um zu sehen, was zu tun ist.'
            NoFindings = 'Keine Probleme erkannt.'
            SerialNumber = 'Seriennummer'
            LogStepDone = '{0}: {1} Befund(e)'
            LogReport = 'Bericht: {0}'
            LogTicketFile = 'Ticket-Text: {0}'
            LogOpenFailed = 'Der Bericht konnte hier nicht geöffnet werden. Verwenden Sie stattdessen Alle Details.'
            LogCollecting = 'Protokolle werden gesammelt, das dauert eine Minute...'
            LogCollected = 'Protokolle: {0}'
            LogCollectFailed = 'Das Sammeln ist fehlgeschlagen: {0}'
            LogCopied = 'Die Zusammenfassung wurde in die Zwischenablage kopiert.'
            LogCopyFailed = 'Das Kopieren in die Zwischenablage ist fehlgeschlagen: {0}'
            BtnUsb = 'Auf USB speichern'
            BtnSend = 'An Support senden'
            LogUsbNone = 'Kein USB-Laufwerk gefunden. USB-Laufwerk anschließen und erneut versuchen.'
            LogUsbSaved = 'Auf USB gespeichert: {0}'
            LogUsbFailed = 'Speichern auf USB fehlgeschlagen: {0}'
            LogSending = 'Protokolle werden an {0} gesendet...'
            LogSent = 'An den Support gesendet: {0}'
            LogSendFailed = 'Die Protokolle konnten nicht gesendet werden: {0}'
            LogUploadRejected = 'Upload ist deaktiviert: {0}'
            UploadNotHttps = 'die Upload-Adresse ist keine gültige https-Adresse.'
            UploadNotBlob = 'die Upload-Adresse ist keine Azure Blob Storage-Adresse.'
            UploadPermissions = 'die SAS darf nur Schreibrechte haben (Berechtigungen c, w oder a) und muss signiert sein.'
            UploadExpired = 'die SAS ist abgelaufen.'
            ConsoleFindings = 'Befunde'
            ConsolePhases = 'Phasen'
            ConsoleWindowClosed = 'Das Fenster wurde geschlossen, bevor die Prüfungen beendet waren.'
            ConsoleReport = 'Bericht'
            ConsoleJson = 'JSON'
            ConsoleTicket = 'Ticket-Text'
            ConsoleLogs = 'Protokolle'
            TicketTime = 'Datum und Uhrzeit'
            TicketComputer = 'Computer'
            TicketModel = 'Modell'
            TicketOsBuild = 'OS-Build'
            TicketPhases = 'Phasen'
            TicketFindings = 'Fehler und Warnungen'
            TicketNone = 'Keine'
            TicketReport = 'Bericht'
        }
        Findings = @{
            'Device.LowDisk' = @{
                Message = 'Auf dem Systemlaufwerk sind nur {0} GB frei, was App-Installationen scheitern lassen kann.'
                Steps   = @(
                    'Geben Sie Speicherplatz auf dem Systemlaufwerk frei, bis mindestens 10 GB verfügbar sind.'
                    'Löschen Sie nicht benötigte Dateien und führen Sie die Prüfung erneut aus.'
                    'Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Device.PendingReboot' = @{
                Message = 'Ein Neustart steht aus ({0}).'
                Steps   = @(
                    'Starten Sie das Gerät neu, sobald es unbedenklich ist, und führen Sie die Prüfung erneut aus. Ein ausstehender Neustart kann MSI-Installationen während der Enrollment Status Page blockieren.'
                )
            }
            'Tpm.NotPresent' = @{
                Message = 'Auf diesem Gerät wurde kein TPM erkannt.'
                Steps   = @(
                    'Öffnen Sie die Firmware-Einstellungen (BIOS/UEFI) und aktivieren Sie das TPM (fTPM oder PTT).'
                    'Starten Sie das Gerät neu und führen Sie die Prüfung aus. Ein TPM wird für Self-Deploying, Pre-Provisioning und den Schlüsselschutz von Windows Hello benötigt.'
                    'Hat das Gerät gar kein TPM, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Tpm.NotReady' = @{
                Message = 'Das TPM ist vorhanden, aber nicht bereit.'
                Steps   = @(
                    'Prüfen Sie die TPM-Einstellungen in der Firmware (BIOS/UEFI).'
                    'Löschen Sie das TPM in der Firmware oder in der Windows-Sicherheit, starten Sie das Gerät neu und versuchen Sie es erneut.'
                    'Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Tpm.SpecVersion' = @{
                Message = 'Das Autopilot-Profil erfordert TPM-Nachweis (Attestation), die TPM-Version ist jedoch {0}.'
                Steps   = @(
                    'Self-Deploying und Pre-Provisioning benötigen TPM 2.0.'
                    'Prüfen Sie in der Firmware (BIOS/UEFI), ob das TPM auf Version 2.0 umgestellt werden kann.'
                    'Ist das nicht möglich, senden Sie den Bericht an den Second-Level-Support. Das Gerät braucht einen anderen Bereitstellungsmodus oder ein anderes Gerät.'
                )
            }
            'Tpm.NoAttestation' = @{
                Message = 'Das TPM meldet, dass es keinen Nachweis (Attestation) durchführen kann.'
                Steps   = @(
                    'Aktualisieren Sie die TPM-Firmware und das BIOS/UEFI des Geräts.'
                    'Löschen Sie das TPM, starten Sie das Gerät neu und versuchen Sie es erneut.'
                    'Prüfen Sie, ob das Gerät die TPM-Zertifikat-Endpunkte (Intel, AMD, Qualcomm) erreichen kann. Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Tpm.NoEkCert' = @{
                Message = 'Im TPM wurde kein EK-Zertifikat gefunden.'
                Steps   = @(
                    'Stellen Sie sicher, dass das Gerät online ist. Das EK-Zertifikat wird bei der ersten Verwendung vom TPM-Hersteller (Intel, AMD, Qualcomm) abgerufen.'
                    'Führen Sie die Prüfung nach einigen Minuten erneut aus.'
                    'Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Autopilot.NoProfile' = @{
                Message = 'Auf dem Gerät wurde kein Autopilot-Profil gefunden.'
                Steps   = @(
                    'Prüfen Sie, ob das Gerät früh im OOBE mit dem Internet verbunden ist.'
                    'Prüfen Sie in Intune, ob der Hardware-Hash registriert und ein Profil zugewiesen ist (Status Assigned).'
                    'Starten Sie das Gerät neu und versuchen Sie es erneut.'
                    'Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Autopilot.Disabled' = @{
                Message = 'IsAutoPilotDisabled ist auf 1 gesetzt, daher hat das Gerät kein Profil vom Autopilot-Dienst erhalten.'
                Steps   = @(
                    'Prüfen Sie in Intune, ob das Gerät in Autopilot registriert ist und ein Profil zugewiesen hat.'
                    'Stellen Sie sicher, dass das Gerät Internetzugang hat, starten Sie es neu und versuchen Sie es erneut.'
                    'Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Mdm.AttemptsFailed' = @{
                Message = 'Die MDM-Registrierung ist {0}-mal mit {1} fehlgeschlagen. Letzter Versuch: {2}.'
                Steps   = @(
                    'In Intune prüfen, ob der Benutzer eine Intune-Lizenz hat und im MDM-Benutzerbereich liegt.'
                    'Die Registrierungsbeschränkungen prüfen und in Intune und Entra ID nach einem alten Geräteeintrag mit dieser Seriennummer suchen.'
                    'Senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Esp.StaleFailure' = @{
                Message = 'Die Enrollment Status Page ist bei einem früheren Fehler stehen geblieben ({0}), das Gerät wurde aber inzwischen bei Intune registriert.'
                Steps   = @(
                    'Die Enrollment Status Page läuft aus diesem Zustand nicht weiter. Das Gerät zurücksetzen und Autopilot neu starten.'
                    'Tritt derselbe Fehler bei einem sauberen Versuch erneut auf, Intune-Lizenz, Registrierungsbeschränkungen und alte Geräteeinträge für diese Seriennummer prüfen.'
                    'Senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Esp.CategoryFailed' = @{
                Message = 'Die Kategorie {0} der Enrollment Status Page ist fehlgeschlagen.'
                Steps   = @(
                    'Öffnen Sie "Alle Details" und suchen Sie in den ESP-Elementen und den App-Listen nach dem fehlgeschlagenen Element.'
                    'Notieren Sie den Namen des fehlgeschlagenen Elements.'
                    'Senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Mdm.SyncStale' = @{
                Message = 'Die letzte erfolgreiche Intune-Synchronisierung war {0}.'
                Steps   = @(
                    'Stellen Sie sicher, dass das Gerät online ist.'
                    'Starten Sie eine Synchronisierung: Einstellungen, Konten, Auf Arbeits- oder Schulkonto zugreifen, Konto auswählen, Info, Synchronisieren.'
                    'Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Mdm.CertInvalid' = @{
                Message = 'Das Intune-MDM-Zertifikat ist {0} (Registrierung {1}).'
                Steps   = @(
                    'Das Gerät kann ohne gültiges Zertifikat nicht mit Intune synchronisieren und muss erneut registriert werden.'
                    'Senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Mdm.NoTasks' = @{
                Message = 'Für die Registrierung {0} wurden keine geplanten EnterpriseMgmt-Aufgaben gefunden.'
                Steps   = @(
                    'Die Registrierung wirkt unvollständig oder beschädigt. Starten Sie das Gerät neu und führen Sie die Prüfung erneut aus.'
                    'Fehlen die Aufgaben weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Mdm.Unmanaged' = @{
                Message = 'Dieses Gerät ist weder Entra ID noch einer Domäne beigetreten und nicht in Intune registriert.'
                Steps   = @(
                    'Auf einem nicht verwalteten Gerät gibt es bei der Registrierung nichts zu diagnostizieren.'
                    'Soll das Gerät verwaltet werden, stellen Sie sicher, dass es im OOBE online ist, damit das Autopilot-Profil geladen werden kann, und führen Sie die Prüfung erneut aus.'
                )
            }
            'Mdm.NotEnrolled' = @{
                Message = 'Auf dem Gerät wurde keine Intune-MDM-Registrierung gefunden.'
                Steps   = @(
                    'Prüfen Sie in Intune, ob der Benutzer eine Intune-Lizenz hat und sich registrieren darf (MDM-Benutzerbereich, Registrierungseinschränkungen).'
                    'Starten Sie das Gerät neu und versuchen Sie es erneut.'
                    'Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support. Dort kann das Ereignisprotokoll DeviceManagement geprüft werden.'
                )
            }
            'Mdm.MultipleEnrollments' = @{
                Message = 'Auf dem Gerät wurden {0} Intune-Registrierungen gefunden.'
                Steps   = @(
                    'Alte Registrierungseinträge einer früheren Registrierung können die Richtliniensynchronisierung stören. Senden Sie den Bericht an den Second-Level-Support, damit sie bereinigt werden.'
                )
            }
            'Esp.ItemFailed' = @{
                Message = 'Das Element der Enrollment Status Page ist fehlgeschlagen: {0}.'
                Steps   = @(
                    'Öffnen Sie "Alle Details" und prüfen Sie den Status dieses Elements (Pfad: {1}).'
                    'Sehen Sie in der Win32-App-Liste, der MSI-App-Liste und den IME-Protokollfehlern nach demselben Element.'
                    'Senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Esp.ItemInProgress' = @{
                Message = 'Die Enrollment Status Page wartet noch auf: {0}.'
                Steps   = @(
                    'Warten Sie einige Minuten. Große Apps können lange zur Installation brauchen.'
                    'Hängt die Enrollment Status Page nach 15 Minuten immer noch, senden Sie den Bericht an den Second-Level-Support. Dieses Element ist das, worauf sie wartet.'
                )
            }
            'Apps.MsiFailed' = @{
                Message = 'Die MSI-App (LOB) {1} ({0}) ist fehlgeschlagen: {2}.'
                Steps   = @(
                    'Notieren Sie den Fehler: {3}.'
                    'Prüfen Sie, ob während des Setups sowohl MSI-Apps (LOB) als auch Win32-Apps zugewiesen sind. Das Mischen während der Enrollment Status Page ist eine häufige Fehlerursache.'
                    'Senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Apps.Win32Failed' = @{
                Message = 'Die Win32-App {0} ist fehlgeschlagen (Erzwingungsstatus {2}).'
                Steps   = @(
                    'Notieren Sie den Fehler: {3}.'
                    'Senden Sie den Bericht an den Second-Level-Support und geben Sie die App-ID {1} an.'
                )
            }
            'Scripts.PlatformFailed' = @{
                Message = 'Das Plattformskript {0} ist fehlgeschlagen.'
                Steps   = @(
                    'Öffnen Sie "Alle Details" und sehen Sie bei den Plattformskripten die Ergebnisdetails ein.'
                    'Ein fehlgeschlagenes Skript wird höchstens dreimal wiederholt und behebt sich daher nicht von selbst.'
                    'Senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Ime.ServiceNotRunning' = @{
                Message = 'Der Dienst Intune Management Extension ist {0}.'
                Steps   = @(
                    'Win32-Apps und Skripte können nicht ausgeführt werden, solange der Dienst nicht läuft.'
                    'Starten Sie den Dienst "Microsoft Intune Management Extension" in den Diensten (services.msc) oder starten Sie das Gerät neu.'
                    'Wird er erneut beendet, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Ime.NotInstalled' = @{
                Message = 'Die Intune Management Extension ist nicht installiert.'
                Steps   = @(
                    'Das ist normal, wenn dem Gerät keine Win32-Apps, Skripte oder Problembehebungen zugewiesen sind.'
                    'Sind welche zugewiesen, warten Sie auf die nächste Intune-Synchronisierung und führen Sie die Prüfung erneut aus.'
                )
            }
            'Network.ClockSkew' = @{
                Message = 'Die Uhr dieses Geräts geht um {0} Sekunden falsch, was Anmeldung und TLS stört.'
                Steps   = @(
                    'Korrigieren Sie Datum, Uhrzeit und Zeitzone in den Einstellungen oder im BIOS/UEFI.'
                    'Stellen Sie sicher, dass UDP-Port 123 zu time.windows.com nicht blockiert ist.'
                    'Starten Sie das Gerät neu und führen Sie die Prüfung erneut aus.'
                )
            }
            'Network.NoNtp' = @{
                Message = 'Der Zeitserver time.windows.com hat nicht geantwortet.'
                Steps   = @(
                    'Prüfen Sie, ob Datum und Uhrzeit korrekt sind. Eine falsche Zeit stört Anmeldung und TPM-Nachweis (Attestation).'
                    'Bitten Sie das Netzwerkteam, UDP-Port 123 zu time.windows.com zuzulassen.'
                    'Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Network.EndpointUnreachable' = @{
                Message = 'Das Gerät kann {0}:{1} ({2}) nicht erreichen. {3}'
                Steps   = @(
                    'Prüfen Sie Netzwerkkabel oder WLAN und ob das Internet funktioniert.'
                    'Bitten Sie das Netzwerkteam, {0} auf Port {1} in der Firewall freizugeben.'
                    'Der Test verbindet direkt ohne Proxy. Benötigt das Netzwerk einen Proxy oder besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Network.TpmEndpointUnreachable' = @{
                Message = 'Der TPM-Zertifikat-Endpunkt {0} ({2}) ist nicht erreichbar. {3}'
                Steps   = @(
                    'Das ist nur relevant, wenn das Autopilot-Profil TPM-Nachweis (Attestation) verwendet (Self-Deploying oder Pre-Provisioning).'
                    'Bitten Sie in diesem Fall das Netzwerkteam, {0} auf Port {1} zuzulassen.'
                )
            }
            'Network.TlsFailed' = @{
                Message = 'Der TLS-Handshake zu {0} ({1}) ist fehlgeschlagen. {2}'
                Steps   = @(
                    'Etwas im Netzwerkpfad stört TLS, zum Beispiel eine Firewall oder ein Proxy, der den Datenverkehr prüft.'
                    'Bitten Sie das Netzwerkteam, {0} von der TLS-Inspektion auszunehmen.'
                    'Prüfen Sie, ob Datum und Uhrzeit korrekt sind. Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Network.TlsInspection' = @{
                Message = 'Das Zertifikat für {0} stammt von einem unerwarteten Aussteller: {1}.'
                Steps   = @(
                    'Das sieht nach TLS-Inspektion aus. Microsoft verlangt, dass diese Endpunkte von der Inspektion ausgenommen werden.'
                    'Bitten Sie das Netzwerkteam, {0} von der TLS-Inspektion auszunehmen.'
                    'Senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Hybrid.NoDc' = @{
                Message = 'Für {0} konnte kein Domänencontroller gefunden werden.'
                Steps   = @(
                    'Verbinden Sie das Gerät mit dem Firmennetzwerk (LAN oder VPN vor der Anmeldung) und führen Sie die Prüfung erneut aus.'
                    'Die Benutzeranmeldung nach Hybrid Join benötigt eine Verbindung zu einem Domänencontroller, es sei denn, das Profil überspringt die Konnektivitätsprüfung.'
                    'Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Hybrid.NotDomainJoined' = @{
                Message = 'Das Profil ist auf Hybrid Join eingestellt, aber das Gerät ist der Domäne nicht beigetreten.'
                Steps   = @(
                    'Verbinden Sie das Gerät mit dem Firmennetzwerk (LAN oder VPN) und versuchen Sie es erneut.'
                    'Senden Sie den Bericht an den Second-Level-Support. Dort sollten die Zuweisung des Domain-Join-Profils, der Intune Connector for Active Directory (Dienst, Ereignisprotokoll, OU-Berechtigungen) und die ODJ-Ereignisse in der Zeitleiste geprüft werden.'
                )
            }
            'Join.DeviceAuth' = @{
                Message = 'Der Geräteauthentifizierungsstatus ist {0}.'
                Steps   = @(
                    'Warten Sie einige Minuten und führen Sie die Prüfung erneut aus.'
                    'Senden Sie den Bericht an den Second-Level-Support. Dort sollte geprüft werden, ob das Geräteobjekt in Entra ID vorhanden, aktiviert und synchronisiert ist.'
                )
            }
            'Join.DomainNotHybrid' = @{
                Message = 'Das Gerät ist der Domäne beigetreten, aber noch nicht per Hybrid Join mit Entra verbunden.'
                Steps   = @(
                    'Warten Sie eine Weile und führen Sie die Prüfung erneut aus. Hybrid Join wird abgeschlossen, sobald Entra Connect das Computerobjekt synchronisiert hat.'
                    'Besteht das Problem weiterhin, senden Sie den Bericht an den Second-Level-Support. Dort sollte geprüft werden, ob die OU im Synchronisierungsbereich von Entra Connect liegt, und das Protokoll User Device Registration eingesehen werden.'
                )
            }
            'Events.KnownCode' = @{
                Message = 'Der Fehlercode {0} wurde {1}-mal in den Ereignisprotokollen gefunden. {2}'
                Steps   = @(
                    'Öffnen Sie "Alle Details" und suchen Sie den Code in der Ereigniszeitleiste, um zu sehen, welche Komponente ihn gemeldet hat.'
                    'Senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Events.UnknownCode' = @{
                Message = 'Der Fehlercode {0} wurde {1}-mal in den Ereignisprotokollen gefunden. {2}'
                Steps   = @(
                    'Öffnen Sie "Alle Details" und suchen Sie den Code in der Ereigniszeitleiste, um zu sehen, welche Komponente ihn gemeldet hat.'
                    'Senden Sie den Bericht an den Second-Level-Support.'
                )
            }
            'Script.CheckFailed' = @{
                Message = 'Die Prüfung "{0}" wurde mit einem Fehler beendet: {1}'
                Steps   = @(
                    'Die übrigen Prüfungen sind nicht betroffen.'
                    'Senden Sie den Bericht an den Second-Level-Support. Das ist ein Fehler im Werkzeug.'
                )
            }
            'Script.NotElevated' = @{
                Message = 'Das Werkzeug läuft nicht als Administrator.'
                Steps   = @(
                    'Schließen Sie das Werkzeug und starten Sie es erneut in einer Eingabeaufforderung mit erhöhten Rechten (Als Administrator ausführen).'
                    'Ohne Administratorrechte sind TPM, BitLocker, einige Registrierungsschlüssel und Ereignisprotokolle unvollständig.'
                )
            }
        }
    }
    fr = @{
        Ui = @{
            Running = 'Vérification de l''appareil...'
            VerdictRed = 'Un problème a été détecté'
            VerdictYellow = 'Points à vérifier'
            VerdictGreen = 'Aucun problème détecté'
            VerdictGreenText = 'Aucune erreur ni aucun avertissement n''a été trouvé. Si l''appareil ne fonctionne toujours pas comme prévu, envoyez le rapport au support de niveau 2.'
            VerdictUnmanaged = 'Cet appareil n''est pas géré'
            DoNow = 'À faire maintenant'
            PhaseProfile = 'Profil'
            PhaseJoin = 'Jointure'
            PhaseEnrollment = 'Inscription'
            PhaseDeviceSetup = 'Config. appareil'
            PhaseUserSetup = 'Config. utilisateur'
            StatusOk = 'OK'
            StatusFailed = 'Échec'
            StatusPending = 'En attente'
            StatusUnknown = 'Inconnu'
            StatusStarting = 'Démarrage...'
            StatusChecking = 'Vérification : {0}...'
            StatusDone = 'Terminé. {0} erreur(s), {1} avertissement(s).'
            SevError = 'Erreur'
            SevWarning = 'Avertissement'
            SevInfo = 'Info'
            StepDevice = 'Appareil'
            StepAutopilot = 'Profil Autopilot'
            StepJoin = 'État de la jointure'
            StepHybrid = 'Jointure hybride'
            StepTpm = 'TPM'
            StepMdm = 'Inscription MDM'
            StepEsp = 'Enrollment Status Page'
            StepApps = 'Applications et scripts'
            StepNetwork = 'Réseau et heure'
            StepEndpoints = 'Points de terminaison et TLS'
            StepMisc = 'BitLocker et distribution'
            StepEvents = 'Journaux d''événements'
            BtnCopy = 'Copier dans le ticket'
            BtnCollect = 'Collecter les journaux'
            BtnOpenReport = 'Ouvrir le rapport'
            BtnAllDetails = 'Tous les détails'
            TabOverview = 'Aperçu'
            TabFindings = 'Constats'
            TabChecks = 'Vérifications'
            TabLog = 'Journal'
            StatErrors = 'Erreurs'
            StatWarnings = 'Avertissements'
            StatInfo = 'Info'
            NeedsLook = 'À examiner'
            BtnOpen = 'Ouvrir'
            BtnTheme = 'Thème'
            BtnLanguage = 'Langue'
            SelectFinding = 'Sélectionnez un constat pour voir quoi faire.'
            NoFindings = 'Aucun problème détecté.'
            SerialNumber = 'Numéro de série'
            LogStepDone = '{0} : {1} constat(s)'
            LogReport = 'Rapport : {0}'
            LogTicketFile = 'Texte du ticket : {0}'
            LogOpenFailed = 'Impossible d''ouvrir le rapport ici. Utilisez Tous les détails à la place.'
            LogCollecting = 'Collecte des journaux en cours, cela prend une minute...'
            LogCollected = 'Journaux : {0}'
            LogCollectFailed = 'La collecte a échoué : {0}'
            LogCopied = 'Le résumé a été copié dans le presse-papiers.'
            LogCopyFailed = 'Impossible de copier dans le presse-papiers : {0}'
            BtnUsb = 'Enregistrer sur USB'
            BtnSend = 'Envoyer au support'
            LogUsbNone = 'Aucune clé USB trouvée. Insérez une clé USB et réessayez.'
            LogUsbSaved = 'Enregistré sur USB : {0}'
            LogUsbFailed = 'Impossible d''enregistrer sur USB : {0}'
            LogSending = 'Envoi des journaux vers {0}...'
            LogSent = 'Envoyé au support : {0}'
            LogSendFailed = 'Impossible d''envoyer les journaux : {0}'
            LogUploadRejected = 'L''envoi est désactivé : {0}'
            UploadNotHttps = 'l''adresse d''envoi n''est pas une adresse https valide.'
            UploadNotBlob = 'l''adresse d''envoi n''est pas une adresse Azure Blob Storage.'
            UploadPermissions = 'la SAS doit être en écriture seule (autorisations c, w ou a) et signée.'
            UploadExpired = 'la SAS a expiré.'
            ConsoleFindings = 'Constats'
            ConsolePhases = 'Phases'
            ConsoleWindowClosed = 'La fenêtre a été fermée avant la fin des vérifications.'
            ConsoleReport = 'Rapport'
            ConsoleJson = 'JSON'
            ConsoleTicket = 'Texte du ticket'
            ConsoleLogs = 'Journaux'
            TicketTime = 'Date et heure'
            TicketComputer = 'Ordinateur'
            TicketModel = 'Modèle'
            TicketOsBuild = 'Build du système'
            TicketPhases = 'Phases'
            TicketFindings = 'Erreurs et avertissements'
            TicketNone = 'Aucun'
            TicketReport = 'Rapport'
        }
        Findings = @{
            'Device.LowDisk' = @{
                Message = 'Il ne reste que {0} Go d''espace libre sur le lecteur système, ce qui peut faire échouer l''installation des applications.'
                Steps   = @(
                    'Libérez de l''espace sur le lecteur système jusqu''à disposer d''au moins 10 Go.'
                    'Supprimez les fichiers inutiles, puis relancez la vérification.'
                    'Si le problème persiste, envoyez le rapport au support de niveau 2.'
                )
            }
            'Device.PendingReboot' = @{
                Message = 'Un redémarrage est en attente ({0}).'
                Steps   = @(
                    'Redémarrez l''appareil dès que c''est possible sans risque, puis relancez la vérification. Un redémarrage en attente peut bloquer les installations MSI pendant l''Enrollment Status Page.'
                )
            }
            'Tpm.NotPresent' = @{
                Message = 'Aucun TPM n''a été détecté sur cet appareil.'
                Steps   = @(
                    'Ouvrez les paramètres du firmware (BIOS/UEFI) et activez le TPM (fTPM ou PTT).'
                    'Redémarrez l''appareil et lancez la vérification. Un TPM est nécessaire pour le mode self-deploying, le pre-provisioning et la protection des clés Windows Hello.'
                    'Si l''appareil n''a aucun TPM, envoyez le rapport au support de niveau 2.'
                )
            }
            'Tpm.NotReady' = @{
                Message = 'Le TPM est présent mais n''est pas prêt.'
                Steps   = @(
                    'Vérifiez les paramètres du TPM dans le firmware (BIOS/UEFI).'
                    'Effacez le TPM dans le firmware ou dans Sécurité Windows, redémarrez l''appareil et réessayez.'
                    'Si le problème persiste, envoyez le rapport au support de niveau 2.'
                )
            }
            'Tpm.SpecVersion' = @{
                Message = 'Le profil Autopilot exige l''attestation TPM, mais la version du TPM est {0}.'
                Steps   = @(
                    'Le mode self-deploying et le pre-provisioning nécessitent un TPM 2.0.'
                    'Vérifiez dans le firmware (BIOS/UEFI) si le TPM peut passer en version 2.0.'
                    'Si ce n''est pas possible, envoyez le rapport au support de niveau 2. L''appareil nécessite un autre mode de déploiement ou un autre appareil.'
                )
            }
            'Tpm.NoAttestation' = @{
                Message = 'Le TPM signale qu''il ne peut pas effectuer d''attestation.'
                Steps   = @(
                    'Mettez à jour le firmware du TPM et le BIOS/UEFI de l''appareil.'
                    'Effacez le TPM, puis redémarrez l''appareil et réessayez.'
                    'Vérifiez que l''appareil peut joindre les points de terminaison des certificats TPM (Intel, AMD, Qualcomm). Si le problème persiste, envoyez le rapport au support de niveau 2.'
                )
            }
            'Tpm.NoEkCert' = @{
                Message = 'Aucun certificat EK n''a été trouvé dans le TPM.'
                Steps   = @(
                    'Vérifiez que l''appareil est en ligne. Le certificat EK est récupéré auprès du fabricant du TPM (Intel, AMD, Qualcomm) lors de la première utilisation.'
                    'Relancez la vérification après quelques minutes.'
                    'Si le problème persiste, envoyez le rapport au support de niveau 2.'
                )
            }
            'Autopilot.NoProfile' = @{
                Message = 'Aucun profil Autopilot n''a été trouvé sur l''appareil.'
                Steps   = @(
                    'Vérifiez que l''appareil est connecté à Internet dès le début de l''OOBE.'
                    'Dans Intune, vérifiez que le hachage matériel est enregistré et qu''un profil est affecté (état Assigned).'
                    'Redémarrez l''appareil et réessayez.'
                    'Si le problème persiste, envoyez le rapport au support de niveau 2.'
                )
            }
            'Autopilot.Disabled' = @{
                Message = 'IsAutoPilotDisabled est défini sur 1 : l''appareil n''a donc pas reçu de profil du service Autopilot.'
                Steps   = @(
                    'Dans Intune, vérifiez que l''appareil est enregistré dans Autopilot et qu''un profil lui est affecté.'
                    'Vérifiez que l''appareil a accès à Internet, puis redémarrez-le et réessayez.'
                    'Si le problème persiste, envoyez le rapport au support de niveau 2.'
                )
            }
            'Mdm.AttemptsFailed' = @{
                Message = 'L''inscription MDM a échoué {0} fois avec {1}. Dernière tentative : {2}.'
                Steps   = @(
                    'Vérifiez dans Intune que l''utilisateur dispose d''une licence Intune et fait partie de l''étendue utilisateur MDM.'
                    'Vérifiez les restrictions d''inscription et recherchez un ancien enregistrement d''appareil avec ce numéro de série dans Intune et Entra ID.'
                    'Envoyez le rapport au support de niveau 2.'
                )
            }
            'Esp.StaleFailure' = @{
                Message = 'L''Enrollment Status Page s''est arrêtée sur un échec antérieur ({0}), mais l''appareil a depuis été inscrit dans Intune.'
                Steps   = @(
                    'L''Enrollment Status Page ne reprend pas à partir de cet état. Réinitialisez l''appareil et relancez Autopilot.'
                    'Si la même erreur revient lors d''une nouvelle tentative propre, vérifiez la licence Intune, les restrictions d''inscription et les anciens enregistrements d''appareil pour ce numéro de série.'
                    'Envoyez le rapport au support de niveau 2.'
                )
            }
            'Esp.CategoryFailed' = @{
                Message = 'La catégorie {0} de l''Enrollment Status Page a échoué.'
                Steps   = @(
                    'Ouvrez "Tous les détails" et cherchez, dans les éléments suivis par l''ESP et dans les listes d''applications, l''élément en échec.'
                    'Notez le nom de l''élément en échec.'
                    'Envoyez le rapport au support de niveau 2.'
                )
            }
            'Mdm.SyncStale' = @{
                Message = 'La dernière synchronisation Intune réussie date de {0}.'
                Steps   = @(
                    'Vérifiez que l''appareil est en ligne.'
                    'Lancez une synchronisation : Paramètres, Comptes, Accès Professionnel ou Scolaire, sélectionnez le compte, Informations, Synchroniser.'
                    'Si le problème persiste, envoyez le rapport au support de niveau 2.'
                )
            }
            'Mdm.CertInvalid' = @{
                Message = 'Le certificat MDM Intune est {0} pour l''inscription {1}.'
                Steps   = @(
                    'L''appareil ne peut pas se synchroniser avec Intune sans certificat valide et doit être inscrit à nouveau.'
                    'Envoyez le rapport au support de niveau 2.'
                )
            }
            'Mdm.NoTasks' = @{
                Message = 'Aucune tâche planifiée EnterpriseMgmt n''a été trouvée pour l''inscription {0}.'
                Steps   = @(
                    'L''inscription semble incomplète ou endommagée. Redémarrez l''appareil et relancez la vérification.'
                    'Si les tâches sont toujours absentes, envoyez le rapport au support de niveau 2.'
                )
            }
            'Mdm.Unmanaged' = @{
                Message = 'Cet appareil n''est joint ni à Entra ID ni à un domaine et n''est pas inscrit dans Intune.'
                Steps   = @(
                    'Il n''y a rien à diagnostiquer côté inscription sur un appareil non géré.'
                    'Si l''appareil doit être géré, vérifiez qu''il est en ligne pendant l''OOBE pour que le profil Autopilot puisse être téléchargé, puis relancez la vérification.'
                )
            }
            'Mdm.NotEnrolled' = @{
                Message = 'Aucune inscription MDM Intune n''a été trouvée sur l''appareil.'
                Steps   = @(
                    'Dans Intune, vérifiez que l''utilisateur dispose d''une licence Intune et est autorisé à inscrire un appareil (étendue des utilisateurs MDM, restrictions d''inscription).'
                    'Redémarrez l''appareil et réessayez.'
                    'Si le problème persiste, envoyez le rapport au support de niveau 2. Il pourra consulter le journal d''événements DeviceManagement.'
                )
            }
            'Mdm.MultipleEnrollments' = @{
                Message = '{0} inscriptions Intune ont été trouvées sur l''appareil.'
                Steps   = @(
                    'D''anciennes entrées d''une inscription précédente peuvent perturber la synchronisation des stratégies. Envoyez le rapport au support de niveau 2 pour qu''elles soient nettoyées.'
                )
            }
            'Esp.ItemFailed' = @{
                Message = 'L''élément de l''Enrollment Status Page a échoué : {0}.'
                Steps   = @(
                    'Ouvrez "Tous les détails" et vérifiez l''état de cet élément (chemin : {1}).'
                    'Consultez la liste des applications Win32, celle des applications MSI et les erreurs du journal IME pour le même élément.'
                    'Envoyez le rapport au support de niveau 2.'
                )
            }
            'Esp.ItemInProgress' = @{
                Message = 'L''Enrollment Status Page attend encore : {0}.'
                Steps   = @(
                    'Patientez quelques minutes. L''installation des grosses applications peut être longue.'
                    'Si l''Enrollment Status Page est toujours bloquée après 15 minutes, envoyez le rapport au support de niveau 2. Cet élément est celui qu''elle attend.'
                )
            }
            'Apps.MsiFailed' = @{
                Message = 'L''application MSI (LOB) {1} ({0}) a échoué : {2}.'
                Steps   = @(
                    'Notez l''erreur : {3}.'
                    'Vérifiez si des applications MSI (LOB) et des applications Win32 sont toutes deux affectées pendant la configuration. Les mélanger pendant l''Enrollment Status Page est une cause fréquente d''échecs.'
                    'Envoyez le rapport au support de niveau 2.'
                )
            }
            'Apps.Win32Failed' = @{
                Message = 'L''application Win32 {0} a échoué (état d''application {2}).'
                Steps   = @(
                    'Notez l''erreur : {3}.'
                    'Envoyez le rapport au support de niveau 2 en indiquant l''identifiant d''application {1}.'
                )
            }
            'Scripts.PlatformFailed' = @{
                Message = 'Le script de plateforme {0} a échoué.'
                Steps   = @(
                    'Ouvrez "Tous les détails" et consultez les scripts de plateforme pour le détail du résultat.'
                    'Un script en échec n''est pas relancé plus de trois fois, il ne se corrigera donc pas de lui-même.'
                    'Envoyez le rapport au support de niveau 2.'
                )
            }
            'Ime.ServiceNotRunning' = @{
                Message = 'Le service Intune Management Extension est {0}.'
                Steps   = @(
                    'Les applications Win32 et les scripts ne peuvent pas s''exécuter tant que le service n''est pas démarré.'
                    'Démarrez le service "Microsoft Intune Management Extension" dans Services (services.msc) ou redémarrez l''appareil.'
                    'S''il s''arrête de nouveau, envoyez le rapport au support de niveau 2.'
                )
            }
            'Ime.NotInstalled' = @{
                Message = 'L''Intune Management Extension n''est pas installée.'
                Steps   = @(
                    'C''est normal si aucune application Win32, aucun script ni aucune mesure corrective n''est affecté à l''appareil.'
                    'Si certains sont affectés, attendez la prochaine synchronisation Intune et relancez la vérification.'
                )
            }
            'Network.ClockSkew' = @{
                Message = 'L''horloge de cet appareil est décalée de {0} secondes, ce qui perturbe la connexion et TLS.'
                Steps   = @(
                    'Corrigez la date, l''heure et le fuseau horaire dans les Paramètres ou dans le BIOS/UEFI.'
                    'Vérifiez que le port UDP 123 vers time.windows.com n''est pas bloqué.'
                    'Redémarrez l''appareil et relancez la vérification.'
                )
            }
            'Network.NoNtp' = @{
                Message = 'Le serveur de temps time.windows.com n''a pas répondu.'
                Steps   = @(
                    'Vérifiez que la date et l''heure sont correctes. Une heure erronée perturbe la connexion et l''attestation TPM.'
                    'Demandez à l''équipe réseau d''autoriser le port UDP 123 vers time.windows.com.'
                    'Si le problème persiste, envoyez le rapport au support de niveau 2.'
                )
            }
            'Network.EndpointUnreachable' = @{
                Message = 'L''appareil ne peut pas joindre {0}:{1} ({2}). {3}'
                Steps   = @(
                    'Vérifiez le câble réseau ou le Wi-Fi, et que l''accès à Internet fonctionne.'
                    'Demandez à l''équipe réseau d''ouvrir {0} sur le port {1} dans le pare-feu.'
                    'Le test se connecte directement, sans proxy. Si le réseau exige un proxy ou si le problème persiste, envoyez le rapport au support de niveau 2.'
                )
            }
            'Network.TpmEndpointUnreachable' = @{
                Message = 'Le point de terminaison de certificat TPM {0} ({2}) est inaccessible. {3}'
                Steps   = @(
                    'Cela n''a d''importance que si le profil Autopilot utilise l''attestation TPM (self-deploying ou pre-provisioning).'
                    'Dans ce cas, demandez à l''équipe réseau d''autoriser {0} sur le port {1}.'
                )
            }
            'Network.TlsFailed' = @{
                Message = 'La négociation TLS avec {0} ({1}) a échoué. {2}'
                Steps   = @(
                    'Un élément du chemin réseau perturbe TLS, par exemple un pare-feu ou un proxy qui inspecte le trafic.'
                    'Demandez à l''équipe réseau d''exclure {0} de l''inspection TLS.'
                    'Vérifiez que la date et l''heure sont correctes. Si le problème persiste, envoyez le rapport au support de niveau 2.'
                )
            }
            'Network.TlsInspection' = @{
                Message = 'Le certificat de {0} provient d''un émetteur inattendu : {1}.'
                Steps   = @(
                    'Cela ressemble à une inspection TLS. Microsoft exige que ces points de terminaison soient exclus de l''inspection.'
                    'Demandez à l''équipe réseau d''exclure {0} de l''inspection TLS.'
                    'Envoyez le rapport au support de niveau 2.'
                )
            }
            'Hybrid.NoDc' = @{
                Message = 'Aucun contrôleur de domaine n''a été trouvé pour {0}.'
                Steps   = @(
                    'Connectez l''appareil au réseau de l''entreprise (LAN ou VPN avant ouverture de session) et relancez la vérification.'
                    'L''ouverture de session utilisateur après la jointure hybride nécessite une connexion à un contrôleur de domaine, sauf si le profil ignore la vérification de connectivité.'
                    'Si le problème persiste, envoyez le rapport au support de niveau 2.'
                )
            }
            'Hybrid.NotDomainJoined' = @{
                Message = 'Le profil est défini sur la jointure hybride, mais l''appareil n''est pas joint au domaine.'
                Steps   = @(
                    'Connectez l''appareil au réseau de l''entreprise (LAN ou VPN) et réessayez.'
                    'Envoyez le rapport au support de niveau 2. Il doit vérifier l''affectation du profil Domain Join, l''Intune Connector for Active Directory (service, journal d''événements, autorisations sur l''unité d''organisation) et les événements ODJ dans la chronologie.'
                )
            }
            'Join.DeviceAuth' = @{
                Message = 'L''état d''authentification de l''appareil est {0}.'
                Steps   = @(
                    'Patientez quelques minutes et relancez la vérification.'
                    'Envoyez le rapport au support de niveau 2. Il doit vérifier que l''objet appareil existe, est activé et est synchronisé dans Entra ID.'
                )
            }
            'Join.DomainNotHybrid' = @{
                Message = 'L''appareil est joint au domaine mais pas encore joint en hybride à Entra.'
                Steps   = @(
                    'Patientez un moment et relancez la vérification. La jointure hybride se termine une fois que Entra Connect a synchronisé l''objet ordinateur.'
                    'Si le problème persiste, envoyez le rapport au support de niveau 2. Il doit vérifier que l''unité d''organisation est dans l''étendue de synchronisation d''Entra Connect et consulter le journal User Device Registration.'
                )
            }
            'Events.KnownCode' = @{
                Message = 'Le code d''erreur {0} a été observé {1} fois dans les journaux d''événements. {2}'
                Steps   = @(
                    'Ouvrez "Tous les détails" et retrouvez le code dans la chronologie des événements pour voir quel composant l''a signalé.'
                    'Envoyez le rapport au support de niveau 2.'
                )
            }
            'Events.UnknownCode' = @{
                Message = 'Le code d''erreur {0} a été observé {1} fois dans les journaux d''événements. {2}'
                Steps   = @(
                    'Ouvrez "Tous les détails" et retrouvez le code dans la chronologie des événements pour voir quel composant l''a signalé.'
                    'Envoyez le rapport au support de niveau 2.'
                )
            }
            'Script.CheckFailed' = @{
                Message = 'La vérification "{0}" s''est arrêtée sur une erreur : {1}'
                Steps   = @(
                    'Les autres vérifications ne sont pas affectées.'
                    'Envoyez le rapport au support de niveau 2. Il s''agit d''un bogue de l''outil.'
                )
            }
            'Script.NotElevated' = @{
                Message = 'L''outil ne s''exécute pas en tant qu''administrateur.'
                Steps   = @(
                    'Fermez l''outil et relancez-le depuis une invite de commandes avec élévation (Exécuter en tant qu''administrateur).'
                    'Sans droits d''administrateur, le TPM, BitLocker, certaines clés de Registre et les journaux d''événements sont incomplets.'
                )
            }
        }
    }
    it = @{
        Ui = @{
            Running = 'Controllo del dispositivo in corso...'
            VerdictRed = 'È stato rilevato un problema'
            VerdictYellow = 'Da verificare'
            VerdictGreen = 'Nessun problema rilevato'
            VerdictGreenText = 'Non sono stati trovati errori o avvisi. Se il dispositivo continua a non funzionare come previsto, invia il rapporto al supporto di secondo livello.'
            VerdictUnmanaged = 'Questo dispositivo non è gestito'
            DoNow = 'Da fare adesso'
            PhaseProfile = 'Profilo'
            PhaseJoin = 'Join'
            PhaseEnrollment = 'Registrazione'
            PhaseDeviceSetup = 'Setup dispositivo'
            PhaseUserSetup = 'Setup utente'
            StatusOk = 'OK'
            StatusFailed = 'Non riuscito'
            StatusPending = 'In attesa'
            StatusUnknown = 'Sconosciuto'
            StatusStarting = 'Avvio in corso...'
            StatusChecking = 'Controllo: {0}...'
            StatusDone = 'Completato. {0} errori, {1} avvisi.'
            SevError = 'Errore'
            SevWarning = 'Avviso'
            SevInfo = 'Info'
            StepDevice = 'Dispositivo'
            StepAutopilot = 'Profilo Autopilot'
            StepJoin = 'Stato del join'
            StepHybrid = 'Join ibrido'
            StepTpm = 'TPM'
            StepMdm = 'Registrazione MDM'
            StepEsp = 'Enrollment Status Page'
            StepApps = 'App e script'
            StepNetwork = 'Rete e ora'
            StepEndpoints = 'Endpoint e TLS'
            StepMisc = 'BitLocker e distribuzione'
            StepEvents = 'Registri eventi'
            BtnCopy = 'Copia nel ticket'
            BtnCollect = 'Raccogli i log'
            BtnOpenReport = 'Apri rapporto'
            BtnAllDetails = 'Tutti i dettagli'
            TabOverview = 'Panoramica'
            TabFindings = 'Rilevamenti'
            TabChecks = 'Controlli'
            TabLog = 'Log'
            StatErrors = 'Errori'
            StatWarnings = 'Avvisi'
            StatInfo = 'Info'
            NeedsLook = 'Da controllare'
            BtnOpen = 'Apri'
            BtnTheme = 'Tema'
            BtnLanguage = 'Lingua'
            SelectFinding = 'Seleziona un rilevamento per vedere cosa fare.'
            NoFindings = 'Nessun problema rilevato.'
            SerialNumber = 'Numero di serie'
            LogStepDone = '{0}: {1} rilevamento/i'
            LogReport = 'Rapporto: {0}'
            LogTicketFile = 'Testo del ticket: {0}'
            LogOpenFailed = 'Impossibile aprire qui il rapporto. Usa Tutti i dettagli.'
            LogCollecting = 'Raccolta dei log in corso, ci vuole circa un minuto...'
            LogCollected = 'Log: {0}'
            LogCollectFailed = 'Raccolta non riuscita: {0}'
            LogCopied = 'Il riepilogo è stato copiato negli appunti.'
            LogCopyFailed = 'Impossibile copiare negli appunti: {0}'
            BtnUsb = 'Salva su USB'
            BtnSend = 'Invia al supporto'
            LogUsbNone = 'Nessuna unità USB trovata. Inserisci un''unità USB e riprova.'
            LogUsbSaved = 'Salvato su USB: {0}'
            LogUsbFailed = 'Impossibile salvare su USB: {0}'
            LogSending = 'Invio dei log a {0}...'
            LogSent = 'Inviato al supporto: {0}'
            LogSendFailed = 'Impossibile inviare i log: {0}'
            LogUploadRejected = 'Il caricamento è disattivato: {0}'
            UploadNotHttps = 'l''indirizzo di caricamento non è un indirizzo https valido.'
            UploadNotBlob = 'l''indirizzo di caricamento non è un indirizzo di Azure Blob Storage.'
            UploadPermissions = 'la SAS deve essere di sola scrittura (autorizzazioni c, w o a) e firmata.'
            UploadExpired = 'la SAS è scaduta.'
            ConsoleFindings = 'Rilevamenti'
            ConsolePhases = 'Fasi'
            ConsoleWindowClosed = 'La finestra è stata chiusa prima del termine dei controlli.'
            ConsoleReport = 'Rapporto'
            ConsoleJson = 'JSON'
            ConsoleTicket = 'Testo del ticket'
            ConsoleLogs = 'Log'
            TicketTime = 'Data e ora'
            TicketComputer = 'Computer'
            TicketModel = 'Modello'
            TicketOsBuild = 'Build del sistema'
            TicketPhases = 'Fasi'
            TicketFindings = 'Errori e avvisi'
            TicketNone = 'Nessuno'
            TicketReport = 'Rapporto'
        }
        Findings = @{
            'Device.LowDisk' = @{
                Message = 'Sul disco di sistema restano solo {0} GB liberi, e questo può far fallire l''installazione delle app.'
                Steps   = @(
                    'Libera spazio sul disco di sistema fino ad avere almeno 10 GB liberi.'
                    'Elimina i file non necessari ed esegui di nuovo il controllo.'
                    'Se il problema persiste, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Device.PendingReboot' = @{
                Message = 'È in sospeso un riavvio ({0}).'
                Steps   = @(
                    'Riavvia il dispositivo quando è sicuro farlo ed esegui di nuovo il controllo. Un riavvio in sospeso può bloccare le installazioni MSI durante l''Enrollment Status Page.'
                )
            }
            'Tpm.NotPresent' = @{
                Message = 'Su questo dispositivo non è stato rilevato alcun TPM.'
                Steps   = @(
                    'Apri le impostazioni del firmware (BIOS/UEFI) e abilita il TPM (fTPM o PTT).'
                    'Riavvia il dispositivo ed esegui il controllo. Il TPM è necessario per self-deploying, pre-provisioning e la protezione delle chiavi di Windows Hello.'
                    'Se il dispositivo non ha alcun TPM, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Tpm.NotReady' = @{
                Message = 'Il TPM è presente ma non è pronto.'
                Steps   = @(
                    'Controlla le impostazioni del TPM nel firmware (BIOS/UEFI).'
                    'Cancella il TPM nel firmware o in Sicurezza di Windows, riavvia il dispositivo e riprova.'
                    'Se il problema persiste, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Tpm.SpecVersion' = @{
                Message = 'Il profilo Autopilot richiede l''attestazione TPM, ma la versione del TPM è {0}.'
                Steps   = @(
                    'Self-deploying e pre-provisioning richiedono TPM 2.0.'
                    'Verifica nel firmware (BIOS/UEFI) se il TPM può essere impostato sulla versione 2.0.'
                    'Se non è possibile, invia il rapporto al supporto di secondo livello. Il dispositivo richiede un altro metodo di distribuzione o un altro dispositivo.'
                )
            }
            'Tpm.NoAttestation' = @{
                Message = 'Il TPM segnala di non poter eseguire l''attestazione.'
                Steps   = @(
                    'Aggiorna il firmware del TPM e il BIOS/UEFI del dispositivo.'
                    'Cancella il TPM, poi riavvia il dispositivo e riprova.'
                    'Verifica che il dispositivo raggiunga gli endpoint dei certificati TPM (Intel, AMD, Qualcomm). Se il problema persiste, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Tpm.NoEkCert' = @{
                Message = 'Nel TPM non è stato trovato alcun certificato EK.'
                Steps   = @(
                    'Assicurati che il dispositivo sia online. Il certificato EK viene scaricato dal produttore del TPM (Intel, AMD, Qualcomm) al primo utilizzo.'
                    'Esegui di nuovo il controllo dopo qualche minuto.'
                    'Se il problema persiste, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Autopilot.NoProfile' = @{
                Message = 'Sul dispositivo non è stato trovato alcun profilo Autopilot.'
                Steps   = @(
                    'Verifica che il dispositivo sia connesso a Internet fin dall''inizio dell''OOBE.'
                    'In Intune verifica che l''hardware hash sia registrato e che sia assegnato un profilo (stato Assigned).'
                    'Riavvia il dispositivo e riprova.'
                    'Se il problema persiste, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Autopilot.Disabled' = @{
                Message = 'IsAutoPilotDisabled è impostato su 1, quindi il dispositivo non ha ricevuto un profilo dal servizio Autopilot.'
                Steps   = @(
                    'In Intune verifica che il dispositivo sia registrato in Autopilot e che abbia un profilo assegnato.'
                    'Assicurati che il dispositivo abbia accesso a Internet, poi riavvialo e riprova.'
                    'Se il problema persiste, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Mdm.AttemptsFailed' = @{
                Message = 'La registrazione MDM non è riuscita {0} volta/e con {1}. Ultimo tentativo: {2}.'
                Steps   = @(
                    'Verifica in Intune che l''utente abbia una licenza Intune e rientri nell''ambito utente MDM.'
                    'Verifica le restrizioni di registrazione e cerca un vecchio record del dispositivo con questo numero di serie in Intune ed Entra ID.'
                    'Invia il rapporto al supporto di secondo livello.'
                )
            }
            'Esp.StaleFailure' = @{
                Message = 'La Enrollment Status Page si è fermata su un errore precedente ({0}), ma il dispositivo è stato nel frattempo registrato in Intune.'
                Steps   = @(
                    'La Enrollment Status Page non riprende da questo stato. Reimposta il dispositivo e riavvia Autopilot.'
                    'Se lo stesso errore si ripresenta in un tentativo pulito, verifica la licenza Intune, le restrizioni di registrazione e i vecchi record del dispositivo per questo numero di serie.'
                    'Invia il rapporto al supporto di secondo livello.'
                )
            }
            'Esp.CategoryFailed' = @{
                Message = 'La categoria {0} dell''Enrollment Status Page non è riuscita.'
                Steps   = @(
                    'Apri "Tutti i dettagli" e cerca negli elementi monitorati dall''ESP e negli elenchi delle app l''elemento che ha avuto esito negativo.'
                    'Annota il nome dell''elemento in errore.'
                    'Invia il rapporto al supporto di secondo livello.'
                )
            }
            'Mdm.SyncStale' = @{
                Message = 'L''ultima sincronizzazione Intune riuscita risale a {0}.'
                Steps   = @(
                    'Assicurati che il dispositivo sia online.'
                    'Avvia una sincronizzazione: Impostazioni, Account, Accesso aziendale o istituto di istruzione, seleziona l''account, Info, Sincronizza.'
                    'Se il problema persiste, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Mdm.CertInvalid' = @{
                Message = 'Il certificato MDM di Intune è {0} per la registrazione {1}.'
                Steps   = @(
                    'Senza un certificato valido il dispositivo non può sincronizzarsi con Intune e deve essere registrato di nuovo.'
                    'Invia il rapporto al supporto di secondo livello.'
                )
            }
            'Mdm.NoTasks' = @{
                Message = 'Non sono state trovate attività pianificate EnterpriseMgmt per la registrazione {0}.'
                Steps   = @(
                    'La registrazione sembra incompleta o danneggiata. Riavvia il dispositivo ed esegui di nuovo il controllo.'
                    'Se le attività mancano ancora, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Mdm.Unmanaged' = @{
                Message = 'Questo dispositivo non è aggiunto a Entra ID né a un dominio e non è registrato in Intune.'
                Steps   = @(
                    'Su un dispositivo non gestito non c''è nulla da diagnosticare per la registrazione.'
                    'Se il dispositivo deve essere gestito, assicurati che sia online durante l''OOBE in modo che il profilo Autopilot possa essere scaricato, poi esegui di nuovo il controllo.'
                )
            }
            'Mdm.NotEnrolled' = @{
                Message = 'Sul dispositivo non è stata trovata alcuna registrazione MDM di Intune.'
                Steps   = @(
                    'In Intune verifica che l''utente abbia una licenza Intune e sia autorizzato alla registrazione (ambito utenti MDM, restrizioni di registrazione).'
                    'Riavvia il dispositivo e riprova.'
                    'Se il problema persiste, invia il rapporto al supporto di secondo livello. Potrà controllare il registro eventi DeviceManagement.'
                )
            }
            'Mdm.MultipleEnrollments' = @{
                Message = 'Sul dispositivo sono state trovate {0} registrazioni Intune.'
                Steps   = @(
                    'Vecchie voci di una registrazione precedente possono compromettere la sincronizzazione dei criteri. Invia il rapporto al supporto di secondo livello perché vengano ripulite.'
                )
            }
            'Esp.ItemFailed' = @{
                Message = 'L''elemento dell''Enrollment Status Page non è riuscito: {0}.'
                Steps   = @(
                    'Apri "Tutti i dettagli" e controlla lo stato di questo elemento (percorso: {1}).'
                    'Consulta l''elenco delle app Win32, quello delle app MSI e gli errori del log IME per lo stesso elemento.'
                    'Invia il rapporto al supporto di secondo livello.'
                )
            }
            'Esp.ItemInProgress' = @{
                Message = 'L''Enrollment Status Page è ancora in attesa di: {0}.'
                Steps   = @(
                    'Attendi qualche minuto. L''installazione delle app di grandi dimensioni può richiedere molto tempo.'
                    'Se dopo 15 minuti l''Enrollment Status Page è ancora bloccata, invia il rapporto al supporto di secondo livello. Questo elemento è quello che sta aspettando.'
                )
            }
            'Apps.MsiFailed' = @{
                Message = 'L''app MSI (LOB) {1} ({0}) non è riuscita: {2}.'
                Steps   = @(
                    'Annota l''errore: {3}.'
                    'Verifica se durante il setup sono assegnate sia app MSI (LOB) sia app Win32. Mescolarle durante l''Enrollment Status Page è una causa frequente di errori.'
                    'Invia il rapporto al supporto di secondo livello.'
                )
            }
            'Apps.Win32Failed' = @{
                Message = 'L''app Win32 {0} non è riuscita (stato di applicazione {2}).'
                Steps   = @(
                    'Annota l''errore: {3}.'
                    'Invia il rapporto al supporto di secondo livello indicando l''ID app {1}.'
                )
            }
            'Scripts.PlatformFailed' = @{
                Message = 'Lo script di piattaforma {0} non è riuscito.'
                Steps   = @(
                    'Apri "Tutti i dettagli" e consulta gli script di piattaforma per i dettagli del risultato.'
                    'Uno script non riuscito non viene ritentato più di tre volte, quindi non si risolve da solo.'
                    'Invia il rapporto al supporto di secondo livello.'
                )
            }
            'Ime.ServiceNotRunning' = @{
                Message = 'Il servizio Intune Management Extension è {0}.'
                Steps   = @(
                    'Le app Win32 e gli script non possono essere eseguiti finché il servizio non è in esecuzione.'
                    'Avvia il servizio "Microsoft Intune Management Extension" in Servizi (services.msc) oppure riavvia il dispositivo.'
                    'Se si ferma di nuovo, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Ime.NotInstalled' = @{
                Message = 'L''Intune Management Extension non è installata.'
                Steps   = @(
                    'È normale se al dispositivo non sono assegnati app Win32, script o correzioni.'
                    'Se ne sono assegnati, attendi la prossima sincronizzazione Intune ed esegui di nuovo il controllo.'
                )
            }
            'Network.ClockSkew' = @{
                Message = 'L''orologio di questo dispositivo è sfasato di {0} secondi, il che compromette l''accesso e TLS.'
                Steps   = @(
                    'Correggi data, ora e fuso orario in Impostazioni o nel BIOS/UEFI.'
                    'Assicurati che la porta UDP 123 verso time.windows.com non sia bloccata.'
                    'Riavvia il dispositivo ed esegui di nuovo il controllo.'
                )
            }
            'Network.NoNtp' = @{
                Message = 'Il server dell''ora time.windows.com non ha risposto.'
                Steps   = @(
                    'Verifica che data e ora siano corrette. Un''ora errata compromette l''accesso e l''attestazione TPM.'
                    'Chiedi al team di rete di consentire la porta UDP 123 verso time.windows.com.'
                    'Se il problema persiste, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Network.EndpointUnreachable' = @{
                Message = 'Il dispositivo non riesce a raggiungere {0}:{1} ({2}). {3}'
                Steps   = @(
                    'Controlla il cavo di rete o il Wi-Fi e che Internet funzioni.'
                    'Chiedi al team di rete di aprire {0} sulla porta {1} nel firewall.'
                    'Il test si connette direttamente, senza proxy. Se la rete richiede un proxy o il problema persiste, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Network.TpmEndpointUnreachable' = @{
                Message = 'L''endpoint dei certificati TPM {0} ({2}) non è raggiungibile. {3}'
                Steps   = @(
                    'Conta solo se il profilo Autopilot usa l''attestazione TPM (self-deploying o pre-provisioning).'
                    'In tal caso chiedi al team di rete di consentire {0} sulla porta {1}.'
                )
            }
            'Network.TlsFailed' = @{
                Message = 'L''handshake TLS verso {0} ({1}) non è riuscito. {2}'
                Steps   = @(
                    'Qualcosa nel percorso di rete interferisce con TLS, ad esempio un firewall o un proxy che ispeziona il traffico.'
                    'Chiedi al team di rete di escludere {0} dall''ispezione TLS.'
                    'Verifica che data e ora siano corrette. Se il problema persiste, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Network.TlsInspection' = @{
                Message = 'Il certificato di {0} proviene da un emittente imprevisto: {1}.'
                Steps   = @(
                    'Sembra un''ispezione TLS. Microsoft richiede che questi endpoint siano esclusi dall''ispezione.'
                    'Chiedi al team di rete di escludere {0} dall''ispezione TLS.'
                    'Invia il rapporto al supporto di secondo livello.'
                )
            }
            'Hybrid.NoDc' = @{
                Message = 'Non è stato trovato alcun controller di dominio per {0}.'
                Steps   = @(
                    'Collega il dispositivo alla rete aziendale (LAN o VPN prima dell''accesso) ed esegui di nuovo il controllo.'
                    'L''accesso dell''utente dopo il join ibrido richiede una connessione a un controller di dominio, a meno che il profilo ignori il controllo di connettività.'
                    'Se il problema persiste, invia il rapporto al supporto di secondo livello.'
                )
            }
            'Hybrid.NotDomainJoined' = @{
                Message = 'Il profilo è impostato sul join ibrido, ma il dispositivo non è aggiunto al dominio.'
                Steps   = @(
                    'Collega il dispositivo alla rete aziendale (LAN o VPN) e riprova.'
                    'Invia il rapporto al supporto di secondo livello. Dovrà verificare l''assegnazione del profilo Domain Join, l''Intune Connector for Active Directory (servizio, registro eventi, autorizzazioni sull''unità organizzativa) e gli eventi ODJ nella sequenza temporale.'
                )
            }
            'Join.DeviceAuth' = @{
                Message = 'Lo stato di autenticazione del dispositivo è {0}.'
                Steps   = @(
                    'Attendi qualche minuto ed esegui di nuovo il controllo.'
                    'Invia il rapporto al supporto di secondo livello. Dovrà verificare che l''oggetto dispositivo esista, sia abilitato e sincronizzato in Entra ID.'
                )
            }
            'Join.DomainNotHybrid' = @{
                Message = 'Il dispositivo è aggiunto al dominio ma non ancora in join ibrido con Entra.'
                Steps   = @(
                    'Attendi un po'' ed esegui di nuovo il controllo. Il join ibrido si completa dopo che Entra Connect ha sincronizzato l''oggetto computer.'
                    'Se il problema persiste, invia il rapporto al supporto di secondo livello. Dovrà verificare che l''unità organizzativa rientri nell''ambito di sincronizzazione di Entra Connect e consultare il registro User Device Registration.'
                )
            }
            'Events.KnownCode' = @{
                Message = 'Il codice di errore {0} è stato rilevato {1} volte nei registri eventi. {2}'
                Steps   = @(
                    'Apri "Tutti i dettagli" e cerca il codice nella sequenza temporale degli eventi per vedere quale componente lo ha segnalato.'
                    'Invia il rapporto al supporto di secondo livello.'
                )
            }
            'Events.UnknownCode' = @{
                Message = 'Il codice di errore {0} è stato rilevato {1} volte nei registri eventi. {2}'
                Steps   = @(
                    'Apri "Tutti i dettagli" e cerca il codice nella sequenza temporale degli eventi per vedere quale componente lo ha segnalato.'
                    'Invia il rapporto al supporto di secondo livello.'
                )
            }
            'Script.CheckFailed' = @{
                Message = 'Il controllo "{0}" si è interrotto con un errore: {1}'
                Steps   = @(
                    'Gli altri controlli non sono interessati.'
                    'Invia il rapporto al supporto di secondo livello. Si tratta di un errore dello strumento.'
                )
            }
            'Script.NotElevated' = @{
                Message = 'Lo strumento non è in esecuzione come amministratore.'
                Steps   = @(
                    'Chiudi lo strumento e riavvialo da un prompt con privilegi elevati (Esegui come amministratore).'
                    'Senza diritti di amministratore TPM, BitLocker, alcune chiavi di registro e i registri eventi risultano incompleti.'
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

function Get-FindingCounts {
    $counts = @{ Error = 0; Warning = 0; Info = 0 }
    foreach ($finding in $script:Findings) {
        if ($null -eq $finding) { continue }
        $severity = [string]$finding.Severity
        if ($counts.ContainsKey($severity)) { $counts[$severity]++ }
    }
    return $counts
}

# Worker mode: progress for the window, written into the synchronized hashtable.
function Set-WorkerProgress {
    param([hashtable]$State, [int]$Index, [string]$StepState, [int]$FindingCount)
    $states = ([string[]]$State['States']).Clone()
    $counts = ([int[]]$State['StepCounts']).Clone()
    $states[$Index] = $StepState
    if ($StepState -ne 'active') { $counts[$Index] = $FindingCount }
    $totals = Get-FindingCounts
    $State['StepCounts'] = $counts
    $State['ErrorCount'] = $totals['Error']
    $State['WarningCount'] = $totals['Warning']
    $State['InfoCount'] = $totals['Info']
    $State['States'] = $states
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
    if ($WorkerState) { return }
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
    if ($WorkerState) { return }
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

function Test-TlsEndpoints {
    param($Targets, [int]$TimeoutMs = 5000)
    # All TCP connections are started first, then waited for together; the TLS handshakes follow one by one.
    $items = @()
    foreach ($target in $Targets) {
        $port = 443
        if ($target.Port) { $port = $target.Port }
        $item = @{
            Target = $target; Client = $null; Async = $null; Watch = $null; Settled = $false; ConnectMs = 0; TimedOut = $false
            Result = [ordered]@{ Host = $target.Host; Port = $port; Purpose = $target.Purpose; Address = ''; Tcp = $false; Tls = $false; Ms = ''; Issuer = ''; Error = '' }
        }
        $items += $item
        try { $item.Result.Address = ([System.Net.Dns]::GetHostAddresses($target.Host) | Select-Object -First 1).IPAddressToString }
        catch {
            $item.Result.Error = 'DNS: ' + $_.Exception.Message
            $item.Settled = $true
            continue
        }
        $item.Client = New-Object System.Net.Sockets.TcpClient
        try {
            $item.Watch = [Diagnostics.Stopwatch]::StartNew()
            $item.Async = $item.Client.BeginConnect($target.Host, $port, $null, $null)
        }
        catch {
            $item.Result.Error = Get-ShortText $_.Exception.Message 150
            $item.Settled = $true
            $item.Client.Close()
            $item.Client = $null
        }
    }
    $pending = @($items | Where-Object { -not $_.Settled })
    while ($pending.Count -gt 0) {
        foreach ($item in $pending) {
            if ($item.Async.IsCompleted) {
                $item.ConnectMs = $item.Watch.ElapsedMilliseconds
                $item.Settled = $true
            }
            elseif ($item.Watch.ElapsedMilliseconds -ge $TimeoutMs) {
                $item.TimedOut = $true
                $item.Settled = $true
            }
        }
        $pending = @($items | Where-Object { -not $_.Settled })
        if ($pending.Count -gt 0) { Start-Sleep -Milliseconds 20 }
    }
    $rows = @()
    foreach ($item in $items) {
        $result = $item.Result
        $client = $item.Client
        if ($null -ne $client) {
            try {
                if ($item.TimedOut) { throw 'TCP connect timeout' }
                $client.EndConnect($item.Async)
                $result.Tcp = $true
                $result.Ms = $item.ConnectMs
                if ($item.Target.TcpOnly) { $result.Tls = 'n/a' }
                else {
                    $callback = [System.Net.Security.RemoteCertificateValidationCallback] { $true }
                    $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, $callback)
                    $ssl.AuthenticateAsClient($item.Target.Host, $null, [System.Security.Authentication.SslProtocols]::Tls12, $false)
                    $certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
                    $result.Tls = $true
                    $result.Issuer = $certificate.Issuer
                    $ssl.Dispose()
                }
            }
            catch { $result.Error = Get-ShortText $_.Exception.Message 150 }
            finally { $client.Close() }
        }
        $rows += [pscustomobject]$result
    }
    return $rows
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
    $rows = @(Test-TlsEndpoints -Targets $targets)
    for ($index = 0; $index -lt $targets.Count; $index++) {
        $target = $targets[$index]
        $port = if ($target.Port) { $target.Port } else { 443 }
        $row = $rows[$index]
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

$script:ThemeName = 'Vice'
$script:Palette = $null
$script:DiagFonts = $null
$script:PaintError = ''
$script:PaintErrorShown = $false

# Colours of the Vice family as 0xRRGGBB. Derived values are plain colours.
$script:DiagPalettes = @{
    Vice  = @{
        IsDark = $true
        Bg = 0x120D26; Card = 0x1C1535; CardAlt = 0x251C45; Stroke = 0x0B0819; Divider = 0x352A60
        Text = 0xFFF5FD; Text2 = 0xE6D5F7; Text3 = 0xB39CD6
        Accent = 0xFF4FB4; AccentHover = 0xFF64BD; OnAccent = 0x1A0718; AccentSoft = 0x522353
        Hover = 0x301E44; Pressed = 0x271A3D; Field = 0x211A3F; FieldStroke = 0x3D3070
        ErrBg = 0x4A1638; ErrFg = 0xFF6FA8; WarnBg = 0x4A2C1F; WarnFg = 0xFFB36B; OkFg = 0x2EE6D6
        Zebra = 0x20183D; Header = 0x221A42
    }
    Light = @{
        IsDark = $false
        Bg = 0xEEF1F6; Card = 0xFFFFFF; CardAlt = 0xF5F7FA; Stroke = 0xDCE1E8; Divider = 0xE6E9EF
        Text = 0x111418; Text2 = 0x454B54; Text3 = 0x636A74
        Accent = 0x005FB8; AccentHover = 0x1F72C1; OnAccent = 0xFFFFFF; AccentSoft = 0xDBE9F5
        Hover = 0xF1F1F1; Pressed = 0xF7F7F7; Field = 0xFFFFFF; FieldStroke = 0xD0D5DD
        ErrBg = 0xFDE3E5; ErrFg = 0xC42B1C; WarnBg = 0xFFF1C7; WarnFg = 0x9D5D00; OkFg = 0x0F7B0F
        Zebra = 0xF7F9FC; Header = 0xF7F9FC
    }
    Dark  = @{
        IsDark = $true
        Bg = 0x191B20; Card = 0x24272D; CardAlt = 0x2C3037; Stroke = 0x131519; Divider = 0x363A42
        Text = 0xF5F7FA; Text2 = 0xD3D7DE; Text3 = 0xA2A8B2
        Accent = 0x60CDFF; AccentHover = 0x56B8E6; OnAccent = 0x000000; AccentSoft = 0x304857
        Hover = 0x31343A; Pressed = 0x2C2F34; Field = 0x2A2E35; FieldStroke = 0x3A3F48
        ErrBg = 0x47292B; ErrFg = 0xFF99A4; WarnBg = 0x45391D; WarnFg = 0xFCE100; OkFg = 0x6CCB5F
        Zebra = 0x282B32; Header = 0x292C33
    }
}

function Select-DiagFontName {
    param($Installed, [string[]]$Names)
    foreach ($name in $Names) {
        if ($Installed.ContainsKey($name)) { return $name }
    }
    return $null
}

function Initialize-DiagFonts {
    $installed = @{}
    try {
        foreach ($family in [System.Drawing.FontFamily]::Families) { $installed[$family.Name] = $true }
    }
    catch { }
    $regular = Select-DiagFontName $installed @('Segoe UI Variable Text', 'Segoe UI')
    if (-not $regular) { $regular = [System.Drawing.SystemFonts]::MessageBoxFont.FontFamily.Name }
    $semi = Select-DiagFontName $installed @('Segoe UI Variable Text Semibold', 'Segoe UI Semibold')
    $display = Select-DiagFontName $installed @('Segoe UI Variable Display Semibold', 'Segoe UI Semibold')
    $mono = Select-DiagFontName $installed @('Cascadia Mono', 'Consolas', 'Lucida Console')
    if (-not $mono) { $mono = 'Courier New' }
    $bold = [System.Drawing.FontStyle]::Bold
    $fonts = @{}
    $fonts['Ui'] = New-Object System.Drawing.Font($regular, 9.75)
    $fonts['Small'] = New-Object System.Drawing.Font($regular, 8.25)
    $fonts['Mono'] = New-Object System.Drawing.Font($mono, 9)
    if ($semi) {
        $fonts['UiSemi'] = New-Object System.Drawing.Font($semi, 9.75)
        $fonts['SmallSemi'] = New-Object System.Drawing.Font($semi, 8.25)
    }
    else {
        $fonts['UiSemi'] = New-Object System.Drawing.Font($regular, 9.75, $bold)
        $fonts['SmallSemi'] = New-Object System.Drawing.Font($regular, 8.25, $bold)
    }
    if ($display) {
        $fonts['Title'] = New-Object System.Drawing.Font($display, 14)
        $fonts['Headline'] = New-Object System.Drawing.Font($display, 11.5)
        $fonts['Number'] = New-Object System.Drawing.Font($display, 15)
    }
    else {
        $fonts['Title'] = New-Object System.Drawing.Font($regular, 14, $bold)
        $fonts['Headline'] = New-Object System.Drawing.Font($regular, 11.5, $bold)
        $fonts['Number'] = New-Object System.Drawing.Font($regular, 15, $bold)
    }
    $script:DiagFonts = $fonts
}

function Set-DiagPalette {
    param([string]$Name)
    if (-not $script:DiagPalettes.ContainsKey($Name)) { $Name = 'Vice' }
    $source = $script:DiagPalettes[$Name]
    $palette = @{}
    foreach ($key in $source.Keys) {
        if ($key -eq 'IsDark') {
            $palette[$key] = [bool]$source[$key]
            continue
        }
        $value = [int]$source[$key]
        $palette[$key] = [System.Drawing.Color]::FromArgb(255, (($value -shr 16) -band 255), (($value -shr 8) -band 255), ($value -band 255))
    }
    $script:Palette = $palette
    $script:ThemeName = $Name
}

# Dark title bar through DwmSetWindowAttribute. Optional: every failure is ignored.
function Set-DiagTitleBar {
    param($Form, [bool]$Dark)
    try {
        if ($Form.IsDisposed -or -not $Form.IsHandleCreated) { return }
        if ($null -eq ('DiagViceNative.Dwm' -as [type])) {
            if (-not $Dark) { return }
            Add-Type -Namespace DiagViceNative -Name Dwm -ErrorAction Stop -MemberDefinition '[System.Runtime.InteropServices.DllImport("dwmapi.dll")] public static extern int DwmSetWindowAttribute(System.IntPtr hwnd, int attribute, ref int value, int size);'
        }
        $value = 0
        if ($Dark) { $value = 1 }
        $result = [DiagViceNative.Dwm]::DwmSetWindowAttribute($Form.Handle, 20, [ref]$value, 4)
        if ($result -ne 0) { [void][DiagViceNative.Dwm]::DwmSetWindowAttribute($Form.Handle, 19, [ref]$value, 4) }
    }
    catch { }
}

function Measure-DiagText {
    param([string]$Text, [string]$FontKey = 'Ui', [int]$Width = 0)
    $flags = [System.Windows.Forms.TextFormatFlags]'NoPadding, NoPrefix'
    $limit = 100000
    if ($Width -gt 0) {
        $flags = [System.Windows.Forms.TextFormatFlags]'NoPadding, NoPrefix, WordBreak'
        $limit = $Width
    }
    $proposed = New-Object System.Drawing.Size($limit, 100000)
    return [System.Windows.Forms.TextRenderer]::MeasureText($Text, $script:DiagFonts[$FontKey], $proposed, $flags)
}

function New-DiagRoundPath {
    param([System.Drawing.RectangleF]$Rect, [single]$Radius)
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    [single]$d = $Radius * 2
    if ($d -gt $Rect.Height) { $d = $Rect.Height }
    if ($d -gt $Rect.Width) { $d = $Rect.Width }
    if ($d -lt 1) {
        $path.AddRectangle($Rect)
        return $path
    }
    [single]$x = $Rect.X
    [single]$y = $Rect.Y
    [single]$right = $Rect.Right - $d
    [single]$bottom = $Rect.Bottom - $d
    $path.AddArc($x, $y, $d, $d, [single]180, [single]90)
    $path.AddArc($right, $y, $d, $d, [single]270, [single]90)
    $path.AddArc($right, $bottom, $d, $d, [single]0, [single]90)
    $path.AddArc($x, $bottom, $d, $d, [single]90, [single]90)
    $path.CloseFigure()
    return $path
}

function Enable-DiagDoubleBuffer {
    param($Control)
    try {
        $property = $Control.GetType().GetProperty('DoubleBuffered', [System.Reflection.BindingFlags]'Instance,NonPublic')
        if ($property) { $property.SetValue($Control, $true, $null) }
    }
    catch { }
}

# Colours are kept as palette keys in the control Tag (Back, Fore, Hover, Pressed), so a theme change only re-reads them.
function Set-DiagColorOne {
    param($Control)
    $tag = $Control.Tag
    if ($tag -isnot [hashtable]) { return }
    if ($tag.ContainsKey('Back')) { $Control.BackColor = $script:Palette[$tag['Back']] }
    if ($tag.ContainsKey('Fore')) { $Control.ForeColor = $script:Palette[$tag['Fore']] }
    if ($tag.ContainsKey('Hover')) { $Control.FlatAppearance.MouseOverBackColor = $script:Palette[$tag['Hover']] }
    if ($tag.ContainsKey('Pressed')) { $Control.FlatAppearance.MouseDownBackColor = $script:Palette[$tag['Pressed']] }
}

function Set-DiagControlColors {
    param($Control)
    foreach ($child in $Control.Controls) {
        Set-DiagColorOne -Control $child
        if ($child.Controls.Count -gt 0) { Set-DiagControlColors -Control $child }
        if ($child.Tag -is [hashtable] -and $child.Tag.ContainsKey('Kind')) { $child.Invalidate() }
    }
}

function Set-DiagStyle {
    param($Control, [string]$Back, [string]$Fore, [string]$Fill, [string]$Bar)
    foreach ($name in 'Back', 'Fore', 'Fill', 'Bar') {
        if ($PSBoundParameters.ContainsKey($name)) { $Control.Tag[$name] = $PSBoundParameters[$name] }
    }
    Set-DiagColorOne -Control $Control
    $Control.Invalidate()
}

# One shared Paint handler per kind. Each reads only $this.Tag and $script:Palette.
$script:PaintCard = {
    param($ctl, $pe)
    $fill = $null; $pen = $null; $barBrush = $null; $path = $null
    try {
        $tag = $ctl.Tag
        $g = $pe.Graphics
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $rect = New-Object System.Drawing.RectangleF(0.5, 0.5, ($ctl.Width - 1), ($ctl.Height - 1))
        $path = New-DiagRoundPath -Rect $rect -Radius $tag['Radius']
        $fill = New-Object System.Drawing.SolidBrush($script:Palette[$tag['Fill']])
        $pen = New-Object System.Drawing.Pen($script:Palette[$tag['Border']], 1)
        $g.FillPath($fill, $path)
        if ($tag['Bar']) {
            $barBrush = New-Object System.Drawing.SolidBrush($script:Palette[$tag['Bar']])
            $saved = $g.Save()
            $g.SetClip($path)
            $g.FillRectangle($barBrush, 0, 0, 3, $ctl.Height)
            $g.Restore($saved)
        }
        $g.DrawPath($pen, $path)
    }
    catch { if (-not $script:PaintError) { $script:PaintError = [string]$_.Exception.Message + ' at line ' + $_.InvocationInfo.ScriptLineNumber } }
    finally {
        foreach ($item in $fill, $pen, $barBrush, $path) { if ($item) { $item.Dispose() } }
    }
}

$script:PaintPill = {
    param($ctl, $pe)
    $fill = $null; $path = $null
    try {
        $tag = $ctl.Tag
        $g = $pe.Graphics
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $rect = New-Object System.Drawing.RectangleF(0.5, 0.5, ($ctl.Width - 1), ($ctl.Height - 1))
        $path = New-DiagRoundPath -Rect $rect -Radius ($rect.Height / 2)
        $fill = New-Object System.Drawing.SolidBrush($script:Palette[$tag['Fill']])
        $g.FillPath($fill, $path)
        $flags = [System.Windows.Forms.TextFormatFlags]'HorizontalCenter, VerticalCenter, SingleLine, NoPadding, NoPrefix, EndEllipsis'
        [System.Windows.Forms.TextRenderer]::DrawText($g, [string]$tag['Text'], $script:DiagFonts[$tag['Font']], $ctl.ClientRectangle, $script:Palette[$tag['Fore']], $flags)
    }
    catch { if (-not $script:PaintError) { $script:PaintError = [string]$_.Exception.Message + ' at line ' + $_.InvocationInfo.ScriptLineNumber } }
    finally {
        foreach ($item in $fill, $path) { if ($item) { $item.Dispose() } }
    }
}

$script:PaintTabs = {
    param($ctl, $pe)
    $pen = $null; $accent = $null
    try {
        $tag = $ctl.Tag
        $g = $pe.Graphics
        $height = $ctl.Height
        $pen = New-Object System.Drawing.Pen($script:Palette['Divider'], 1)
        $accent = New-Object System.Drawing.SolidBrush($script:Palette['Accent'])
        $g.DrawLine($pen, 0, ($height - 1), $ctl.Width, ($height - 1))
        $flags = [System.Windows.Forms.TextFormatFlags]'HorizontalCenter, VerticalCenter, SingleLine, NoPadding, NoPrefix'
        $items = @($tag['Items'])
        for ($i = 0; $i -lt $items.Count; $i++) {
            $item = $items[$i]
            $fontKey = 'Ui'
            $colorKey = 'Text2'
            if ($i -eq $tag['Selected']) {
                $fontKey = 'UiSemi'
                $colorKey = 'Text'
            }
            elseif ($i -eq $tag['Hot']) { $colorKey = 'Text' }
            $rect = New-Object System.Drawing.Rectangle($item['X'], 0, $item['W'], ($height - 3))
            [System.Windows.Forms.TextRenderer]::DrawText($g, [string]$item['Text'], $script:DiagFonts[$fontKey], $rect, $script:Palette[$colorKey], $flags)
            if ($i -eq $tag['Selected']) { $g.FillRectangle($accent, $item['X'], ($height - 3), $item['W'], 3) }
        }
    }
    catch { if (-not $script:PaintError) { $script:PaintError = [string]$_.Exception.Message + ' at line ' + $_.InvocationInfo.ScriptLineNumber } }
    finally {
        foreach ($item in $pen, $accent) { if ($item) { $item.Dispose() } }
    }
}

$script:PaintChecks = {
    param($ctl, $pe)
    $fill = $null; $zebra = $null; $head = $null; $pen = $null; $path = $null
    try {
        $tag = $ctl.Tag
        $g = $pe.Graphics
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $headerHeight = 28
        $rowHeight = 32
        $width = $ctl.Width
        $rect = New-Object System.Drawing.RectangleF(0.5, 0.5, ($width - 1), ($ctl.Height - 1))
        $path = New-DiagRoundPath -Rect $rect -Radius 6
        $fill = New-Object System.Drawing.SolidBrush($script:Palette['Card'])
        $zebra = New-Object System.Drawing.SolidBrush($script:Palette['Zebra'])
        $head = New-Object System.Drawing.SolidBrush($script:Palette['Header'])
        $pen = New-Object System.Drawing.Pen($script:Palette['Divider'], 1)
        $g.FillPath($fill, $path)
        $rows = @($tag['Rows'])
        $saved = $g.Save()
        $g.SetClip($path)
        $g.FillRectangle($head, 0, 0, $width, $headerHeight)
        for ($i = 0; $i -lt $rows.Count; $i++) {
            if (($i % 2) -eq 1) { $g.FillRectangle($zebra, 0, ($headerHeight + $i * $rowHeight), $width, $rowHeight) }
        }
        $g.Restore($saved)
        $g.DrawPath($pen, $path)
        $left = [System.Windows.Forms.TextFormatFlags]'Left, VerticalCenter, SingleLine, NoPadding, NoPrefix, EndEllipsis'
        $right = [System.Windows.Forms.TextFormatFlags]'Right, VerticalCenter, SingleLine, NoPadding, NoPrefix'
        $center = [System.Windows.Forms.TextFormatFlags]'HorizontalCenter, VerticalCenter, SingleLine, NoPadding, NoPrefix'
        $headRect = New-Object System.Drawing.Rectangle(16, 0, ($width - 32), $headerHeight)
        [System.Windows.Forms.TextRenderer]::DrawText($g, [string]$tag['Header'], $script:DiagFonts['SmallSemi'], $headRect, $script:Palette['Text3'], $right)
        for ($i = 0; $i -lt $rows.Count; $i++) {
            $row = $rows[$i]
            $top = $headerHeight + $i * $rowHeight
            $glyphRect = New-Object System.Drawing.Rectangle(12, $top, 26, $rowHeight)
            $nameRect = New-Object System.Drawing.Rectangle(46, $top, ($width - 46 - 80), $rowHeight)
            $countRect = New-Object System.Drawing.Rectangle(($width - 80), $top, 64, $rowHeight)
            [System.Windows.Forms.TextRenderer]::DrawText($g, [string]$row['Glyph'], $script:DiagFonts['Ui'], $glyphRect, $script:Palette[$row['Key']], $center)
            [System.Windows.Forms.TextRenderer]::DrawText($g, [string]$row['Name'], $script:DiagFonts['Ui'], $nameRect, $script:Palette['Text'], $left)
            [System.Windows.Forms.TextRenderer]::DrawText($g, [string]$row['N'], $script:DiagFonts['UiSemi'], $countRect, $script:Palette['Text2'], $right)
        }
    }
    catch { if (-not $script:PaintError) { $script:PaintError = [string]$_.Exception.Message + ' at line ' + $_.InvocationInfo.ScriptLineNumber } }
    finally {
        foreach ($item in $fill, $zebra, $head, $pen, $path) { if ($item) { $item.Dispose() } }
    }
}

# Flat buttons draw their text in Text3 while disabled, over what the button itself painted.
$script:PaintFlatButton = {
    param($ctl, $pe)
    $brush = $null
    try {
        if (-not $ctl.Enabled) {
            $brush = New-Object System.Drawing.SolidBrush($ctl.BackColor)
            $pe.Graphics.FillRectangle($brush, $ctl.ClientRectangle)
            $flags = [System.Windows.Forms.TextFormatFlags]'HorizontalCenter, VerticalCenter, SingleLine, NoPrefix, EndEllipsis'
            [System.Windows.Forms.TextRenderer]::DrawText($pe.Graphics, $ctl.Text, $ctl.Font, $ctl.ClientRectangle, $script:Palette['Text3'], $flags)
        }
    }
    catch { if (-not $script:PaintError) { $script:PaintError = [string]$_.Exception.Message + ' at line ' + $_.InvocationInfo.ScriptLineNumber } }
    finally {
        if ($brush) { $brush.Dispose() }
    }
}

# Owner-drawn cell of the findings list: row colour, severity pill, area and message.
$script:DrawFindingCell = {
    param($ctl, $de)
    $back = $null; $pillBrush = $null; $path = $null
    try {
        $g = $de.Graphics
        $column = $de.ColumnIndex
        $left = 0
        for ($i = 0; $i -lt $column; $i++) { $left += $ctl.Columns[$i].Width }
        $cell = New-Object System.Drawing.Rectangle($left, $de.Bounds.Y, $ctl.Columns[$column].Width, $de.Bounds.Height)
        $backKey = 'Card'
        if (($de.ItemIndex % 2) -eq 1) { $backKey = 'Zebra' }
        if ($de.Item.Selected) { $backKey = 'AccentSoft' }
        $back = New-Object System.Drawing.SolidBrush($script:Palette[$backKey])
        $g.FillRectangle($back, $cell)
        $severity = [string]$de.Item.Tag['Severity']
        if ($column -eq 0) {
            $fillKey = ''
            $foreKey = 'Text3'
            if ($severity -eq 'Error') {
                $fillKey = 'ErrBg'
                $foreKey = 'ErrFg'
            }
            elseif ($severity -eq 'Warning') {
                $fillKey = 'WarnBg'
                $foreKey = 'WarnFg'
            }
            $textWidth = (Measure-DiagText -Text $de.SubItem.Text -FontKey 'SmallSemi').Width
            $pillWidth = [math]::Min(($textWidth + 18), ($cell.Width - 12))
            $pillTop = $cell.Y + [int](($cell.Height - 20) / 2)
            $pill = New-Object System.Drawing.Rectangle(($cell.X + 8), $pillTop, $pillWidth, 20)
            if ($fillKey) {
                $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
                $pillRect = New-Object System.Drawing.RectangleF($pill.X, $pill.Y, $pill.Width, $pill.Height)
                $path = New-DiagRoundPath -Rect $pillRect -Radius 10
                $pillBrush = New-Object System.Drawing.SolidBrush($script:Palette[$fillKey])
                $g.FillPath($pillBrush, $path)
            }
            $flags = [System.Windows.Forms.TextFormatFlags]'HorizontalCenter, VerticalCenter, SingleLine, NoPadding, NoPrefix, EndEllipsis'
            [System.Windows.Forms.TextRenderer]::DrawText($g, $de.SubItem.Text, $script:DiagFonts['SmallSemi'], $pill, $script:Palette[$foreKey], $flags)
        }
        else {
            $colorKey = 'Text'
            if ($column -eq 1) { $colorKey = 'Text2' }
            $textRect = New-Object System.Drawing.Rectangle(($cell.X + 8), $cell.Y, ($cell.Width - 14), $cell.Height)
            $flags = [System.Windows.Forms.TextFormatFlags]'Left, VerticalCenter, SingleLine, NoPadding, NoPrefix, EndEllipsis'
            [System.Windows.Forms.TextRenderer]::DrawText($g, $de.SubItem.Text, $script:DiagFonts['Ui'], $textRect, $script:Palette[$colorKey], $flags)
        }
    }
    catch { if (-not $script:PaintError) { $script:PaintError = [string]$_.Exception.Message + ' at line ' + $_.InvocationInfo.ScriptLineNumber } }
    finally {
        foreach ($item in $back, $pillBrush, $path) { if ($item) { $item.Dispose() } }
    }
}

function New-DiagLabel {
    param($Parent, [string]$Font = 'Ui', [string]$Back = 'Bg', [string]$Fore = 'Text', [int]$X, [int]$Y, [int]$W, [int]$H, [string]$Align = 'MiddleLeft')
    $label = New-Object System.Windows.Forms.Label
    $label.AutoSize = $false
    $label.UseMnemonic = $false
    $label.AutoEllipsis = $true
    $label.Font = $script:DiagFonts[$Font]
    $label.TextAlign = $Align
    $label.SetBounds($X, $Y, $W, $H)
    $label.Tag = @{ Back = $Back; Fore = $Fore }
    [void]$Parent.Controls.Add($label)
    Set-DiagColorOne -Control $label
    return $label
}

function New-DiagTextBox {
    param($Parent, [string]$Font = 'Ui', [string]$Back = 'Card', [string]$Fore = 'Text2', [int]$X, [int]$Y, [int]$W, [int]$H, [string]$Scroll = 'None')
    $box = New-Object System.Windows.Forms.TextBox
    $box.Multiline = $true
    $box.ReadOnly = $true
    $box.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    $box.ScrollBars = $Scroll
    $box.Font = $script:DiagFonts[$Font]
    $box.SetBounds($X, $Y, $W, $H)
    $box.Tag = @{ Back = $Back; Fore = $Fore }
    [void]$Parent.Controls.Add($box)
    Set-DiagColorOne -Control $box
    return $box
}

function New-DiagCard {
    param($Parent, [int]$X, [int]$Y, [int]$W, [int]$H, [string]$Fill = 'Card', [string]$Border = 'Divider', [string]$Back = 'Bg', [string]$Bar = '')
    $card = New-Object System.Windows.Forms.Panel
    $card.SetBounds($X, $Y, $W, $H)
    $card.Tag = @{ Kind = 'Card'; Back = $Back; Fill = $Fill; Border = $Border; Bar = $Bar; Radius = 6 }
    Enable-DiagDoubleBuffer -Control $card
    $card.Add_Paint($script:PaintCard)
    [void]$Parent.Controls.Add($card)
    Set-DiagColorOne -Control $card
    return $card
}

function New-DiagPill {
    param($Parent, [int]$X, [int]$Y, [int]$W, [int]$H, [string]$Font = 'SmallSemi', [string]$Back = 'Card')
    $pill = New-Object System.Windows.Forms.Panel
    $pill.SetBounds($X, $Y, $W, $H)
    $pill.Tag = @{ Kind = 'Pill'; Back = $Back; Fill = 'CardAlt'; Fore = 'Text3'; Text = ''; Font = $Font }
    Enable-DiagDoubleBuffer -Control $pill
    $pill.Add_Paint($script:PaintPill)
    [void]$Parent.Controls.Add($pill)
    Set-DiagColorOne -Control $pill
    return $pill
}

function Set-DiagPill {
    param($Pill, [string]$Text, [string]$Fill, [string]$Fore, [switch]$AutoWidth)
    $Pill.Tag['Text'] = $Text
    $Pill.Tag['Fill'] = $Fill
    $Pill.Tag['Fore'] = $Fore
    if ($AutoWidth) { $Pill.Width = (Measure-DiagText -Text $Text -FontKey $Pill.Tag['Font']).Width + 20 }
    Set-DiagColorOne -Control $Pill
    $Pill.Invalidate()
}

function New-DiagButton {
    param($Parent, [int]$X, [int]$Y, [int]$W, [int]$H, [string]$Back = 'Bg')
    $button = New-Object System.Windows.Forms.Button
    $button.SetBounds($X, $Y, $W, $H)
    $button.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $button.FlatAppearance.BorderSize = 0
    $button.UseVisualStyleBackColor = $false
    $button.UseMnemonic = $false
    $button.Cursor = [System.Windows.Forms.Cursors]::Hand
    $button.Font = $script:DiagFonts['Ui']
    $button.Tag = @{ Kind = 'Flat'; Back = $Back; Fore = 'Text'; Hover = 'Hover'; Pressed = 'Pressed' }
    $button.Add_Paint($script:PaintFlatButton)
    [void]$Parent.Controls.Add($button)
    Set-DiagColorOne -Control $button
    return $button
}

function Get-DiagTabIndex {
    param($Tag, [int]$X)
    $items = @($Tag['Items'])
    for ($i = 0; $i -lt $items.Count; $i++) {
        if ($X -ge $items[$i]['X'] -and $X -lt ($items[$i]['X'] + $items[$i]['W'])) { return $i }
    }
    return -1
}

function Show-ReportWindow {
    param($Report, $Titles)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    if ($null -eq $script:Palette) { Set-DiagPalette -Name $script:ThemeName }
    $palette = $script:Palette
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "DiagVice - $env:COMPUTERNAME"
    $form.Width = 1200
    $form.Height = 750
    $form.StartPosition = 'CenterScreen'
    $form.TopMost = $true
    $form.BackColor = $palette['Bg']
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
        $page.UseVisualStyleBackColor = $false
        $page.BackColor = $palette['Bg']
        $grid = New-Object System.Windows.Forms.DataGridView
        $grid.Dock = 'Fill'
        $grid.ReadOnly = $true
        $grid.AllowUserToAddRows = $false
        $grid.RowHeadersVisible = $false
        $grid.SelectionMode = 'FullRowSelect'
        $grid.AutoSizeColumnsMode = 'Fill'
        $grid.AutoSizeRowsMode = 'DisplayedCells'
        $grid.DefaultCellStyle.WrapMode = 'True'
        $grid.BorderStyle = 'None'
        $grid.CellBorderStyle = 'SingleHorizontal'
        $grid.EnableHeadersVisualStyles = $false
        $grid.BackgroundColor = $palette['Bg']
        $grid.GridColor = $palette['Divider']
        $grid.DefaultCellStyle.BackColor = $palette['Card']
        $grid.DefaultCellStyle.ForeColor = $palette['Text']
        $grid.DefaultCellStyle.SelectionBackColor = $palette['AccentSoft']
        $grid.DefaultCellStyle.SelectionForeColor = $palette['Text']
        $grid.AlternatingRowsDefaultCellStyle.BackColor = $palette['Zebra']
        $grid.ColumnHeadersDefaultCellStyle.BackColor = $palette['Header']
        $grid.ColumnHeadersDefaultCellStyle.ForeColor = $palette['Text3']
        $grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = $palette['Header']
        $grid.ColumnHeadersDefaultCellStyle.SelectionForeColor = $palette['Text3']
        if ($key -eq 'Findings') {
            $grid.Add_DataBindingComplete({
                    foreach ($gridRow in $this.Rows) {
                        switch ([string]$gridRow.Cells['Severity'].Value) {
                            'Error' {
                                $gridRow.DefaultCellStyle.BackColor = $script:Palette['ErrBg']
                                $gridRow.DefaultCellStyle.ForeColor = $script:Palette['ErrFg']
                            }
                            'Warning' {
                                $gridRow.DefaultCellStyle.BackColor = $script:Palette['WarnBg']
                                $gridRow.DefaultCellStyle.ForeColor = $script:Palette['WarnFg']
                            }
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
    [void]$form.Handle
    Set-DiagTitleBar -Form $form -Dark ([bool]$palette['IsDark'])
    [void]$form.ShowDialog()
}

function Get-VerdictKey {
    param($Verdict)
    if ($Verdict.Neutral) { return 'Text3' }
    switch ($Verdict.Level) {
        'Red' { return 'ErrFg' }
        'Yellow' { return 'WarnFg' }
        default { return 'OkFg' }
    }
}

function Get-VerdictPill {
    param($Verdict, [string]$Language = $script:Lang)
    if ($Verdict.Neutral) { return @{ Text = (Get-UiText 'SevInfo' $Language); Fill = 'CardAlt'; Fore = 'Text3' } }
    switch ($Verdict.Level) {
        'Red' { return @{ Text = (Get-UiText 'SevError' $Language); Fill = 'ErrBg'; Fore = 'ErrFg' } }
        'Yellow' { return @{ Text = (Get-UiText 'SevWarning' $Language); Fill = 'WarnBg'; Fore = 'WarnFg' } }
        default { return @{ Text = (Get-UiText 'StatusOk' $Language); Fill = 'CardAlt'; Fore = 'OkFg' } }
    }
}

function Get-PhaseStyle {
    param([string]$Status)
    switch ($Status) {
        'Ok' { return @{ Fill = 'CardAlt'; Fore = 'OkFg' } }
        'Failed' { return @{ Fill = 'ErrBg'; Fore = 'ErrFg' } }
        default { return @{ Fill = 'CardAlt'; Fore = 'Text3' } }
    }
}

function Get-SeverityKey {
    param([string]$Severity)
    switch ($Severity) {
        'Error' { return 'ErrFg' }
        'Warning' { return 'WarnFg' }
        default { return 'Text3' }
    }
}

function New-DiagWindow {
    param(
        [string]$Title,
        [string]$Computer,
        [string]$Serial,
        [string]$Version,
        [string]$Author,
        [string[]]$StepKeys,
        [string]$Theme = 'Vice',
        [bool]$Advanced = $false
    )
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    Initialize-DiagFonts
    Set-DiagPalette -Name $Theme

    $form = New-Object System.Windows.Forms.Form
    $form.Text = $Title
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::None
    $form.ClientSize = New-Object System.Drawing.Size(900, 640)
    $form.StartPosition = 'CenterScreen'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.TopMost = $true
    $form.Font = $script:DiagFonts['Ui']
    $form.BackColor = $script:Palette['Bg']

    # Header: title, subtitle and flat buttons on the right
    $titleLabel = New-DiagLabel -Parent $form -Font 'Title' -Fore 'Text' -X 20 -Y 8 -W 170 -H 30
    $titleLabel.Text = $Title
    $subLabel = New-DiagLabel -Parent $form -Font 'Small' -Fore 'Text3' -X 20 -Y 40 -W 860 -H 18

    $buttons = @{}
    foreach ($key in 'Copy', 'Usb', 'Send', 'Collect', 'Language', 'Theme') {
        $buttons[$key] = New-DiagButton -Parent $form -X 600 -Y 6 -W 90 -H 32 -Back 'Bg'
    }
    foreach ($key in 'Copy', 'Usb', 'Send', 'Collect') { $buttons[$key].Enabled = $false }
    $buttons['Send'].Visible = $false

    # Stat cards
    $statKeys = @('Errors', 'Warnings', 'Info', 'Checks')
    $statCards = @{}
    $x = 16
    foreach ($key in $statKeys) {
        $card = New-DiagCard -Parent $form -X $x -Y 66 -W 209 -H 58
        $number = New-DiagLabel -Parent $card -Font 'Number' -Back 'Card' -Fore 'Text' -X 14 -Y 5 -W 180 -H 28
        $caption = New-DiagLabel -Parent $card -Font 'Small' -Back 'Card' -Fore 'Text3' -X 14 -Y 34 -W 180 -H 18
        $statCards[$key] = @{ Card = $card; Number = $number; Caption = $caption }
        $x += 219
    }

    # Tab row
    $strip = New-Object System.Windows.Forms.Panel
    $strip.SetBounds(0, 130, 900, 36)
    $strip.Tag = @{ Kind = 'Tabs'; Back = 'Bg'; Items = @(); Selected = 0; Hot = -1 }
    Enable-DiagDoubleBuffer -Control $strip
    $strip.Add_Paint($script:PaintTabs)
    $strip.Add_MouseMove({
            param($ctl, $me)
            $hot = Get-DiagTabIndex -Tag $ctl.Tag -X $me.X
            if ($hot -ne $ctl.Tag['Hot']) {
                $ctl.Tag['Hot'] = $hot
                $ctl.Invalidate()
            }
            if ($hot -ge 0) { $ctl.Cursor = [System.Windows.Forms.Cursors]::Hand }
            else { $ctl.Cursor = [System.Windows.Forms.Cursors]::Default }
        })
    $strip.Add_MouseLeave({
            if ($this.Tag['Hot'] -ne -1) {
                $this.Tag['Hot'] = -1
                $this.Invalidate()
            }
        })
    $strip.Add_MouseDown({
            param($ctl, $me)
            $index = Get-DiagTabIndex -Tag $ctl.Tag -X $me.X
            $state = $ctl.FindForm().Tag
            if ($index -ge 0 -and $state) { Set-DiagTab -Ui $state -Index $index }
        })
    [void]$form.Controls.Add($strip)

    # Pages, one per tab, 868 x 436 at (16, 172)
    $pages = @()
    foreach ($name in 'Overview', 'Findings', 'Checks', 'Log') {
        $page = New-Object System.Windows.Forms.Panel
        $page.SetBounds(16, 172, 868, 436)
        $page.Tag = @{ Back = 'Bg' }
        $page.Visible = ($name -eq 'Overview')
        [void]$form.Controls.Add($page)
        $pages += $page
    }
    $overview = $pages[0]
    $overview.AutoScroll = $true

    # Overview: verdict card
    $verdictCard = New-DiagCard -Parent $overview -X 0 -Y 0 -W 846 -H 100 -Bar 'Text3'
    $verdictHeadline = New-DiagLabel -Parent $verdictCard -Font 'Headline' -Back 'Card' -Fore 'Text' -X 18 -Y 10 -W 600 -H 26
    $verdictPill = New-DiagPill -Parent $verdictCard -X 400 -Y 13 -W 80 -H 20 -Font 'SmallSemi' -Back 'Card'
    $verdictText = New-DiagLabel -Parent $verdictCard -Font 'Ui' -Back 'Card' -Fore 'Text2' -X 18 -Y 40 -W 810 -H 54 -Align 'TopLeft'
    $progressTrack = New-Object System.Windows.Forms.Panel
    $progressTrack.SetBounds(18, 50, 810, 4)
    $progressTrack.Tag = @{ Back = 'Divider' }
    $progressFill = New-Object System.Windows.Forms.Panel
    $progressFill.SetBounds(0, 0, 0, 4)
    $progressFill.Tag = @{ Back = 'Accent' }
    [void]$progressTrack.Controls.Add($progressFill)
    [void]$verdictCard.Controls.Add($progressTrack)
    $progressTrack.BringToFront()

    # Overview: phase chips
    $phaseKeys = @('Profile', 'Join', 'Enrollment', 'DeviceSetup', 'UserSetup')
    $phasePills = @()
    $x = 0
    foreach ($key in $phaseKeys) {
        $phasePills += New-DiagPill -Parent $overview -X $x -Y 108 -W 162 -H 28 -Font 'Ui' -Back 'Bg'
        $x += 170
    }

    # Overview: do this now
    $doNowCard = New-DiagCard -Parent $overview -X 0 -Y 144 -W 846 -H 120 -Bar 'Accent'
    $doNowHeading = New-DiagLabel -Parent $doNowCard -Font 'UiSemi' -Back 'Card' -Fore 'Text' -X 18 -Y 8 -W 800 -H 20
    $doNowText = New-DiagTextBox -Parent $doNowCard -Font 'Ui' -Back 'Card' -Fore 'Text2' -X 18 -Y 32 -W 810 -H 80
    $doNowCard.Visible = $false

    # Overview: needs a look
    $needsHeading = New-DiagLabel -Parent $overview -Font 'UiSemi' -Back 'Bg' -Fore 'Text' -X 0 -Y 270 -W 846 -H 22
    $needsHeading.Visible = $false
    $needsRows = @()
    for ($i = 0; $i -lt 4; $i++) {
        $rowCard = New-DiagCard -Parent $overview -X 0 -Y 300 -W 846 -H 46 -Bar 'ErrFg'
        $rowMessage = New-DiagLabel -Parent $rowCard -Font 'Ui' -Back 'Card' -Fore 'Text' -X 18 -Y 5 -W 710 -H 20
        $rowArea = New-DiagLabel -Parent $rowCard -Font 'Small' -Back 'Card' -Fore 'Text3' -X 18 -Y 26 -W 710 -H 16
        $rowOpen = New-DiagButton -Parent $rowCard -X 752 -Y 7 -W 82 -H 32 -Back 'Card'
        $rowOpen.Tag['Finding'] = -1
        $rowOpen.Add_Click({
                $state = $this.FindForm().Tag
                if ($state) { Open-DiagFinding -Ui $state -Index ([int]$this.Tag['Finding']) }
            })
        $rowCard.Visible = $false
        $needsRows += @{ Card = $rowCard; Message = $rowMessage; Area = $rowArea; Open = $rowOpen }
    }

    # Findings tab: list and detail card
    $listCard = New-DiagCard -Parent $pages[1] -X 0 -Y 0 -W 868 -H 238
    $rowImages = New-Object System.Windows.Forms.ImageList
    $rowImages.ImageSize = New-Object System.Drawing.Size(1, 26)
    $list = New-Object System.Windows.Forms.ListView
    $list.SetBounds(3, 3, 862, 232)
    $list.View = [System.Windows.Forms.View]::Details
    $list.HeaderStyle = [System.Windows.Forms.ColumnHeaderStyle]::None
    $list.FullRowSelect = $true
    $list.HideSelection = $false
    $list.MultiSelect = $false
    $list.ShowItemToolTips = $true
    $list.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    $list.OwnerDraw = $true
    $list.SmallImageList = $rowImages
    $list.Tag = @{ Kind = 'List'; Back = 'Card'; Fore = 'Text' }
    [void]$list.Columns.Add('', 110)
    [void]$list.Columns.Add('', 120)
    [void]$list.Columns.Add('', 600)
    Enable-DiagDoubleBuffer -Control $list
    $list.Add_DrawSubItem($script:DrawFindingCell)
    $list.Add_SelectedIndexChanged({
            $state = $this.FindForm().Tag
            if ($state) { Update-DiagDetail -Ui $state }
        })
    [void]$listCard.Controls.Add($list)
    Set-DiagColorOne -Control $list

    $detailCard = New-DiagCard -Parent $pages[1] -X 0 -Y 246 -W 868 -H 186 -Bar 'Text3'
    $detailMessage = New-DiagLabel -Parent $detailCard -Font 'UiSemi' -Back 'Card' -Fore 'Text' -X 18 -Y 10 -W 834 -H 40 -Align 'TopLeft'
    $detailSteps = New-DiagTextBox -Parent $detailCard -Font 'Ui' -Back 'Card' -Fore 'Text2' -X 18 -Y 54 -W 834 -H 124 -Scroll 'Vertical'

    # Checks tab: one painted list of the checks
    $checks = New-Object System.Windows.Forms.Panel
    $checkCount = @($StepKeys).Count
    $checks.SetBounds(0, 0, 868, (28 + $checkCount * 32 + 2))
    $checkRows = @()
    foreach ($stepKey in $StepKeys) {
        $checkRows += @{ Glyph = [string][char]0x25CB; Key = 'Text3'; Name = ''; N = '' }
    }
    $checks.Tag = @{ Kind = 'Checks'; Back = 'Bg'; Rows = $checkRows; Header = '' }
    Enable-DiagDoubleBuffer -Control $checks
    $checks.Add_Paint($script:PaintChecks)
    [void]$pages[2].Controls.Add($checks)

    # Log tab: log box and the report buttons
    $logCard = New-DiagCard -Parent $pages[3] -X 0 -Y 0 -W 868 -H 384 -Fill 'Field' -Border 'FieldStroke'
    $log = New-DiagTextBox -Parent $logCard -Font 'Mono' -Back 'Field' -Fore 'Text2' -X 10 -Y 8 -W 848 -H 368 -Scroll 'Vertical'
    foreach ($entry in @(@{ Key = 'OpenReport'; X = 0 }, @{ Key = 'AllDetails'; X = 160 })) {
        $button = New-DiagButton -Parent $pages[3] -X $entry.X -Y 394 -W 150 -H 32 -Back 'Bg'
        $button.Enabled = $false
        $buttons[$entry.Key] = $button
    }

    # Status line
    $status = New-DiagLabel -Parent $form -Font 'Ui' -Fore 'Text3' -X 20 -Y 614 -W 650 -H 22
    $versionLabel = New-DiagLabel -Parent $form -Font 'Ui' -Fore 'Text3' -X 700 -Y 614 -W 180 -H 22 -Align 'MiddleRight'
    $versionLabel.Text = '{0} {1}' -f $Title, $Version
    $toolTip = New-Object System.Windows.Forms.ToolTip
    $toolTip.SetToolTip($versionLabel, $Author)

    # Menus
    $languageMenu = New-Object System.Windows.Forms.ContextMenuStrip
    for ($i = 0; $i -lt @($script:LanguageCodes).Count; $i++) {
        $item = New-Object System.Windows.Forms.ToolStripMenuItem($script:LanguageNames[$i])
        $item.Tag = $script:LanguageCodes[$i]
        $item.Add_Click({
                $state = $this.Owner.Tag
                if ($state) {
                    $script:Lang = [string]$this.Tag
                    Update-DiagLanguage -Ui $state
                }
            })
        [void]$languageMenu.Items.Add($item)
    }
    $themeMenu = New-Object System.Windows.Forms.ContextMenuStrip
    foreach ($themeName in 'Vice', 'Light', 'Dark') {
        $item = New-Object System.Windows.Forms.ToolStripMenuItem($themeName)
        $item.Tag = $themeName
        $item.Add_Click({
                $state = $this.Owner.Tag
                if ($state) { Set-DiagTheme -Ui $state -Name ([string]$this.Tag) }
            })
        [void]$themeMenu.Items.Add($item)
    }

    $form.KeyPreview = $true
    $form.Add_KeyDown({
            param($ctl, $ke)
            $state = $ctl.Tag
            if ($state -isnot [hashtable] -or $ctl.IsDisposed) { return }
            if ($ke.KeyCode -eq [System.Windows.Forms.Keys]::Escape) {
                $ke.Handled = $true
                $ctl.Close()
                return
            }
            if ($ke.Control -and $ke.KeyCode -eq [System.Windows.Forms.Keys]::Tab) {
                $count = @($state.Pages).Count
                $step = 1
                if ($ke.Shift) { $step = $count - 1 }
                Set-DiagTab -Ui $state -Index (([int]$state.Tabs.Tag['Selected'] + $step) % $count)
                $ke.Handled = $true
                $ke.SuppressKeyPress = $true
                return
            }
            if ($ke.Control -and $ke.KeyCode -eq [System.Windows.Forms.Keys]::C -and $state.Done -and [int]$state.Tabs.Tag['Selected'] -eq 0) {
                $active = $ctl.ActiveControl
                if ($active -is [System.Windows.Forms.TextBoxBase] -and $active.SelectionLength -gt 0) { return }
                Copy-DiagTicket -Ui $state
                $ke.Handled = $true
                $ke.SuppressKeyPress = $true
            }
        })
    $buttons['Copy'].Add_Click({ Copy-DiagTicket -Ui ($this.FindForm().Tag) })
    $buttons['Collect'].Add_Click({ Invoke-DiagCollect -Ui ($this.FindForm().Tag) -Button $this })
    $buttons['Usb'].Add_Click({ Invoke-DiagUsb -Ui ($this.FindForm().Tag) -Button $this })
    $buttons['Send'].Add_Click({ Invoke-DiagSend -Ui ($this.FindForm().Tag) -Button $this })
    $buttons['Language'].Add_Click({
            $state = $this.FindForm().Tag
            $state.LangMenu.Show($this, (New-Object System.Drawing.Point(0, $this.Height)))
        })
    $buttons['Theme'].Add_Click({
            $state = $this.FindForm().Tag
            $state.ThemeMenu.Show($this, (New-Object System.Drawing.Point(0, $this.Height)))
        })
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
    $form.Add_FormClosed({
            $state = $this.Tag
            if ($state -is [hashtable]) {
                Stop-DiagWorker -Ui $state
                foreach ($name in 'ToolTip', 'LangMenu', 'ThemeMenu', 'RowImages') {
                    if ($state[$name]) {
                        try { $state[$name].Dispose() } catch { }
                    }
                }
            }
        })

    $window = @{
        Form = $form; Computer = $Computer; Serial = $Serial; Model = ''; OsBuild = ''; Version = $Version; Author = $Author
        TitleLabel = $titleLabel; SubLabel = $subLabel; Buttons = $buttons; SendVisible = $false
        LangMenu = $languageMenu; ThemeMenu = $themeMenu; ToolTip = $toolTip; RowImages = $rowImages
        StatCards = $statCards; Tabs = $strip; Pages = $pages
        StepKeys = $StepKeys
        StepStates = [string[]](@('pending') * @($StepKeys).Count); StepCounts = [int[]](@(0) * @($StepKeys).Count); ActiveIndex = -1
        Checks = $checks
        VerdictCard = $verdictCard; VerdictHeadline = $verdictHeadline; VerdictPill = $verdictPill; VerdictText = $verdictText
        ProgressTrack = $progressTrack; ProgressFill = $progressFill
        PhaseKeys = $phaseKeys; PhasePills = $phasePills
        DoNowCard = $doNowCard; DoNowHeading = $doNowHeading; DoNowText = $doNowText
        NeedsHeading = $needsHeading; NeedsRows = $needsRows
        List = $list; DetailCard = $detailCard; DetailMessage = $detailMessage; DetailSteps = $detailSteps
        Log = $log; Status = $status; VersionLabel = $versionLabel
        Done = $false; Findings = @(); Phases = @(); Report = $null; Titles = $null
        HtmlPath = $null; JsonPath = $null; TxtPath = $null; OutputPath = $null; BaseName = $null
        ZipPath = $null; UploadUrl = $null; UploadTarget = $null
        ErrorCount = 0; WarningCount = 0; Counts = @{ Error = 0; Warning = 0; Info = 0 }
        Worker = $null; Timer = $null; WorkerFinished = $false; WorkerResult = $null; WorkerError = ''; DeviceApplied = $false
    }
    $form.Tag = $window
    $languageMenu.Tag = $window
    $themeMenu.Tag = $window

    Set-DiagTheme -Ui $window -Name $Theme
    Update-DiagLanguage -Ui $window
    $startTab = 0
    if ($Advanced) { $startTab = 1 }
    Set-DiagTab -Ui $window -Index $startTab
    $form.Show()
    [System.Windows.Forms.Application]::DoEvents()
    return $window
}

function Set-DiagTheme {
    param($Ui, [string]$Name)
    Set-DiagPalette -Name $Name
    if ($null -eq $Ui -or $Ui.Form.IsDisposed) { return }
    $Ui.Form.SuspendLayout()
    $Ui.Form.BackColor = $script:Palette['Bg']
    Set-DiagControlColors -Control $Ui.Form
    $Ui.Form.ResumeLayout($false)
    foreach ($item in $Ui.ThemeMenu.Items) { $item.Checked = ([string]$item.Tag -eq $script:ThemeName) }
    Set-DiagTitleBar -Form $Ui.Form -Dark ([bool]$script:Palette['IsDark'])
}

# A drawing error would otherwise only show as an empty control, so the first one is written to the log.
function Show-DiagPaintError {
    param($Ui)
    if (-not $script:PaintError -or $script:PaintErrorShown -or $Ui.Form.IsDisposed) { return }
    $script:PaintErrorShown = $true
    Add-DiagLog $Ui ('Drawing error: ' + $script:PaintError) -NoDoEvents
    $Ui.Status.Text = 'Drawing error, see the Log tab'
}

function Set-DiagTab {
    param($Ui, [int]$Index)
    if ($Ui.Form.IsDisposed) { return }
    Show-DiagPaintError -Ui $Ui
    for ($i = 0; $i -lt @($Ui.Pages).Count; $i++) { $Ui.Pages[$i].Visible = ($i -eq $Index) }
    $Ui.Tabs.Tag['Selected'] = $Index
    $Ui.Tabs.Invalidate()
}

function Open-DiagFinding {
    param($Ui, [int]$Index)
    if ($Ui.Form.IsDisposed) { return }
    Set-DiagTab -Ui $Ui -Index 1
    if ($Index -ge 0 -and $Index -lt $Ui.List.Items.Count) {
        $item = $Ui.List.Items[$Index]
        $item.Selected = $true
        $item.Focused = $true
        $item.EnsureVisible()
    }
    [void]$Ui.List.Focus()
}

function Update-DiagDevice {
    param($Ui, $Device)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.Model = Get-DeviceValue $Device 'Model'
    $Ui.OsBuild = Get-DeviceValue $Device 'OSBuild'
    $serial = Get-DeviceValue $Device 'SerialNumber'
    if ($serial) { $Ui.Serial = $serial }
    Update-DiagSubtitle -Ui $Ui
}

function Update-DiagSubtitle {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $lang = $script:Lang
    $parts = New-Object System.Collections.Generic.List[string]
    if ($Ui.Computer) { $parts.Add([string]$Ui.Computer) }
    if ($Ui.Serial) { $parts.Add(('{0}: {1}' -f (Get-UiText 'SerialNumber' $lang), $Ui.Serial)) }
    if ($Ui.Model) { $parts.Add([string]$Ui.Model) }
    if ($Ui.OsBuild) { $parts.Add(('{0} {1}' -f (Get-UiText 'TicketOsBuild' $lang), $Ui.OsBuild)) }
    $separator = ' {0} ' -f [char]0x00B7
    $Ui.SubLabel.Text = $parts -join $separator
}

function Update-DiagHeader {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $order = @('Copy', 'Usb', 'Send', 'Collect', 'Language', 'Theme')
    $widths = @{}
    $total = 0
    foreach ($key in $order) {
        if ($key -eq 'Send' -and -not $Ui.SendVisible) { continue }
        $widths[$key] = (Measure-DiagText -Text $Ui.Buttons[$key].Text -FontKey 'Ui').Width + 24
        $total += $widths[$key]
    }
    $available = 884 - 190
    if ($total -gt $available) {
        $cut = [int][math]::Ceiling(($total - $available) / $widths.Count)
        foreach ($key in @($widths.Keys)) { $widths[$key] = $widths[$key] - $cut }
        $total = $available
    }
    $x = 884 - $total
    foreach ($key in $order) {
        if (-not $widths.ContainsKey($key)) { continue }
        $Ui.Buttons[$key].SetBounds($x, 6, $widths[$key], 32)
        $x += $widths[$key]
    }
}

function Update-DiagTabs {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $names = @(
        (Get-UiText 'TabOverview')
        ('{0} ({1})' -f (Get-UiText 'TabFindings'), ([int]$Ui.Counts['Error'] + [int]$Ui.Counts['Warning'] + [int]$Ui.Counts['Info']))
        (Get-UiText 'TabChecks')
        (Get-UiText 'TabLog')
    )
    $items = @()
    $x = 16
    foreach ($name in $names) {
        $width = (Measure-DiagText -Text $name -FontKey 'UiSemi').Width + 28
        $items += @{ Text = $name; X = $x; W = $width }
        $x += $width + 4
    }
    $Ui.Tabs.Tag['Items'] = $items
    $Ui.Tabs.Invalidate()
}

function Update-DiagStats {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $errors = [int]$Ui.Counts['Error']
    $warnings = [int]$Ui.Counts['Warning']
    $info = [int]$Ui.Counts['Info']
    $completed = 0
    foreach ($state in $Ui.StepStates) {
        if ($state -eq 'done' -or $state -eq 'failed') { $completed++ }
    }
    $cards = $Ui.StatCards
    $cards['Errors']['Number'].Text = [string]$errors
    $cards['Warnings']['Number'].Text = [string]$warnings
    $cards['Info']['Number'].Text = [string]$info
    $cards['Checks']['Number'].Text = '{0} / {1}' -f $completed, @($Ui.StepKeys).Count
    $errorKey = 'Text'
    if ($errors -gt 0) { $errorKey = 'ErrFg' }
    $warningKey = 'Text'
    if ($warnings -gt 0) { $warningKey = 'WarnFg' }
    Set-DiagStyle -Control $cards['Errors']['Number'] -Fore $errorKey
    Set-DiagStyle -Control $cards['Warnings']['Number'] -Fore $warningKey
}

function Update-DiagProgress {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $total = [math]::Max(1, @($Ui.StepKeys).Count)
    $completed = 0
    foreach ($state in $Ui.StepStates) {
        if ($state -eq 'done' -or $state -eq 'failed') { $completed++ }
    }
    $Ui.ProgressFill.Width = [int][math]::Floor($Ui.ProgressTrack.Width * $completed / $total)
}

function Update-DiagChecks {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $rows = @($Ui.Checks.Tag['Rows'])
    for ($i = 0; $i -lt $rows.Count; $i++) {
        $row = $rows[$i]
        $row['Name'] = Get-UiText $Ui.StepKeys[$i]
        $row['N'] = ''
        switch ($Ui.StepStates[$i]) {
            'active' {
                $row['Glyph'] = [string][char]0x25B6
                $row['Key'] = 'Accent'
            }
            'done' {
                $row['Glyph'] = [string][char]0x2713
                $row['Key'] = 'OkFg'
                $row['N'] = [string]$Ui.StepCounts[$i]
            }
            'failed' {
                $row['Glyph'] = [string][char]0x2715
                $row['Key'] = 'ErrFg'
                $row['N'] = [string]$Ui.StepCounts[$i]
            }
            default {
                $row['Glyph'] = [string][char]0x25CB
                $row['Key'] = 'Text3'
            }
        }
    }
    $Ui.Checks.Tag['Header'] = Get-UiText 'TabFindings'
    $Ui.Checks.Invalidate()
}

function Update-DiagOverview {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.Pages[0].AutoScrollPosition = New-Object System.Drawing.Point(0, 0)
    $lang = $script:Lang
    $verdict = $null
    $stepList = @()
    if ($Ui.Done) {
        $verdict = Get-Verdict -Findings $Ui.Findings -Language $lang
        $stepList = @($verdict.Steps)
    }

    # Verdict card
    $headline = Get-UiText 'Running' $lang
    $message = ''
    $barKey = 'Text3'
    if ($Ui.Done) {
        $headline = $verdict.Headline
        $message = $verdict.Message
        $barKey = Get-VerdictKey $verdict
    }
    Set-DiagStyle -Control $Ui.VerdictCard -Bar $barKey
    $Ui.VerdictHeadline.Text = $headline
    $headlineWidth = [math]::Min(640, (Measure-DiagText -Text $headline -FontKey 'Headline').Width + 8)
    $Ui.VerdictHeadline.Width = $headlineWidth
    $Ui.VerdictText.Text = $message
    if ($Ui.Done) {
        $pill = Get-VerdictPill -Verdict $verdict -Language $lang
        Set-DiagPill -Pill $Ui.VerdictPill -Text $pill.Text -Fill $pill.Fill -Fore $pill.Fore -AutoWidth
        $Ui.VerdictPill.Left = 18 + $headlineWidth + 8
    }
    $Ui.VerdictPill.Visible = $Ui.Done
    $Ui.ProgressTrack.Visible = (-not $Ui.Done)

    # Phase chips
    for ($i = 0; $i -lt @($Ui.PhaseKeys).Count; $i++) {
        $phaseStatus = 'Pending'
        if ($Ui.Done) {
            foreach ($phase in @($Ui.Phases)) {
                if ($null -ne $phase -and $phase.Key -eq $Ui.PhaseKeys[$i]) { $phaseStatus = $phase.Status }
            }
        }
        $style = Get-PhaseStyle $phaseStatus
        $phaseName = Get-UiText ('Phase' + $Ui.PhaseKeys[$i]) $lang
        Set-DiagPill -Pill $Ui.PhasePills[$i] -Text ('{0} {1}' -f (Get-PhaseGlyph $phaseStatus), $phaseName) -Fill $style.Fill -Fore $style.Fore
    }

    # Do this now
    $top = 144
    if ($stepList.Count -gt 0) {
        $Ui.DoNowHeading.Text = Get-UiText 'DoNow' $lang
        $Ui.DoNowText.Text = Format-NumberedSteps $stepList
        $textHeight = (Measure-DiagText -Text $Ui.DoNowText.Text -FontKey 'Ui' -Width 796).Height + 8
        $Ui.DoNowText.SetBounds(18, 32, 810, $textHeight)
        $Ui.DoNowCard.SetBounds(0, $top, 846, (32 + $textHeight + 10))
        $Ui.DoNowCard.Visible = $true
        $top += $Ui.DoNowCard.Height + 10
    }
    else {
        $Ui.DoNowCard.Visible = $false
    }

    # Needs a look: errors and warnings after the top finding
    $candidates = New-Object System.Collections.Generic.List[object]
    if ($Ui.Done) {
        $all = @($Ui.Findings)
        for ($i = 0; $i -lt $all.Count; $i++) {
            if ($null -ne $all[$i] -and ($all[$i].Severity -eq 'Error' -or $all[$i].Severity -eq 'Warning')) {
                $candidates.Add(@{ Index = $i; Finding = $all[$i] })
            }
        }
        if (-not $verdict.Neutral -and $verdict.FindingId -and $candidates.Count -gt 0) { $candidates.RemoveAt(0) }
    }
    $shown = [math]::Min(4, $candidates.Count)
    $Ui.NeedsHeading.Visible = ($shown -gt 0)
    if ($shown -gt 0) {
        $Ui.NeedsHeading.Text = Get-UiText 'NeedsLook' $lang
        $Ui.NeedsHeading.SetBounds(0, $top, 846, 22)
        $top += 28
    }
    for ($i = 0; $i -lt 4; $i++) {
        $row = $Ui.NeedsRows[$i]
        if ($i -ge $shown) {
            $row['Card'].Visible = $false
            continue
        }
        $finding = $candidates[$i]['Finding']
        $text = Get-FindingText -Finding $finding -Language $lang
        $separator = ' {0} ' -f [char]0x00B7
        Set-DiagStyle -Control $row['Card'] -Bar (Get-SeverityKey $finding.Severity)
        $row['Message'].Text = $text.Message
        $row['Area'].Text = '{0}{1}{2}' -f $finding.Area, $separator, (Get-UiText ('Sev' + $finding.Severity) $lang)
        $row['Open'].Text = Get-UiText 'BtnOpen' $lang
        $row['Open'].Tag['Finding'] = [int]$candidates[$i]['Index']
        $row['Card'].SetBounds(0, $top, 846, 46)
        $row['Card'].Visible = $true
        $top += 52
    }
}

function Update-DiagFindings {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $lang = $script:Lang
    $list = $Ui.List
    $selected = -1
    if ($list.SelectedIndices.Count -gt 0) { $selected = $list.SelectedIndices[0] }
    $list.BeginUpdate()
    $list.Items.Clear()
    if ($Ui.Done) {
        foreach ($finding in @($Ui.Findings)) {
            if ($null -eq $finding) { continue }
            $text = Get-FindingText -Finding $finding -Language $lang
            $item = New-Object System.Windows.Forms.ListViewItem((Get-UiText ('Sev' + $finding.Severity) $lang))
            [void]$item.SubItems.Add([string]$finding.Area)
            [void]$item.SubItems.Add($text.Message)
            $item.Tag = @{ Severity = [string]$finding.Severity }
            $item.ToolTipText = $text.Message
            [void]$list.Items.Add($item)
        }
    }
    $list.EndUpdate()
    $available = $list.Width - $list.Columns[0].Width - $list.Columns[1].Width
    if ($list.IsHandleCreated -and $list.Items.Count -gt 0) {
        $rowHeight = $list.GetItemRect(0).Height
        if (($list.Items.Count * $rowHeight) -gt $list.ClientSize.Height) { $available -= [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth }
    }
    $list.Columns[2].Width = [math]::Max(120, $available)
    if ($selected -ge 0 -and $selected -lt $list.Items.Count) { $list.Items[$selected].Selected = $true }
}

function Update-DiagDetail {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $lang = $script:Lang
    $index = -1
    if ($Ui.List.SelectedIndices.Count -gt 0) { $index = $Ui.List.SelectedIndices[0] }
    $all = @($Ui.Findings)
    if ($Ui.Done -and $index -ge 0 -and $index -lt $all.Count) {
        $text = Get-FindingText -Finding $all[$index] -Language $lang
        $Ui.DetailMessage.Text = $text.Message
        $Ui.DetailSteps.Text = Format-NumberedSteps $text.Steps
        Set-DiagStyle -Control $Ui.DetailCard -Bar (Get-SeverityKey $all[$index].Severity)
        return
    }
    $Ui.DetailMessage.Text = ''
    if ($Ui.Done -and $all.Count -eq 0) { $Ui.DetailMessage.Text = Get-UiText 'NoFindings' $lang }
    elseif ($Ui.Done) { $Ui.DetailMessage.Text = Get-UiText 'SelectFinding' $lang }
    $Ui.DetailSteps.Text = ''
    Set-DiagStyle -Control $Ui.DetailCard -Bar 'Text3'
}

function Update-DiagRunView {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    Update-DiagChecks -Ui $Ui
    Update-DiagStats -Ui $Ui
    Update-DiagTabs -Ui $Ui
    Update-DiagProgress -Ui $Ui
    Update-DiagStatus -Ui $Ui
}

function Reset-DiagRun {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    for ($i = 0; $i -lt $Ui.StepStates.Length; $i++) {
        $Ui.StepStates[$i] = 'pending'
        $Ui.StepCounts[$i] = 0
    }
    $Ui.ActiveIndex = -1
    $Ui.Counts = @{ Error = 0; Warning = 0; Info = 0 }
    Update-DiagRunView -Ui $Ui
}

function Stop-DiagTimer {
    param($Ui)
    $timer = $Ui.Timer
    if ($null -eq $timer) { return }
    $Ui.Timer = $null
    try { $timer.Stop() } catch { }
    try { $timer.Dispose() } catch { }
}

function Stop-DiagWorker {
    param($Ui)
    if ($null -eq $Ui) { return }
    Stop-DiagTimer -Ui $Ui
    $worker = $Ui.Worker
    if ($null -eq $worker) { return }
    $Ui.Worker = $null
    $running = $false
    try { $running = ([string]$worker.Ps.InvocationStateInfo.State -eq 'Running') } catch { }
    if ($running) {
        # Asynchronous stop, and no Dispose: both would block until the current check returns.
        try { [void]$worker.Ps.BeginStop($null, $null) } catch { }
        return
    }
    try { $worker.Ps.Dispose() } catch { }
}

# Runs the checks in a second runspace (this script with -WorkerState) and follows its progress with a timer.
function Start-DiagWorker {
    param($Ui, [string]$ScriptPath, [hashtable]$Parameters)
    $sync = [hashtable]::Synchronized(@{
            Done = $false; Error = ''; States = $null; StepCounts = $null
            ErrorCount = 0; WarningCount = 0; InfoCount = 0; DeviceInfo = $null; Result = $null
        })
    $ps = [powershell]::Create()
    try {
        [void]$ps.AddCommand($ScriptPath)
        foreach ($name in $Parameters.Keys) { [void]$ps.AddParameter($name, $Parameters[$name]) }
        [void]$ps.AddParameter('WorkerState', $sync)
        $handle = $ps.BeginInvoke()
    }
    catch {
        $ps.Dispose()
        throw
    }
    $Ui.Worker = @{ Ps = $ps; Handle = $handle; Sync = $sync }
    $Ui.WorkerFinished = $false
    $Ui.WorkerResult = $null
    $Ui.WorkerError = ''
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 100
    $timer.Tag = $Ui
    $timer.Add_Tick({
            $state = $this.Tag
            if ($state -is [hashtable]) { Update-DiagWorker -Ui $state }
        })
    $Ui.Timer = $timer
    $timer.Start()
}

# Called by the timer. Reads the shared hashtable, updates the view, never throws.
function Update-DiagWorker {
    param($Ui)
    try {
        if ($null -eq $Ui) { return }
        if ($Ui.Form.IsDisposed) {
            Stop-DiagWorker -Ui $Ui
            return
        }
        $worker = $Ui.Worker
        if ($null -eq $worker) {
            Stop-DiagTimer -Ui $Ui
            return
        }
        $sync = $worker.Sync
        $changed = $false
        $states = $sync['States']
        $counts = $sync['StepCounts']
        if ($null -ne $states -and $null -ne $counts) {
            $limit = [math]::Min($Ui.StepStates.Length, $states.Length)
            for ($i = 0; $i -lt $limit; $i++) {
                if ($Ui.StepStates[$i] -eq $states[$i]) { continue }
                $Ui.StepStates[$i] = [string]$states[$i]
                $changed = $true
                if ($states[$i] -eq 'active') { $Ui.ActiveIndex = $i }
                else {
                    $Ui.StepCounts[$i] = [int]$counts[$i]
                    Add-DiagLog $Ui ((Get-UiText 'LogStepDone') -f (Get-UiText $Ui.StepKeys[$i]), $Ui.StepCounts[$i]) -NoDoEvents
                }
            }
        }
        $errors = [int]$sync['ErrorCount']
        $warnings = [int]$sync['WarningCount']
        $info = [int]$sync['InfoCount']
        if ($errors -ne $Ui.Counts['Error'] -or $warnings -ne $Ui.Counts['Warning'] -or $info -ne $Ui.Counts['Info']) {
            $Ui.Counts = @{ Error = $errors; Warning = $warnings; Info = $info }
            $changed = $true
        }
        $device = $sync['DeviceInfo']
        if ($null -ne $device -and -not $Ui.DeviceApplied) {
            $Ui.DeviceApplied = $true
            Update-DiagDevice -Ui $Ui -Device $device
        }
        if ($changed) { Update-DiagRunView -Ui $Ui }
        Show-DiagPaintError -Ui $Ui
        if ($sync['Done']) {
            Stop-DiagTimer -Ui $Ui
            if ($sync['Error']) { $Ui.WorkerError = [string]$sync['Error'] }
            else { $Ui.WorkerResult = $sync['Result'] }
            $Ui.WorkerFinished = $true
        }
        elseif ([string]$worker.Ps.InvocationStateInfo.State -in 'Failed', 'Stopped', 'Completed') {
            Stop-DiagTimer -Ui $Ui
            $Ui.WorkerError = 'The worker ended without a result.'
            $Ui.WorkerFinished = $true
        }
    }
    catch {
        try {
            Stop-DiagTimer -Ui $Ui
            $Ui.WorkerError = [string]$_.Exception.Message
            $Ui.WorkerFinished = $true
        }
        catch { }
    }
}

# The one place where finished results are shown, for the worker path and the in-thread path.
function Show-DiagResults {
    param($Ui, $Report, $Titles, $Findings, $Phases, [string]$HtmlPath, [string]$JsonPath, [string]$TxtPath, [string]$OutputPath, [string]$BaseName, [string]$UploadAddress, $UploadCheck)
    if ($Ui.Form.IsDisposed) { return }
    $counts = @{ Error = 0; Warning = 0; Info = 0 }
    foreach ($finding in @($Findings)) {
        if ($null -eq $finding) { continue }
        $severity = [string]$finding.Severity
        if ($counts.ContainsKey($severity)) { $counts[$severity]++ }
    }
    $Ui.Report = $Report
    $Ui.Titles = $Titles
    $Ui.Findings = @($Findings)
    $Ui.Phases = @($Phases)
    $Ui.HtmlPath = $HtmlPath
    $Ui.JsonPath = $JsonPath
    $Ui.TxtPath = $TxtPath
    $Ui.OutputPath = $OutputPath
    $Ui.BaseName = $BaseName
    $Ui.Counts = $counts
    $Ui.ErrorCount = $counts['Error']
    $Ui.WarningCount = $counts['Warning']
    for ($i = 0; $i -lt $Ui.StepStates.Length; $i++) {
        if ($Ui.StepStates[$i] -ne 'failed') { $Ui.StepStates[$i] = 'done' }
    }
    $Ui.Done = $true
    Update-DiagLanguage -Ui $Ui

    $reportExists = ($HtmlPath -and (Test-Path $HtmlPath))
    if ($reportExists) { Add-DiagLog $Ui ((Get-UiText 'LogReport') -f $HtmlPath) }
    if ($TxtPath -and (Test-Path $TxtPath)) { Add-DiagLog $Ui ((Get-UiText 'LogTicketFile') -f $TxtPath) }
    if ($Ui.Form.IsDisposed) { return }
    $Ui.Buttons['OpenReport'].Enabled = [bool]$reportExists
    $Ui.Buttons['AllDetails'].Enabled = $true
    $Ui.Buttons['Copy'].Enabled = $true
    $Ui.Buttons['Collect'].Enabled = $true
    $Ui.Buttons['Usb'].Enabled = $true
    if ($UploadCheck -and $UploadCheck.Ok) {
        $Ui.UploadUrl = $UploadAddress
        $Ui.UploadTarget = $UploadCheck.Target
        $Ui.Buttons['Send'].Visible = $true
        $Ui.SendVisible = $true
        Update-DiagHeader -Ui $Ui
        $Ui.Buttons['Send'].Enabled = $true
    }
    elseif ($UploadCheck) {
        Add-DiagLog $Ui ((Get-UiText 'LogUploadRejected') -f (Get-UiText $UploadCheck.Reason))
    }
    Show-DiagPaintError -Ui $Ui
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
    $Ui.Form.SuspendLayout()
    try {
        Update-DiagSubtitle -Ui $Ui

        $Ui.Buttons['Copy'].Text = Get-UiText 'BtnCopy' $lang
        $Ui.Buttons['Usb'].Text = Get-UiText 'BtnUsb' $lang
        $Ui.Buttons['Send'].Text = Get-UiText 'BtnSend' $lang
        $Ui.Buttons['Collect'].Text = Get-UiText 'BtnCollect' $lang
        $Ui.Buttons['Language'].Text = Get-UiText 'BtnLanguage' $lang
        $Ui.Buttons['Theme'].Text = Get-UiText 'BtnTheme' $lang
        $Ui.Buttons['OpenReport'].Text = Get-UiText 'BtnOpenReport' $lang
        $Ui.Buttons['AllDetails'].Text = Get-UiText 'BtnAllDetails' $lang
        Update-DiagHeader -Ui $Ui

        $Ui.StatCards['Errors']['Caption'].Text = Get-UiText 'StatErrors' $lang
        $Ui.StatCards['Warnings']['Caption'].Text = Get-UiText 'StatWarnings' $lang
        $Ui.StatCards['Info']['Caption'].Text = Get-UiText 'StatInfo' $lang
        $Ui.StatCards['Checks']['Caption'].Text = Get-UiText 'TabChecks' $lang

        foreach ($item in $Ui.LangMenu.Items) { $item.Checked = ([string]$item.Tag -eq $lang) }

        Update-DiagTabs -Ui $Ui
        Update-DiagChecks -Ui $Ui
        Update-DiagStats -Ui $Ui
        Update-DiagProgress -Ui $Ui
        Update-DiagStatus -Ui $Ui
        Update-DiagOverview -Ui $Ui
        Update-DiagFindings -Ui $Ui
        Update-DiagDetail -Ui $Ui
    }
    finally { $Ui.Form.ResumeLayout($true) }
}

function Set-DiagStep {
    param($Ui, [int]$Index, [string]$State, [int]$FindingCount = 0, [hashtable]$Counts = $null)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.StepStates[$Index] = $State
    if ($State -eq 'active') { $Ui.ActiveIndex = $Index }
    else { $Ui.StepCounts[$Index] = $FindingCount }
    if ($null -ne $Counts) { $Ui.Counts = $Counts }
    Update-DiagRunView -Ui $Ui
    [System.Windows.Forms.Application]::DoEvents()
}

function Add-DiagLog {
    param($Ui, [string]$Text, [switch]$NoDoEvents)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.Log.AppendText(('{0}  {1}' -f (Get-Date -Format 'HH:mm:ss'), $Text) + "`r`n")
    if (-not $NoDoEvents) { [System.Windows.Forms.Application]::DoEvents() }
}

function Copy-DiagTicket {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    try {
        $text = Get-TicketText -Report $Ui.Report -Findings $Ui.Findings -Phases $Ui.Phases -ReportPath $Ui.HtmlPath -Language $script:Lang
        [System.Windows.Forms.Clipboard]::SetText($text)
        $Ui.Status.Text = Get-UiText 'LogCopied'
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
    $Ui.Status.Text = Get-UiText 'LogCollecting'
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
    if (-not $Ui.Form.IsDisposed) { Update-DiagStatus -Ui $Ui }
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
    if (-not $Ui.Form.IsDisposed) { Update-DiagStatus -Ui $Ui }
}

function Invoke-DiagSend {
    param($Ui, $Button)
    if ($Ui.Form.IsDisposed -or -not $Ui.UploadUrl) { return }
    $Button.Enabled = $false
    try {
        $zip = Get-DiagZip $Ui | Select-Object -Last 1
        $Ui.Status.Text = (Get-UiText 'LogSending') -f $Ui.UploadTarget
        Add-DiagLog $Ui ((Get-UiText 'LogSending') -f $Ui.UploadTarget)
        $name = Send-DiagUpload -ZipPath $zip -Url $Ui.UploadUrl
        Add-DiagLog $Ui ((Get-UiText 'LogSent') -f $name)
    }
    catch { Add-DiagLog $Ui ((Get-UiText 'LogSendFailed') -f (Hide-UploadSecret $_.Exception.Message)) }
    if (-not $Ui.Form.IsDisposed) { $Button.Enabled = $true }
    if (-not $Ui.Form.IsDisposed) { Update-DiagStatus -Ui $Ui }
}

# Main

# In worker mode an unhandled error ends the run and is reported to the window.
# Otherwise the error is written and the script carries on with the next statement.
trap {
    if ($WorkerState) {
        $WorkerState['Error'] = [string]$_.Exception.Message
        $WorkerState['Done'] = $true
        break
    }
}

$ScriptVersion = '1.4.0'
$ScriptAuthor = 'Daniel L. Baldissera'
$BrandTitle = 'DiagVice'

$script:Lang = Resolve-DiagLanguage -Requested $Language
$script:ThemeName = $Theme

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
if (-not $Console -and -not $WorkerState -and [Environment]::UserInteractive) {
    try {
        $serial = ''
        try { $serial = (Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop).SerialNumber } catch { }
        $stepKeys = @($steps | ForEach-Object { 'Step' + $_.Key })
        $ui = New-DiagWindow -Title $BrandTitle -Computer $env:COMPUTERNAME -Serial $serial -Version $ScriptVersion -Author $ScriptAuthor -StepKeys $stepKeys -Theme $Theme -Advanced ([bool]$Advanced)
    }
    catch {
        Write-Warning "Could not open the window, continuing in the console: $($_.Exception.Message)"
        $ui = $null
    }
}

# Window mode: the checks run in a second runspace (this script with -WorkerState) so the window never freezes.
# Without a script file, or if the worker cannot start or fails, the checks run in this thread as a fallback.
$runInThread = $true
$workerResult = $null
if ($ui) {
    $workerStarted = $false
    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
        $workerParameters = @{ OutputPath = $OutputPath; Days = $Days; MaxEventsPerLog = $MaxEventsPerLog; Language = $script:Lang; Console = $true }
        if ($SkipNetwork) { $workerParameters['SkipNetwork'] = $true }
        try {
            Start-DiagWorker -Ui $ui -ScriptPath $PSCommandPath -Parameters $workerParameters
            $workerStarted = $true
        }
        catch { Stop-DiagWorker -Ui $ui }
    }
    Set-DiagTitleBar -Form $ui.Form -Dark ([bool]$script:Palette['IsDark'])
    if ($workerStarted) {
        $runInThread = $false
        while (-not $ui.Form.IsDisposed -and -not $ui.WorkerFinished) {
            [System.Windows.Forms.Application]::DoEvents()
            Start-Sleep -Milliseconds 10
        }
        if (-not $ui.Form.IsDisposed) {
            if ($ui.WorkerResult) { $workerResult = $ui.WorkerResult }
            else {
                Reset-DiagRun -Ui $ui
                $runInThread = $true
            }
        }
        Stop-DiagWorker -Ui $ui
    }
}

if ($runInThread) {
    $stepIndex = 0
    if ($WorkerState) {
        $WorkerState['States'] = [string[]](@('pending') * $steps.Count)
        $WorkerState['StepCounts'] = [int[]](@(0) * $steps.Count)
    }
    foreach ($step in $steps) {
        $before = $script:Findings.Count
        $stepName = Get-UiText ('Step' + $step.Key)
        if ($ui) { Set-DiagStep $ui $stepIndex 'active' 0 (Get-FindingCounts) }
        elseif ($WorkerState) { Set-WorkerProgress -State $WorkerState -Index $stepIndex -StepState 'active' -FindingCount 0 }
        else { Write-Progress -Activity $BrandTitle -Status $stepName -PercentComplete (100 * $stepIndex / $steps.Count) }
        $state = 'done'
        try { . $step.Action }
        catch {
            $state = 'failed'
            Add-Finding -Id 'Script.CheckFailed' -Severity Warning -Area 'Script' -Values @((Get-UiText ('Step' + $step.Key) 'en'), $_.Exception.Message)
        }
        if ($ui) {
            Set-DiagStep $ui $stepIndex $state ($script:Findings.Count - $before) (Get-FindingCounts)
            if ($step.Key -eq 'Device') { Update-DiagDevice -Ui $ui -Device $device }
            Add-DiagLog $ui ((Get-UiText 'LogStepDone') -f $stepName, ($script:Findings.Count - $before))
        }
        elseif ($WorkerState) {
            if ($step.Key -eq 'Device') {
                $WorkerState['DeviceInfo'] = @{
                    Model        = (Get-DeviceValue $device 'Model')
                    OSBuild      = (Get-DeviceValue $device 'OSBuild')
                    SerialNumber = (Get-DeviceValue $device 'SerialNumber')
                }
            }
            Set-WorkerProgress -State $WorkerState -Index $stepIndex -StepState $state -FindingCount ($script:Findings.Count - $before)
        }
        $stepIndex++
    }
    if (-not $ui -and -not $WorkerState) { Write-Progress -Activity $BrandTitle -Completed }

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

        if (-not $WorkerState) {
            Write-Host ''
            Write-Host ('{0}: {1}' -f (Get-UiText 'ConsoleReport'), $htmlPath)
            Write-Host ('{0}: {1}' -f (Get-UiText 'ConsoleJson'), $jsonPath)
            Write-Host ('{0}: {1}' -f (Get-UiText 'ConsoleTicket'), $txtPath)
        }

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

    if ($WorkerState) {
        $WorkerState['Result'] = @{
            Report   = $report
            Findings = $findings
            Phases   = $phases
            Titles   = $titles
            HtmlPath = $htmlPath
            JsonPath = $jsonPath
            TxtPath  = $txtPath
            BaseName = $baseName
        }
        $WorkerState['Done'] = $true
    }
}

if ($workerResult) {
    $report = $workerResult['Report']
    $findings = @($workerResult['Findings'])
    $phases = @($workerResult['Phases'])
    $titles = $workerResult['Titles']
    $htmlPath = $workerResult['HtmlPath']
    $jsonPath = $workerResult['JsonPath']
    $txtPath = $workerResult['TxtPath']
    $baseName = $workerResult['BaseName']
}

if ($ui -and $ui.Form.IsDisposed) {
    Write-Host (Get-UiText 'ConsoleWindowClosed')
}
elseif ($ui) {
    Show-DiagResults -Ui $ui -Report $report -Titles $titles -Findings $findings -Phases $phases -HtmlPath $htmlPath -JsonPath $jsonPath -TxtPath $txtPath -OutputPath $OutputPath -BaseName $baseName -UploadAddress $uploadAddress -UploadCheck $uploadCheck

    # A real message loop gives immediate hover and click response. The polling loop is the fallback.
    $loopRan = $false
    if (-not $ui.Form.IsDisposed -and $ui.Form.Visible) {
        try {
            [System.Windows.Forms.Application]::Run($ui.Form)
            $loopRan = $true
        }
        catch { }
    }
    while (-not $loopRan -and -not $ui.Form.IsDisposed -and $ui.Form.Visible) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 15
    }
}

if ($PassThru) { [pscustomobject]$report }
