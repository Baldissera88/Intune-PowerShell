<#PSScriptInfo

.VERSION 1.8.0

.GUID 09f8903f-a82b-4fd7-b674-a28303341791

.AUTHOR Daniel L. Baldissera

.COMPANYNAME

.COPYRIGHT (c) Daniel L. Baldissera. All rights reserved.

.TAGS Intune Autopilot Diagnostics ESP Enrollment Windows

.LICENSEURI https://github.com/Baldissera88/Intune-PowerShell/blob/main/DiagVice/LICENSE

.PROJECTURI https://github.com/Baldissera88/Intune-PowerShell

.ICONURI

.EXTERNALMODULEDEPENDENCIES

.REQUIREDSCRIPTS

.EXTERNALSCRIPTDEPENDENCIES

.RELEASENOTES
1.8.0 The version and the update state are shown in the window title, at the top of the window, on the first lines of the
      console and in the reports: "Up to date", "DiagVice X.Y.Z is out" with the link to the script on GitHub, "Could not
      check" or "Update check turned off". The script reads the version line of the script on GitHub in the background
      with a 3 second timeout and never downloads or replaces itself. New switch -NoUpdateCheck; the check is also
      off as SYSTEM, in WinPE, in OOBE and ESP (defaultuser0), when the output folder is a network share, and with the
      policy value DisableUpdateCheck=1 in HKLM\SOFTWARE\Policies\Vice\DiagVice.
1.7.3 Pre-provisioning (technician flow) is recognised and shown as the deployment mode instead of "Self-deploying".
      New table "TPM attestation" (TPM maker, model and firmware, EK certificate, last attestation, errors, known
      issue) and, when setup stops at "Securing your hardware", a live attestation test with certreq
      (only with -TestAttestation). "Waiting for sign-in" is no longer reported during pre-provisioning or once the
      setup page has started.
1.7.2 The account phase is shown as skipped when the Enrollment Status Page profile turns it off, and a device
      that was set up long ago is no longer told that account setup is still to come.
1.7.1 Explains a failed Intune Management Extension install (installer attempts, installer log summary) at the
      Enrollment Status Page step "Preparing your device for mobile management". The log package gets the MSI logs
      and the Code Integrity, AppLocker and MsiInstaller events, and blocked files are listed. A device that is no
      longer registered in Autopilot is reported as having no profile, not as waiting for sign-in.
1.7.0 One Send logs button opens a dialog with the destinations: network share (new, -SharePath or SharePath in
      DiagVice.config.json; Windows asks for a sign-in when the share refuses the current account), USB drive,
      support upload and keep on this PC. The three log buttons are gone.
1.6.1 A failed setup is explained from the failed parts, the apps the page tracks, the network errors in the
      event logs and a failed platform script. The All details window has a list of tables, one line per row and the
      selected row in full below the grid. Dark scrollbars are requested before the first window exists.
1.6.0 The left column follows the Enrollment Status Page (Device preparation, Device setup, Account setup)
      instead of listing the checks, and the verdict says when setup is simply running. The phase row is
      gone. New Deployment list in the details (profile, mode, join type, tenant, ESP settings). The
      findings list and the text boxes use the window colours.
1.5.1 A device that waits at the sign-in screen is no longer reported as a failed enrollment.
1.5.0 The window has the layout of 1.3 again (checks on the left, verdict, phases and steps on the
      right, details folding out below) with the Vice colours. No tabs. Log collection, USB copy and
      upload run in a second runspace, so the window no longer freezes while they work.
1.4.0 New window in the style of the other Vice tools: stat cards, tabs (Overview, Findings, Checks, Log),
      three themes (Vice, Light, Dark; -Theme) and language and theme menus in the header.
      The checks run in a second runspace so the window stays responsive, and the endpoint test
      connects to all targets at the same time.
      English only: the other four languages were removed to keep the script small.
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

    Gives a verdict in plain language with the steps to take, and writes an HTML report, a
    JSON report and a plain-text summary for tickets to the output folder.
    Run elevated.

.PARAMETER OutputPath
    Folder for reports and collected logs.

.PARAMETER Days
    How far back to read event logs.

.PARAMETER MaxEventsPerLog
    Maximum number of events read per log and query.

.PARAMETER SkipNetwork
    Skip endpoint, TLS and time checks.

.PARAMETER TestAttestation
    Run a TPM attestation test. DiagVice only reads from the device unless this switch is given. When setup stopped at
    "Securing your hardware", the device is not enrolled and DiagVice runs elevated outside the window, it runs
    certreq.exe -enrollaik -config "" once, for at most 5 minutes. That asks Microsoft's attestation service for an
    attestation identity certificate and creates or renews it, so the device needs internet access. The result is
    shown in the table "TPM attestation". "Run again" repeats the test.

.PARAMETER Collect
    Also collect raw logs (IME logs, MDM diagnostics cab, event logs, registry exports) into a zip. With -SharePath
    or -UploadUrl the zip is also copied to the share or uploaded.

.PARAMETER Console
    Do not open the window; write everything to the console. The window is the default: it shows
    the setup progress as on the Enrollment Status Page, a verdict with the steps to take,
    buttons to copy a summary to a ticket and to send the logs, and details (findings, log) that
    fold out below. The console is also used automatically when the session is not interactive
    or the window cannot be opened.

.PARAMETER Gui
    Kept for compatibility. The window is already the default.

.PARAMETER Advanced
    Open the window with the details already shown.

.PARAMETER UploadUrl
    Azure Blob Storage container address with a SAS token, used by "Support upload" in Send logs and by
    -Console -Collect. The SAS must be write-only (permissions c, w or a; no read, list or delete),
    https and not expired, otherwise upload is disabled. Can also be set as UploadUrl in a
    DiagVice.config.json next to the script or in the output folder. Never put the address in the script.

.PARAMETER SharePath
    Network share folder for the logs, for example \\server\share\DiagVice, offered by "Network share" in
    Send logs and used by -Console -Collect. The first part is \\server\share, the rest is created if it is
    missing. In the window Windows asks for a user name and password when the account running the script
    is refused; nothing is stored. Can also be set as SharePath in a DiagVice.config.json next to the
    script or in the output folder. An invalid path is ignored with a warning. A path from the output folder only
    fills in the dialog; -Console -Collect copies automatically only for -SharePath or the file next to the script.

.PARAMETER NoUpdateCheck
    Do not look for a newer DiagVice. At every start the script reads the version line of DiagVice.ps1 on GitHub in the
    background (3 second timeout) and shows "Up to date", "DiagVice X.Y.Z is out" with the link, or "Could not check".
    It never downloads or replaces itself. The check is also off when running as SYSTEM, in WinPE, in OOBE or the
    Enrollment Status Page (defaultuser0), when the output folder is a network share, and when the policy value
    DisableUpdateCheck=1 exists under HKLM\SOFTWARE\Policies\Vice\DiagVice.

.PARAMETER Language
    Kept for compatibility. The tool is English only.

.PARAMETER Theme
    Colours of the window: Vice (default), Light or Dark. Nothing is saved between runs.

.PARAMETER PassThru
    Return the report object to the pipeline.

.PARAMETER JobState
    Internal. A synchronized hashtable passed by the window, which runs log collection, the USB copy,
    the share copy and the upload in a second runspace by starting this script with -JobState. The script then does
    only the requested action, without a window and without checks, and writes its stage and result
    into the hashtable. Not meant to be used by hand.

.PARAMETER UpdateState
    Internal. A synchronized hashtable passed by the window so that the second runspace reports the same update state.
    Not meant to be used by hand.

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
    [switch]$TestAttestation,
    [switch]$Collect,
    [switch]$Console,
    [switch]$Gui,
    [switch]$Advanced,
    [string]$UploadUrl,
    [string]$SharePath,
    [ValidateSet('auto', 'da', 'en', 'de', 'fr', 'it')][string]$Language = 'auto',
    [ValidateSet('Vice', 'Light', 'Dark')][string]$Theme = 'Vice',
    [switch]$PassThru,
    [switch]$NoUpdateCheck,
    [hashtable]$UpdateState,
    [hashtable]$WorkerState,
    [hashtable]$JobState
)

$script:Findings = New-Object System.Collections.Generic.List[object]
$script:FirstSyncValues = @{}
$script:GuidPattern = '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'
$script:LastSharePath = ''

$script:KnownErrors = @{
    '0x80180002' = 'MDM enrollment: device authentication failed'
    '0x80180005' = 'MDM enrollment: the Intune service refused or failed the enrollment. Check Intune for an old device record with the same serial number, the enrollment restrictions and the device limit, and that the Autopilot profile allows pre-provisioning if the device was pre-provisioned'
    '0x80180013' = 'MDM enrollment: device limit reached for the user'
    '0x80180014' = 'MDM enrollment: device not allowed to enroll. Often an old Intune device record or a platform restriction'
    '0x80180018' = 'MDM enrollment: user has no valid Intune license'
    '0x8018002b' = 'MDM enrollment: user is outside MDM user scope or UPN is not routable/verified'
    '0x801c0003' = 'Entra join: user not allowed to join devices or device limit reached'
    '0x801c03ea' = 'Entra join: server refused the request. In self-deploying mode typically TPM attestation or TPM not 2.0'
    '0x801c03ed' = 'Entra join: device object missing or disabled in Entra ID, or MFA required for join'
    '0x800705b4' = 'Timeout. The Enrollment Status Page gave up waiting; in self-deploying and pre-provisioning it can be TPM attestation'
    '0x80070003' = 'The system cannot find the path specified'
    '0x801901ad' = 'HTTP 429: the service asked the device to slow down'
    '0x80070774' = 'Hybrid join: domain controller not found, or ODJ blob problem (connector, OU permissions, assigned user)'
    '0x81036501' = 'ESP: MDM configuration could not be found or is ambiguous'
    '0x81036502' = 'ESP: a tracked app or policy did not complete in time'
    '0x87d1041c' = 'App not detected after a successful install. Check the detection rule'
    '0x80070643' = 'Fatal error during installation (MSI 1603)'
    '0x00000643' = 'Fatal error during installation'
    '0x80072ee7' = 'Server name could not be resolved (DNS/proxy)'
    '0x80072efd' = 'Could not connect to server (firewall/proxy)'
    '0x80072ee2' = 'Network request timed out'
    '0x80072f8f' = 'TLS/certificate error. Check device time and TLS inspection'
    '0xc000023c' = 'Network unreachable'
    '0xcaa70004' = 'Entra token broker: server or proxy not found'
    '0xcaa82ee2' = 'Entra token broker: request timed out'
    '0xcaa82ee7' = 'Entra token broker: server name not resolved'
    '0x80090016' = 'Keyset does not exist. Usually TPM keys lost or TPM cleared'
}

# Event log codes that point at a missing or dropped connection, and how often one must be seen before the verdict names it.
$script:NetworkErrorCodes = @('0x80072ee7', '0x80072efd', '0x80072ee2', '0x80072f8f', '0xc000023c')
$script:NetworkErrorMinCount = 10

# The logs that tell about TPM attestation, and the first letters of the TPM manufacturer ids (ST Micro, Nuvoton)
# that Microsoft lists with attestation failures (Autopilot known issues).
$script:AttestationLog = 'Microsoft-Windows-ModernDeployment-Diagnostics-Provider/Autopilot'
$script:ManagementLog = 'Microsoft-Windows-ModernDeployment-Diagnostics-Provider/ManagementService'
$script:TpmKnownIssueVendors = @('STM', 'NTC')
$script:AttestationTestSeconds = 300

$script:ImeAgentName = 'Intune Management Extension'
$script:ImeProductCode = '{6d5a67d6-ecdc-4073-86db-5ef1c67b4213}'

$script:Lang = 'en'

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
    'Tpm.AttestationFailed'          = 29
    'Autopilot.NoProfile'            = 30
    'Autopilot.Disabled'             = 32
    'Hybrid.NotDomainJoined'         = 40
    'Join.DeviceAuth'                = 42
    'Join.DomainNotHybrid'           = 44
    'Hybrid.NoDc'                    = 46
    'Mdm.AttemptsFailed'             = 49
    'Mdm.AttemptsThrottled'          = 49
    'Mdm.NotEnrolled'                = 50
    'Mdm.CertInvalid'                = 52
    'Mdm.NoTasks'                    = 54
    'Ime.InstallFailed'              = 55
    'Mdm.MultipleEnrollments'        = 56
    'Mdm.SyncStale'                  = 58
    'Esp.StaleFailure'               = 59
    'Esp.CategoryFailed'             = 60
    'Esp.ItemFailed'                 = 62
    'Esp.ItemInProgress'             = 66
    'Apps.Win32Failed'               = 70
    'Apps.Win32FailedOld'            = 94
    'Apps.MsiFailed'                 = 72
    'Scripts.PlatformFailed'         = 80
    'Ime.ServiceNotRunning'          = 84
    'Security.FilesBlocked'          = 85
    'Device.LowDisk'                 = 90
    'Script.CheckFailed'             = 91
    'Script.NotElevated'             = 93
    'Events.KnownCode'               = 95
    'Ime.NotInstalled'               = 96
    'Mdm.Unmanaged'                  = 97
    'Autopilot.NotAssigned'          = 97
    'Mdm.WaitingForSignIn'           = 96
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
            VerdictNotAssigned = 'No Autopilot profile'
            VerdictWaiting = 'Waiting for sign-in'
            VerdictSetupFailed = 'Setup failed'
            VerdictSetupRunning = 'Setup is running'
            VerdictSetupComplete = 'Setup is complete'
            VerdictDeviceComplete = 'Device setup is complete'
            VerdictDeviceCompleteText = 'The device phase finished. Account setup runs when the user signs in, unless it is turned off in the Enrollment Status Page profile.'
            VerdictNoAccountPhase = 'The account phase of the setup page did not run on this device, or Windows no longer has its status.'
            VerdictAt = '{0}: {1}'
            VerdictProfile = 'Profile: {0}.'
            VerdictRunningText = 'Nothing is wrong so far.'
            VerdictWarningsNote = '{0} warning(s) are listed under Show details.'
            VerdictRunningStep1 = 'Wait. Each step can take several minutes.'
            VerdictRunningStep2 = 'Press Run again if it has not moved after 30 minutes.'
            VerdictAllFailed = '{0}: all {1} parts show an error'
            VerdictSomeFailed = '{0}: {1} of {2} parts show an error ({3})'
            VerdictFailedApp = 'Failed app: {0}.'
            VerdictFailedAppStep1 = 'Write down the name of the failed app.'
            VerdictFailedAppStep2 = 'In Intune, check the install status of that app for this device.'
            VerdictFailedAppStep3 = 'Send the report to second-line support.'
            VerdictAppsText = 'No app reported an error. {0} when the page stopped.'
            VerdictAppsDone = '{0} of {1} apps were installed'
            VerdictAppsInstalling = '{0} was installing'
            VerdictAppsInstallingMany = '{0} were installing'
            VerdictAppsWaiting = '{0} had not started'
            VerdictNetworkStep = 'Check the network first: use a wired connection or another Wi-Fi if possible.'
            VerdictRetryAgain = 'Press Try again on the setup screen, if it is shown. Setup continues with the remaining apps.'
            VerdictRetrySame = 'If it stops again while the same app is installing, that app is the likely cause: {0}.'
            VerdictRetrySameMany = 'If it stops again while the same apps are installing, one of these apps is the likely cause: {0}.'
            VerdictRetryWired = 'Use a wired network if the device is on Wi-Fi.'
            VerdictRetrySend = 'Send the report to second-line support if it fails twice.'
            VerdictNetwork = 'The event logs show {0} network errors (most often {1}), so the connection may have dropped during setup.'
            VerdictScript = 'A platform script also failed (id {0}, exit code {1}).'
            VerdictImeFailed = 'The setup page waited for the Intune Management Extension, which could not be installed: its installer failed {0} time(s) with {1}.'
            VerdictImeFailedDownload = 'The setup page waited for the Intune Management Extension, which could not be downloaded or installed ({0}, {1}).'
            VerdictImeSlow = 'The setup page waited for the Intune Management Extension, which was not installed in time.'
            VerdictFilesBlocked = 'Windows blocked {0} file(s) in the last {1} day(s) (Code Integrity or AppLocker); see All details.'
            VerdictProviderStep = 'At this step the setup page waits for the Intune Management Extension to be installed.'
            ImeFailedAttempts = 'The Intune Management Extension could not be installed. Its installer failed {0} time(s) with {1}.'
            ImeFailedDownload = 'The Intune Management Extension could not be downloaded or installed ({0}, {1}).'
            ScenarioUserDriven = 'User-driven'
            ScenarioSelfDeploying = 'Self-deploying'
            ScenarioPreProvisioning = 'User-driven with pre-provisioning (technician flow)'
            ScenarioPhrasePreProvisioning = 'pre-provisioning'
            ScenarioPhraseSelfDeploying = 'self-deploying mode'
            FactsAttestationNeeded = 'Needed'
            FactsAttestationNotNeeded = 'Not needed'
            AttestationNeededYes = 'Yes: {0}'
            AttestationNeededNo = 'No (user-driven without pre-provisioning)'
            AttestationEk = 'Present ({0} in the TPM, {1} additional)'
            AttestationEkMissing = 'Missing'
            AttestationAikSeen = 'Last seen {0}'
            AttestationAttempt = 'Attempt {0} of {1} at {2}'
            AttestationTook = 'Took {0} s at {1}'
            AttestationConfirmed = 'Identity confirmed at {0}'
            AttestationEventText = '{0} at {1}'
            AttestationOlder = 'This is older than the current attempt: no attestation was logged since {0}.'
            AttestationNoneSince = 'No attestation was logged since {0}.'
            AttestationNoneAtAll = 'No attestation events in the logs.'
            AttestationTestNotRequested = 'Not run. Start DiagVice with -TestAttestation to test it (takes up to {0} minutes).'
            AttestationTestNotRun = 'Not run: {0}'
            AttestationTestRan = '{0} (ran as {1})'
            AttestationTestMissing = '{0} was not found'
            AttestationReasonEnrolled = 'the device is already enrolled'
            AttestationReasonElevation = 'DiagVice is not running as administrator'
            AttestationReasonWindow = 'the test does not run on the thread of the window'
            AttestationTestTimeout = 'Did not finish in {0} s'
            AttestationTestSentencePassed = 'The attestation test passed now.'
            AttestationTestSentenceFailed = 'The attestation test failed: {0}.'
            AttestationTestSentenceTimeout = 'The attestation test did not finish in {0} s.'
            AttestationFailedTimeout = 'TPM attestation did not finish before the setup page gave up.'
            AttestationFailedText = 'TPM attestation failed.'
            AttestationFailedTpm = 'TPM: {0}.'
            AttestationSlow = 'The last logged attestation succeeded on attempt {0} of {1} after {2} s ({3}), so this TPM is slow rather than broken.'
            AttestationNothingNew = 'Nothing was logged for the current attempt (since {0}): the setup page is showing the failure saved from the earlier attempt.'
            AttestationStepReset = 'Reset the device (do not just restart: the saved failure comes back).'
            AttestationStepPre2 = 'Fastest way forward: after the reset let the user sign in on the normal sign-in page. The profile is user-driven, so that path needs no TPM attestation.'
            AttestationStepPre3 = 'To keep using pre-provisioning: install the newest BIOS and TPM firmware from the manufacturer, reset and try again.'
            AttestationStepSelf2 = 'Install the newest BIOS and TPM firmware from the manufacturer, then try again.'
            AttestationStepSend = 'Send the logs to second-line support if it fails again.'
            AttestationStepKnown = 'Second line: ask the manufacturer about a TPM firmware update and include the TPM line above.'
            TpmKnownIssue = 'The TPM maker is named in Microsoft''s known issue about some recent ST Micro and Nuvoton TPMs failing attestation. Ask the device manufacturer for a firmware update.'
            VerdictTpmStep = 'This step is TPM attestation, which {0} needs before the device can join.'
            VerdictStarting = 'Setup is starting'
            VerdictStartingText = 'The device has an Autopilot profile but has not joined yet, and the setup page has not reported any progress.'
            VerdictStartingStep = 'Wait a few minutes and press Run again.'
            NotAssignedChecked = ' Last check with the Autopilot service: {0}.'
            NotAssignedLeftovers = ' Values from an earlier registration are still stored on the device and are ignored.'
            ProfileNone = 'None assigned'
            ProfileChecked = '{0} (checked {1})'
            ValueUnknown = 'unknown'
            FactsApps = '{0}: {1} installed, {2} installing, {3} waiting, {4} failed'
            DoNow = 'Do this now'
            SetupProgress = 'Setup progress'
            Deployment = 'Deployment'
            StateDone = 'done'
            StateRunning = 'running'
            StateFailed = 'failed'
            StateBlocked = 'blocked'
            StatePending = 'waiting'
            StateUnknown = 'no data'
            StateSkipped = 'skipped'
            LogWorkerFailed = 'The checks could not run in the background, running them in the window: {0}'
            StatusStarting = 'Starting...'
            StatusChecking = 'Checking: {0}...'
            StatusDone = '{0} checks done. {1} error(s), {2} warning(s), {3} note(s).'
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
            StepAttestation = 'TPM attestation'
            BtnCopy = 'Copy to ticket'
            BtnSendLogs = 'Send logs'
            BtnSendConfirm = 'Send'
            BtnCancel = 'Cancel'
            BtnOpenReport = 'Open report'
            BtnAllDetails = 'All details'
            BtnShowDetails = 'Show details'
            BtnHideDetails = 'Hide details'
            BtnClose = 'Close'
            BtnRerun = 'Run again'
            LogRerun = 'Running the checks again'
            LogRerunFailed = 'The new run failed, showing the previous result: {0}'
            ColSeverity = 'Severity'
            ColArea = 'Area'
            ColFinding = 'Finding'
            Version = 'Version'
            By = 'by'
            UpdateChecking = 'Checking for updates...'
            UpdateUpToDate = 'Up to date'
            UpdateNewer = 'DiagVice {0} is out'
            UpdateNewerLink = 'DiagVice {0} is out: {1}'
            UpdateFailed = 'Could not check'
            UpdateOff = 'Update check turned off'
            LogUpdate = 'Update check: {0}'
            SelectFinding = 'Select a finding to see what to do.'
            NoFindings = 'No problems detected.'
            SerialNumber = 'Serial number'
            LogStepDone = '{0}: {1} finding(s)'
            LogReport = 'Report: {0}'
            LogTicketFile = 'Ticket text: {0}'
            LogOpenFailed = 'Could not open the report here. Use All details instead.'
            LogCollecting = 'Collecting logs, this takes a minute...'
            JobZipping = 'Compressing the logs...'
            JobUsb = 'Copying to the USB drive...'
            JobElapsed = '{0} ({1} s)'
            LogCollected = 'Logs: {0}'
            LogCollectFailed = 'Collection failed: {0}'
            LogCopied = 'The summary was copied to the clipboard.'
            LogCopyFailed = 'Could not copy to the clipboard: {0}'
            SendDialogTitle = 'Send logs to'
            SendOptionShare = 'Network share'
            SendOptionShareExample = 'Example: \\server\share\DiagVice'
            SendOptionUsb = 'USB drive'
            SendOptionUpload = 'Support upload ({0})'
            SendOptionKeep = 'Keep on this PC ({0})'
            SharePathFormat = 'Enter a path that starts with \\server\share.'
            SharePathChars = 'The path contains characters that are not allowed.'
            SharePathLong = 'The path is longer than 240 characters.'
            SharePathDots = 'A folder name must not end with a dot or a space, or be only dots.'
            ShareSignInPrompt = 'Sign in to {0} to save the logs.'
            SignInTitle = 'Sign in'
            SignInUser = 'User name'
            SignInUserHint = 'For example DOMAIN\user or user@domain'
            SignInPassword = 'Password'
            SignInMissing = 'Enter a user name and a password.'
            BtnSignIn = 'Sign in'
            ShareZipUnreadable = 'The log package could not be read: {0}'
            LogShareSignInFailed = 'The sign-in window could not be shown.'
            LogShareNotTrusted = 'The share path from the config file in the output folder is not used here. Use -SharePath or the config file next to the script.'
            ShareConnectionExists = 'Windows already has a connection to this server with another account. Disconnect it or restart, then try again.'
            LogSharing = 'Saving the logs to {0}...'
            LogShareSaved = 'Logs saved to {0}'
            LogShareFailed = 'Could not save to the share: {0}'
            LogShareNeedSignIn = 'The share asked for a sign-in: {0}'
            LogShareCancelled = 'Sign-in was cancelled. The logs are still in {0}.'
            LogShareRejected = 'The share path is ignored: {0}'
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
            ConsoleWindowClosed = 'The window was closed before the checks finished.'
            ConsoleReport = 'Report'
            ConsoleJson = 'JSON'
            ConsoleTicket = 'Ticket text'
            ConsoleLogs = 'Logs'
            TicketTime = 'Date and time'
            TicketComputer = 'Computer'
            TicketModel = 'Model'
            TicketOsBuild = 'OS build'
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
            'Tpm.AttestationFailed' = @{
                Message = '{4}'
                Steps   = @('{5}', '{6}', '{7}', '{8}', '{9}')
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
            'Mdm.AttemptsThrottled' = @{
                Message = 'MDM enrollment was throttled {0} time(s) (HTTP 429, latest attempt: {1}). The service asked the device to slow down and the enrollment retried by itself. No action is needed.'
                Steps   = @(
                    'Nothing to do. The device is enrolled.'
                )
            }
            'Autopilot.NotAssigned' = @{
                Message = 'No Autopilot profile is assigned to this device. Windows shows its standard sign-in page.{0}{1}'
                Steps   = @(
                    'If the device should use Autopilot: check in Intune that it is registered and that a deployment profile is assigned, then restart the device so it fetches the profile.'
                    'If it should not: continue. Signing in with a work account on this page joins the device without Autopilot.'
                )
            }
            'Esp.StaleFailure' = @{
                Message = 'The Enrollment Status Page stopped on an earlier failure: {0}. The device has since been enrolled in Intune.'
                Steps   = @(
                    'The Enrollment Status Page does not continue from this state. Reset the device and start Autopilot again.'
                    'If the same error comes back on a clean attempt, check the Intune license, the enrollment restrictions and old device records for this serial number.'
                    'Send the report to second-line support.'
                )
            }
            'Esp.CategoryFailed' = @{
                Message = 'The Enrollment Status Page failed in {0}.'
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
            'Mdm.WaitingForSignIn' = @{
                Message = 'The Autopilot profile is downloaded, but the device is not joined or enrolled yet. That is normal before the user has signed in.'
                Steps   = @(
                    'Sign in with the work account on the setup screen. The device joins and enrolls in Intune after sign-in.'
                    'Press Run again when the Enrollment Status Page is showing, to follow the installation.'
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
                    'Send the report to second-line support and mention the app id {1}. The app can be found in Intune under Apps by searching for the id.'
                )
            }
            'Apps.Win32FailedOld' = @{
                Message = 'An old failure is stored for a Win32 app that is not in the current app list from Intune (app id {1}, {3}).'
                Steps   = @(
                    'Nothing to do if the app was removed or is no longer assigned.'
                    'To see which app it was, search for the app id in Intune under Apps.'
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
            'Ime.InstallFailed' = @{
                Message = '{4}'
                Steps   = @(
                    'Restart the device and press Try again on the setup screen, if it is shown.'
                    'If it fails again, send the logs to second-line support with Send logs. The package contains the installer log.'
                    'Second line: look for ''Return value 3'' in the installer log and for blocked files in the Code Integrity and AppLocker events (All details).'
                )
            }
            'Security.FilesBlocked' = @{
                Message = 'Windows blocked {0} file(s) in the last {1} day(s) (Code Integrity or AppLocker). Newest: {2}'
                Steps   = @(
                    'Second line: open All details and look at the table Blocked files (Code Integrity and AppLocker).'
                    'Check the App Control for Business / AppLocker policy for the blocked file, and allow it if it should run.'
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

# Worker mode: progress for the window, written into the synchronized hashtable.
function Set-WorkerProgress {
    param([hashtable]$State, [int]$Index, [string]$StepState, [int]$FindingCount)
    $states = ([string[]]$State['States']).Clone()
    $counts = ([int[]]$State['StepCounts']).Clone()
    $states[$Index] = $StepState
    if ($StepState -ne 'active') { $counts[$Index] = $FindingCount }
    $State['StepCounts'] = $counts
    $State['States'] = $states
}

# State of a finished step from the findings it added: done, warning or error.
function Get-StepState {
    param([int]$From)
    $state = 'done'
    for ($i = $From; $i -lt $script:Findings.Count; $i++) {
        $severity = [string]$script:Findings[$i].Severity
        if ($severity -eq 'Error') { return 'error' }
        if ($severity -eq 'Warning') { $state = 'warning' }
    }
    return $state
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
    # A step that is empty after formatting (a Values slot that is not used) is left out.
    $stepList = New-Object System.Collections.Generic.List[string]
    foreach ($template in @($entry.Steps)) {
        $text = [string]$template
        try { $text = ([string]$template -f $values).Trim() } catch { }
        if ($text) { $stepList.Add($text) }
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
                Steps    = (Format-NumberedSteps -Steps @($row.Steps) -Separator ' ')
            })
    }
    return $table.ToArray()
}

function Format-NumberedSteps {
    param([string[]]$Steps, [string]$Separator = "`r`n")
    $lines = New-Object System.Collections.Generic.List[string]
    $number = 1
    foreach ($entry in @($Steps)) {
        if ([string]::IsNullOrEmpty($entry)) { continue }
        $lines.Add(('{0}. {1}' -f $number, $entry))
        $number++
    }
    return ($lines -join $Separator)
}

function Get-StateWord {
    param([string]$State, [string]$Language = $script:Lang)
    switch ($State) {
        'done' { return Get-UiText 'StateDone' $Language }
        'running' { return Get-UiText 'StateRunning' $Language }
        'failed' { return Get-UiText 'StateFailed' $Language }
        'blocked' { return Get-UiText 'StateBlocked' $Language }
        'pending' { return Get-UiText 'StatePending' $Language }
        'skipped' { return Get-UiText 'StateSkipped' $Language }
        default { return Get-UiText 'StateUnknown' $Language }
    }
}

# The meaning of the first 0x error code in a text, or an empty string.
function Get-ErrorMeaning {
    param([string]$Text)
    if ($Text -notmatch '0x[0-9a-fA-F]{1,8}') { return '' }
    $resolved = Resolve-ErrorCode $matches[0]
    if ($resolved -match '^0x[0-9a-f]{8} \((.*)\)$') { return $matches[1] }
    return ''
}

function New-VerdictObject {
    param([string]$Tone, [string]$FindingId, [string]$Headline, [string]$Message, [string[]]$Steps = @())
    return [pscustomobject]@{
        Tone      = $Tone
        FindingId = $FindingId
        Headline  = $Headline
        Message   = $Message
        Steps     = @($Steps)
    }
}

function Get-DeploymentValue {
    param($Deployment, [string]$Name)
    foreach ($row in @($Deployment)) {
        if ($null -ne $row -and $row.Name -eq $Name) { return [string]$row.Value }
    }
    return ''
}

function Get-ReportPart {
    param($Report, [string]$Name)
    if ($null -ne $Report -and $Report.Contains($Name)) { return $Report[$Name] }
    return $null
}

# "A, B and C".
function Join-Words {
    param([string[]]$Items)
    $list = @($Items | Where-Object { $_ })
    if ($list.Count -lt 2) { return ($list -join '') }
    return ('{0} and {1}' -f ($list[0..($list.Count - 2)] -join ', '), $list[-1])
}

# All names, or the first $Max names followed by "+n more".
function Format-NameList {
    param([string[]]$Names, [int]$Max)
    $list = @($Names | Where-Object { $_ })
    if ($list.Count -le $Max) { return (Join-Words $list) }
    return ('{0} +{1} more' -f (($list | Select-Object -First $Max) -join ', '), ($list.Count - $Max))
}

# Counts and names of the apps the Enrollment Status Page tracks, from the rows of Get-EspTracking.
# $Phase is a group name such as 'Device setup'; empty means all phases.
function Get-TrackedApps {
    param($Tracking, [string]$Phase = '')
    $names = New-Object System.Collections.Generic.List[string]
    $installing = New-Object System.Collections.Generic.List[string]
    $failed = New-Object System.Collections.Generic.List[string]
    $count = @{ Done = 0; Installing = 0; Waiting = 0; Failed = 0 }
    foreach ($row in @($Tracking)) {
        if ($null -eq $row -or ([string]$row.Path) -notlike '*\Apps\Tracking\*') { continue }
        if ($Phase -and ([string]$row.Phase) -ne $Phase) { continue }
        $item = [string]$row.Item
        $word = ([string]$row.State).Split(' ')[0]
        if ($word -eq 'Completed') { $count.Done++ }
        elseif ($word -eq 'InProgress') {
            $count.Installing++
            if (-not $installing.Contains($item)) { $installing.Add($item) }
        }
        elseif ($word -eq 'NotInstalled') { $count.Waiting++ }
        elseif ($word -eq 'Error') {
            $count.Failed++
            if (-not $failed.Contains($item)) { $failed.Add($item) }
        }
        else { continue }
        if (-not $names.Contains($item)) { $names.Add($item) }
    }
    return [pscustomobject]@{
        Total           = $count.Done + $count.Installing + $count.Waiting + $count.Failed
        Done            = $count.Done
        Installing      = $count.Installing
        Waiting         = $count.Waiting
        Failed          = $count.Failed
        Names           = $names.ToArray()
        InstallingNames = $installing.ToArray()
        FailedNames     = $failed.ToArray()
    }
}

# The sentence about the tracked apps with the steps that fit it, or $null when the apps say nothing useful.
function Get-AppEvidence {
    param($Apps, [bool]$NetworkSeen = $false, [string]$Language = $script:Lang)
    if ($Apps.Failed -gt 0) {
        $text = (Get-UiText 'VerdictFailedApp' $Language) -f (Format-NameList -Names $Apps.FailedNames -Max 3)
        $steps = [string[]]@((Get-UiText 'VerdictFailedAppStep1' $Language), (Get-UiText 'VerdictFailedAppStep2' $Language), (Get-UiText 'VerdictFailedAppStep3' $Language))
        return @{ Text = $text; Steps = $steps }
    }
    if ($Apps.Installing -eq 0 -and $Apps.Waiting -eq 0) { return $null }
    $clauses = New-Object System.Collections.Generic.List[string]
    if ($Apps.Done -gt 0) { $clauses.Add(((Get-UiText 'VerdictAppsDone' $Language) -f $Apps.Done, $Apps.Total)) }
    $installingNames = ''
    if ($Apps.Installing -gt 0) {
        $installingNames = Format-NameList -Names $Apps.InstallingNames -Max 2
        $key = 'VerdictAppsInstalling'
        if (@($Apps.InstallingNames).Count -gt 1) { $key = 'VerdictAppsInstallingMany' }
        $clauses.Add(((Get-UiText $key $Language) -f $installingNames))
    }
    if ($Apps.Waiting -gt 0) { $clauses.Add(((Get-UiText 'VerdictAppsWaiting' $Language) -f $Apps.Waiting)) }
    $same = New-Object System.Collections.Generic.List[string]
    if ($installingNames) {
        $sameKey = 'VerdictRetrySame'
        if (@($Apps.InstallingNames).Count -gt 1) { $sameKey = 'VerdictRetrySameMany' }
        $causeNames = (@($Apps.InstallingNames) | Select-Object -First 2) -join ', '
        if (@($Apps.InstallingNames).Count -gt 2) { $causeNames = '{0} +{1} more' -f $causeNames, (@($Apps.InstallingNames).Count - 2) }
        $same.Add(((Get-UiText $sameKey $Language) -f $causeNames))
    }
    $steps = New-Object System.Collections.Generic.List[string]
    if ($NetworkSeen) {
        $steps.Add((Get-UiText 'VerdictNetworkStep' $Language))
        $steps.Add((Get-UiText 'VerdictRetryAgain' $Language))
        foreach ($line in $same) { $steps.Add($line) }
    }
    else {
        $steps.Add((Get-UiText 'VerdictRetryAgain' $Language))
        foreach ($line in $same) { $steps.Add($line) }
        $steps.Add((Get-UiText 'VerdictRetryWired' $Language))
    }
    $steps.Add((Get-UiText 'VerdictRetrySend' $Language))
    $text = (Get-UiText 'VerdictAppsText' $Language) -f (Join-Words $clauses.ToArray())
    return @{ Text = $text; Steps = $steps.ToArray() }
}

# True when the device was provisioned in the last 48 hours: the Autopilot profile download time, or else the Windows install date.
function Test-RecentProvisioning {
    param($Report)
    $stamp = Get-ProfileValue (Get-ReportPart $Report 'AutopilotProfile') 'PolicyDownloadDate'
    if (-not $stamp) { $stamp = Get-DeviceValue (Get-ReportPart $Report 'Device') 'InstallDate' }
    $time = [datetime]::MinValue
    if (-not [datetime]::TryParse($stamp, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$time)) { return $false }
    $hours = ([datetime]::UtcNow - $time.ToUniversalTime()).TotalHours
    return ($hours -gt -1 -and $hours -le 48)
}

# The sentence about the network errors in the event logs, or an empty string. The count is the sum over the network
# codes, and the most frequent one is named.
function Get-NetworkEvidence {
    param($EventCodes, [string]$Language = $script:Lang)
    $best = $null
    $sum = 0
    foreach ($code in $script:NetworkErrorCodes) {
        $row = @($EventCodes | Where-Object { $null -ne $_ -and ([string]$_.Code) -eq $code }) | Select-Object -First 1
        if ($null -eq $row) { continue }
        $sum += [int]$row.Count
        if ($null -eq $best -or [int]$row.Count -gt [int]$best.Count) { $best = $row }
    }
    if ($null -eq $best -or $sum -lt $script:NetworkErrorMinCount) { return '' }
    $label = [string]$best.Code
    $meaning = Get-ErrorMeaning ([string]$best.Code)
    if ($meaning) { $label = '{0}: {1}' -f $best.Code, $meaning }
    return ((Get-UiText 'VerdictNetwork' $Language) -f $sum, $label)
}

# The sentence about a failed platform script in the device context, or an empty string.
function Get-ScriptEvidence {
    param($Scripts, [string]$Language = $script:Lang)
    $failed = @($Scripts | Where-Object { $null -ne $_ -and ([string]$_.Result) -eq 'Failed' -and ([string]$_.Context) -eq 'Device' }) | Select-Object -First 1
    if ($null -eq $failed) { return '' }
    $exitCode = [string]$failed.ExitCode
    if (-not $exitCode) { $exitCode = Get-UiText 'ValueUnknown' $Language }
    return ((Get-UiText 'VerdictScript' $Language) -f $failed.Script, $exitCode)
}

# The sentence about the Intune Management Extension that did not install, built from the values of Ime.InstallFailed.
function Get-ImeEvidence {
    param($Finding, $Report, [string]$Language = $script:Lang)
    $ime = Get-ReportPart $Report 'Ime'
    if ($null -ne $ime -and $ime.Contains('Service') -and [string]$ime['Service'] -eq 'Running') {
        return (Get-UiText 'VerdictImeSlow' $Language)
    }
    $values = @($Finding.Values)
    if ([int]$values[0] -gt 0) { return ((Get-UiText 'VerdictImeFailed' $Language) -f $values[0], $values[1]) }
    return ((Get-UiText 'VerdictImeFailedDownload' $Language) -f $values[2], $values[3])
}

# The verdict when the step "Securing your hardware" failed: why the step matters in this deployment, the text of
# Tpm.AttestationFailed (history, TPM, test, known issue), the messages of Tpm.NoAttestation and Tpm.SpecVersion when they
# exist, and the steps of Tpm.AttestationFailed. $Message names the group and the step.
function Get-TpmSetupVerdict {
    param([string]$Message, $Finding, $Findings, $Report, [string]$Language = $script:Lang)
    $scenario = Get-DeploymentScenario -Autopilot (Get-ReportPart $Report 'AutopilotProfile') -Language $Language
    $text = Get-FindingText -Finding $Finding -Language $Language
    $sentences = @($Message)
    if ($scenario.UsesAttestation) { $sentences += (Get-UiText 'VerdictTpmStep' $Language) -f (Get-UiText ('ScenarioPhrase' + $scenario.Key) $Language) }
    $sentences += $text.Message
    foreach ($id in 'Tpm.NoAttestation', 'Tpm.SpecVersion') {
        $other = @($Findings | Where-Object { $null -ne $_ -and $_.Id -eq $id }) | Select-Object -First 1
        if ($other) { $sentences += (Get-FindingText -Finding $other -Language $Language).Message }
    }
    return New-VerdictObject -Tone 'error' -FindingId $Finding.Id -Headline (Get-UiText 'VerdictSetupFailed' $Language) -Message ($sentences -join ' ') -Steps $text.Steps
}

# The verdict for a failed Enrollment Status Page. Says which parts failed, what the tracked apps were doing,
# and adds the network errors in the event logs and a failed platform script when there are any.
function Get-FailedSetupVerdict {
    param($Group, $ErrorFindings, $Report, [string]$Language = $script:Lang)
    $groupSteps = @($Group.Steps)
    $failedSteps = @($groupSteps | Where-Object { $_.State -eq 'failed' })
    $failedStep = $failedSteps | Select-Object -First 1
    $meaning = ''
    if ($failedSteps.Count -gt 1) {
        if ($failedSteps.Count -eq $groupSteps.Count) {
            $message = ((Get-UiText 'VerdictAllFailed' $Language) -f $Group.Name, $groupSteps.Count) + '.'
        }
        else {
            $names = Format-NameList -Names @($failedSteps | ForEach-Object { [string]$_.Name }) -Max $failedSteps.Count
            $message = ((Get-UiText 'VerdictSomeFailed' $Language) -f $Group.Name, $failedSteps.Count, $groupSteps.Count, $names) + '.'
        }
        # Several parts failed: keep the error code of the first one that has one.
        $coded = $failedSteps | Where-Object { ([string]$_.Detail) -match '0x[0-9a-fA-F]{1,8}' } | Select-Object -First 1
        if ($coded) {
            $message = '{0} {1} ({2}).' -f $message, $coded.Name, $coded.Detail
            $meaning = Get-ErrorMeaning ([string]$coded.Detail)
        }
    }
    elseif ($failedStep) {
        $stepText = [string]$failedStep.Name
        if ($failedStep.Detail) { $stepText = '{0} ({1})' -f $failedStep.Name, $failedStep.Detail }
        $message = ((Get-UiText 'VerdictAt' $Language) -f $Group.Name, $stepText) + '.'
        $meaning = Get-ErrorMeaning ([string]$failedStep.Detail)
    }
    else {
        $reason = [string]$Group.StatusText
        if (-not $reason) { $reason = Get-StateWord 'failed' $Language }
        $message = ((Get-UiText 'VerdictAt' $Language) -f $Group.Name, $reason) + '.'
    }

    # Securing your hardware is TPM attestation; it gets its own explanation.
    if ($failedStep -and ([string]$failedStep.Key) -like '*TpmAttestationSubcategory') {
        $tpmFinding = $ErrorFindings | Where-Object { $_.Id -eq 'Tpm.AttestationFailed' } | Select-Object -First 1
        if ($tpmFinding) { return Get-TpmSetupVerdict -Message $message -Finding $tpmFinding -Findings $ErrorFindings -Report $Report -Language $Language }
    }

    # The page waits for the agent at the provider step and for the Sidecar policy provider.
    $imeFinding = $ErrorFindings | Where-Object { $_.Id -eq 'Ime.InstallFailed' } | Select-Object -First 1
    $imeText = ''
    $providerFailed = (@($failedSteps | Where-Object { ([string]$_.Key) -like '*EspProviderInstallationSubcategory' }).Count -gt 0)
    if ($imeFinding) {
        $sidecar = @(Get-ReportPart $Report 'EspTracking') | Where-Object { $null -ne $_ -and ([string]$_.Path) -like '*\PolicyProviders\Sidecar' } | Select-Object -First 1
        $sidecarOpen = ($null -ne $sidecar -and ([string]$sidecar.State).Split(' ')[0] -ne 'Completed')
        if ($providerFailed -or $sidecarOpen) { $imeText = Get-ImeEvidence -Finding $imeFinding -Report $Report -Language $Language }
    }
    if ($meaning -and -not $imeText) { $message = $message + ' ' + $meaning.TrimEnd('.') + '.' }
    if ($providerFailed -and -not $imeFinding) { $message = $message + ' ' + (Get-UiText 'VerdictProviderStep' $Language) }

    $source = $null
    if ($imeText) { $source = $imeFinding }
    elseif ($failedStep -and ([string]$failedStep.Key) -like '*MdmEnrollmentSubcategory') {
        $source = $ErrorFindings | Where-Object { $_.Id -eq 'Mdm.AttemptsFailed' } | Select-Object -First 1
    }
    if (-not $source) { $source = $ErrorFindings | Where-Object { $_.Id -eq 'Esp.StaleFailure' } | Select-Object -First 1 }
    if (-not $source) { $source = $ErrorFindings | Where-Object { $_.Id -eq 'Esp.CategoryFailed' } | Select-Object -First 1 }
    if (-not $source -and @($ErrorFindings).Count -gt 0) { $source = @($ErrorFindings)[0] }
    if (-not $source) {
        $source = [pscustomobject]@{ Id = 'Esp.CategoryFailed'; Values = @([string]$Group.Name) }
    }
    $steps = (Get-FindingText -Finding $source -Language $Language).Steps

    $sentences = New-Object System.Collections.Generic.List[string]
    $sentences.Add($message)
    $recent = Test-RecentProvisioning -Report $Report
    $network = ''
    $scriptText = ''
    if ($recent) {
        $network = Get-NetworkEvidence -EventCodes (Get-ReportPart $Report 'EventErrorCodes') -Language $Language
        $scriptText = Get-ScriptEvidence -Scripts (Get-ReportPart $Report 'Scripts') -Language $Language
    }
    $evidence = $null
    if ($imeText) {
        $sentences.Add($imeText)
        $blockedCount = @((Get-ReportPart $Report 'BlockedFiles') | Where-Object { $null -ne $_ -and $_.Kind -eq 'Blocked' }).Count
        if ($recent -and $blockedCount -gt 0) { $sentences.Add(((Get-UiText 'VerdictFilesBlocked' $Language) -f $blockedCount, $Days)) }
    }
    else {
        $apps = Get-TrackedApps -Tracking (Get-ReportPart $Report 'EspTracking') -Phase ([string]$Group.Name)
        $evidence = Get-AppEvidence -Apps $apps -NetworkSeen ([bool]$network) -Language $Language
    }
    if ($evidence) {
        $sentences.Add($evidence.Text)
        $steps = $evidence.Steps
    }
    foreach ($extra in $network, $scriptText) {
        if ($extra) { $sentences.Add($extra) }
    }
    return New-VerdictObject -Tone 'error' -FindingId $source.Id -Headline (Get-UiText 'VerdictSetupFailed' $Language) -Message ($sentences -join ' ') -Steps $steps
}

function Get-Verdict {
    param($Findings, $Progress, $Report, [string]$Language = $script:Lang)
    $list = @($Findings | Where-Object { $null -ne $_ })
    $errors = @($list | Where-Object { $_.Severity -eq 'Error' } | Sort-Object Priority, Area, Id)
    $warnings = @($list | Where-Object { $_.Severity -eq 'Warning' } | Sort-Object Priority, Area, Id)
    $stage = 'notstarted'
    $groups = @()
    if ($null -ne $Progress) {
        $stage = [string]$Progress.Stage
        $groups = @($Progress.Groups | Where-Object { $null -ne $_ })
    }
    # Not there yet is normal while waiting for sign-in or while setup runs.
    $notYet = @()
    if ($list | Where-Object { $_.Id -eq 'Mdm.WaitingForSignIn' }) { $notYet += 'Hybrid.NotDomainJoined' }
    if ($stage -eq 'running') { $notYet += 'Mdm.NotEnrolled', 'Hybrid.NotDomainJoined' }
    # Before the setup page has started, pre-provisioning and self-deploying do not wait for a sign-in, but the device is not domain joined yet either.
    $scenario = Get-DeploymentScenario -Autopilot (Get-ReportPart $Report 'AutopilotProfile') -Language $Language
    if ($stage -eq 'notstarted' -and $scenario.Key -ne 'UserDriven') { $notYet += 'Hybrid.NotDomainJoined' }
    $errors = @($errors | Where-Object { $notYet -notcontains $_.Id })
    $profileName = Get-DeploymentValue (Get-ReportPart $Report 'Deployment') 'Autopilot profile'
    $profileText = ''
    if ($profileName -and $profileName -notlike ((Get-UiText 'ProfileNone' $Language) + '*')) { $profileText = (Get-UiText 'VerdictProfile' $Language) -f $profileName }

    $unmanaged = $list | Where-Object { $_.Id -eq 'Mdm.Unmanaged' -or $_.Id -eq 'Autopilot.NotAssigned' } | Select-Object -First 1
    if ($unmanaged -and $errors.Count -eq 0) {
        $text = Get-FindingText -Finding $unmanaged -Language $Language
        $headlineKey = 'VerdictUnmanaged'
        if ($unmanaged.Id -eq 'Autopilot.NotAssigned') { $headlineKey = 'VerdictNotAssigned' }
        return New-VerdictObject -Tone 'neutral' -FindingId $unmanaged.Id -Headline (Get-UiText $headlineKey $Language) -Message $text.Message -Steps $text.Steps
    }

    $failedGroup = $groups | Where-Object { $_.State -eq 'failed' } | Select-Object -First 1
    if ($stage -eq 'failed' -and $failedGroup) {
        return Get-FailedSetupVerdict -Group $failedGroup -ErrorFindings $errors -Report $Report -Language $Language
    }

    if ($errors.Count -gt 0) {
        $top = $errors[0]
        $text = Get-FindingText -Finding $top -Language $Language
        return New-VerdictObject -Tone 'error' -FindingId $top.Id -Headline (Get-UiText 'VerdictRed' $Language) -Message $text.Message -Steps $text.Steps
    }

    # Pre-provisioning or self-deploying, not joined, and the setup page has not reported anything yet: not a green result.
    $joinState = Get-ReportPart $Report 'JoinState'
    $notJoined = ((Get-DeviceValue $joinState 'AzureAdJoined') -eq 'NO' -and (Get-DeviceValue $joinState 'DomainJoined') -eq 'NO')
    if ($notJoined -and $stage -eq 'notstarted' -and $scenario.Key -ne 'UserDriven' -and -not (Get-IntuneEnrollment (Get-ReportPart $Report 'MdmEnrollment'))) {
        return New-VerdictObject -Tone 'neutral' -FindingId '' -Headline (Get-UiText 'VerdictStarting' $Language) -Message (Get-UiText 'VerdictStartingText' $Language) -Steps ([string[]]@(Get-UiText 'VerdictStartingStep' $Language))
    }

    $waiting = $list | Where-Object { $_.Id -eq 'Mdm.WaitingForSignIn' } | Select-Object -First 1
    if ($waiting) {
        $text = Get-FindingText -Finding $waiting -Language $Language
        $message = $text.Message
        if ($profileText) { $message = $message + ' ' + $profileText }
        return New-VerdictObject -Tone 'neutral' -FindingId $waiting.Id -Headline (Get-UiText 'VerdictWaiting' $Language) -Message $message -Steps $text.Steps
    }

    if ($stage -eq 'running') {
        $target = $groups | Where-Object { $_.State -eq 'running' } | Select-Object -First 1
        if (-not $target) { $target = $groups | Where-Object { $_.State -eq 'pending' -or $_.State -eq 'blocked' } | Select-Object -First 1 }
        $at = Get-UiText 'SetupProgress' $Language
        if ($target) {
            $at = [string]$target.Name
            $current = @($target.Steps) | Where-Object { $_.State -eq 'running' } | Select-Object -First 1
            if (-not $current) { $current = @($target.Steps) | Where-Object { $_.State -eq 'pending' } | Select-Object -First 1 }
            if ($current) { $at = (Get-UiText 'VerdictAt' $Language) -f $target.Name, $current.Name }
        }
        $message = Get-UiText 'VerdictRunningText' $Language
        if ($profileText) { $message = $message + ' ' + $profileText }
        $message = $message + ' ' + $at + '.'
        if ($warnings.Count -gt 0) { $message = $message + ' ' + ((Get-UiText 'VerdictWarningsNote' $Language) -f $warnings.Count) }
        $steps = [string[]]@((Get-UiText 'VerdictRunningStep1' $Language), (Get-UiText 'VerdictRunningStep2' $Language))
        return New-VerdictObject -Tone 'active' -FindingId '' -Headline (Get-UiText 'VerdictSetupRunning' $Language) -Message $message -Steps $steps
    }

    if ($warnings.Count -gt 0) {
        $top = $warnings[0]
        $text = Get-FindingText -Finding $top -Language $Language
        return New-VerdictObject -Tone 'warning' -FindingId $top.Id -Headline (Get-UiText 'VerdictYellow' $Language) -Message $text.Message -Steps $text.Steps
    }

    if ($stage -eq 'devicecomplete' -and -not (Test-RecentProvisioning -Report $Report)) {
        # Set up long ago: the account phase is not still to come, it was never shown or its status is gone.
        $message = (Get-UiText 'VerdictGreenText' $Language) + ' ' + (Get-UiText 'VerdictNoAccountPhase' $Language)
        return New-VerdictObject -Tone 'ok' -FindingId '' -Headline (Get-UiText 'VerdictGreen' $Language) -Message $message
    }
    if ($stage -eq 'devicecomplete') {
        return New-VerdictObject -Tone 'ok' -FindingId '' -Headline (Get-UiText 'VerdictDeviceComplete' $Language) -Message (Get-UiText 'VerdictDeviceCompleteText' $Language)
    }
    $headlineKey = 'VerdictGreen'
    if ($stage -eq 'complete') { $headlineKey = 'VerdictSetupComplete' }
    return New-VerdictObject -Tone 'ok' -FindingId '' -Headline (Get-UiText $headlineKey $Language) -Message (Get-UiText 'VerdictGreenText' $Language)
}

# Lines of the setup progress for the ticket, the console and the HTML summary. Level 1 lines are steps.
function Get-ProgressEntries {
    param($Progress, [string]$Language = $script:Lang)
    $entries = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Progress) { return $entries.ToArray() }
    foreach ($group in @($Progress.Groups)) {
        if ($null -eq $group) { continue }
        $entries.Add([pscustomobject]@{ Level = 0; Text = ('{0}: {1}' -f $group.Name, (Get-StateWord $group.State $Language)) })
        if ($group.State -ne 'running' -and $group.State -ne 'failed') { continue }
        foreach ($step in @($group.Steps)) {
            $text = '{0}: {1}' -f $step.Name, (Get-StateWord $step.State $Language)
            if ($step.Detail) { $text = '{0} ({1})' -f $text, $step.Detail }
            $entries.Add([pscustomobject]@{ Level = 1; Text = $text })
        }
    }
    return $entries.ToArray()
}

function Get-DeviceValue {
    param($Device, [string]$Name, [string]$Default = '')
    if ($null -ne $Device -and $Device.Contains($Name) -and $null -ne $Device[$Name]) { return [string]$Device[$Name] }
    return $Default
}

function Get-TicketText {
    param($Report, $Findings, $Progress, [string]$ReportPath, [string]$Language = $script:Lang)
    $device = $Report['Device']
    $deployment = $Report['Deployment']
    $verdict = Get-Verdict -Findings $Findings -Progress $Progress -Report $Report -Language $Language
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add([string]$Report['Tool'])
    if ($Report['UpdateCheck']) { $lines.Add([string]$Report['UpdateCheck']) }
    $lines.Add(('{0}: {1}' -f (Get-UiText 'TicketTime' $Language), (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
    $lines.Add(('{0}: {1}' -f (Get-UiText 'TicketComputer' $Language), (Get-DeviceValue $device 'ComputerName' $env:COMPUTERNAME)))
    $lines.Add(('{0}: {1}' -f (Get-UiText 'SerialNumber' $Language), (Get-DeviceValue $device 'SerialNumber')))
    $lines.Add(('{0}: {1}' -f (Get-UiText 'TicketModel' $Language), (Get-DeviceValue $device 'Model')))
    $lines.Add(('{0}: {1}' -f (Get-UiText 'TicketOsBuild' $Language), (Get-DeviceValue $device 'OSBuild')))
    foreach ($name in 'Autopilot profile', 'Mode', 'Join type', 'Tenant', 'ESP') {
        $value = Get-DeploymentValue $deployment $name
        if ($value) { $lines.Add(('{0}: {1}' -f $name, $value)) }
    }
    $scenario = Get-DeploymentScenario -Autopilot (Get-ReportPart $Report 'AutopilotProfile') -Language $Language
    $tpmLine = Get-DeviceValue (Get-ReportPart $Report 'TpmAttestation') 'TPM'
    if ($tpmLine -and ($scenario.UsesAttestation -or $null -ne (Get-TpmFailedStep -Progress $Progress))) { $lines.Add(('TPM: {0}' -f $tpmLine)) }
    $lines.Add('')
    $lines.Add($verdict.Headline)
    $lines.Add($verdict.Message)
    $lines.Add('')
    $lines.Add(('{0}:' -f (Get-UiText 'SetupProgress' $Language)))
    foreach ($entry in @(Get-ProgressEntries -Progress $Progress -Language $Language)) {
        $lines.Add(('{0}{1}' -f ('  ' * ($entry.Level + 1)), $entry.Text))
    }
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
    param($Findings, $Verdict, $Progress, [string]$Language = $script:Lang)
    if ($WorkerState) { return }
    $color = switch ($Verdict.Tone) {
        'error' { 'Red' }
        'warning' { 'Yellow' }
        'neutral' { 'Gray' }
        'active' { 'Cyan' }
        default { 'Green' }
    }
    Write-Host ''
    Write-Host (Get-UiText 'ConsoleFindings' $Language)
    Write-Host ('  {0}' -f $Verdict.Headline) -ForegroundColor $color
    Write-Host ('  {0}' -f $Verdict.Message)
    Write-Host ('  {0}:' -f (Get-UiText 'SetupProgress' $Language))
    foreach ($entry in @(Get-ProgressEntries -Progress $Progress -Language $Language)) {
        Write-Host ('{0}{1}' -f ('    ' * ($entry.Level + 1)), $entry.Text)
    }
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
    param($Verdict, $Progress, [string]$Language = $script:Lang)
    $class = switch ($Verdict.Tone) {
        'error' { 'bad' }
        'warning' { 'warn' }
        'neutral' { 'neutral' }
        'active' { 'active' }
        default { 'ok' }
    }
    $html = "<div class='verdict $class'>"
    $html += '<h2>{0}</h2>' -f [System.Net.WebUtility]::HtmlEncode([string]$Verdict.Headline)
    $html += '<p>{0}</p>' -f [System.Net.WebUtility]::HtmlEncode([string]$Verdict.Message)
    $html += '<p><b>{0}</b>' -f [System.Net.WebUtility]::HtmlEncode((Get-UiText 'SetupProgress' $Language))
    foreach ($entry in @(Get-ProgressEntries -Progress $Progress -Language $Language)) {
        $html += '<br>{0}{1}' -f ('&nbsp;' * (4 * $entry.Level)), [System.Net.WebUtility]::HtmlEncode([string]$entry.Text)
    }
    $html += '</p>'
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
        $info['InstallDate'] = $os.InstallDate.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        $info['LastBoot'] = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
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

# A value of the TPM table without the padding characters the firmware leaves in it.
function Get-TpmValue {
    param($Tpm, [string]$Name)
    return ((Get-DeviceValue $Tpm $Name) -replace '\x00', '').Trim()
}

# One line about the TPM: maker and model, firmware and version. Empty when the TPM table has none of it.
function Get-TpmLine {
    param($Tpm)
    $maker = Get-TpmValue $Tpm 'tpmtool.TPM Manufacturer Full Name'
    if (-not $maker) { $maker = Get-TpmValue $Tpm 'Manufacturer' }
    $model = Get-TpmValue $Tpm 'tpmtool.TPM Vendor Id'
    $firmware = Get-TpmValue $Tpm 'ManufacturerVersion'
    if (-not $firmware) { $firmware = Get-TpmValue $Tpm 'tpmtool.TPM Manufacturer Version' }
    $version = Get-TpmValue $Tpm 'tpmtool.TPM Version'
    $spec = Get-TpmValue $Tpm 'tpmtool.TPM Spec Version'
    $specParts = (Get-TpmValue $Tpm 'SpecVersion').Split(',')
    if (-not $version) { $version = $specParts[0].Trim() }
    if (-not $spec -and $specParts.Count -gt 2) { $spec = $specParts[2].Trim() }
    $parts = New-Object System.Collections.Generic.List[string]
    $name = ('{0} {1}' -f $maker, $model).Trim()
    if ($name) { $parts.Add($name) }
    if ($firmware) { $parts.Add(('firmware {0}' -f $firmware)) }
    if ($version) {
        $versionText = 'TPM {0}' -f $version
        if ($spec) { $versionText = '{0} (spec {1})' -f $versionText, $spec }
        $parts.Add($versionText)
    }
    return ($parts -join ', ')
}

# The step "Securing your hardware" (TPM attestation) of the Enrollment Status Page when it has failed, or $null.
function Get-TpmFailedStep {
    param($Progress)
    foreach ($group in @($Progress.Groups)) {
        foreach ($step in @($group.Steps)) {
            if ($null -ne $step -and ([string]$step.Key) -like '*.TpmAttestationSubcategory' -and $step.State -eq 'failed') { return $step }
        }
    }
    return $null
}

# The numbers of an event: its data fields, or else the numbers in its message.
function Get-EventNumber {
    param($Entry)
    $numbers = New-Object System.Collections.Generic.List[double]
    foreach ($property in @($Entry.Properties)) {
        $number = 0.0
        if ([double]::TryParse([string]$property.Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$number)) { $numbers.Add($number) }
    }
    if ($numbers.Count -eq 0) {
        foreach ($match in [regex]::Matches([string]$Entry.Message, '\d+')) { $numbers.Add([double]$match.Value) }
    }
    return $numbers.ToArray()
}

# The start of the current attempt: the time of the technician flow when it is known, else the last start of Windows.
# [datetime]::MinValue when neither is known.
function Get-CurrentAttemptTime {
    param($Autopilot, $Device)
    $text = ''
    if ($null -ne $Autopilot -and $Autopilot.Contains('Derived.TechnicianFlow')) { $text = [string]$Autopilot['Derived.TechnicianFlow'] }
    if (-not $text) { $text = Get-DeviceValue $Device 'LastBoot' }
    $time = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($text, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$time)) { return [datetime]::MinValue }
    return $time
}

# The newest TPM attestation cycle in the Autopilot log: the newest event 177 (attempt n of m), the newest event 157
# (duration in microseconds) at or after it, and an event 169 (identity confirmed) within 5 seconds of that 157. Events 253
# and 191 only say that the AIK certificate was handled. $Current is the start of the current attempt: when the cycle is
# older than that, or there is none, the setup page shows a failure saved from an earlier attempt.
function Get-AttestationHistory {
    param([datetime]$Since, [datetime]$Current = [datetime]::MinValue)
    $entries = @()
    try { $entries = @(Get-WinEvent -FilterHashtable @{ LogName = $script:AttestationLog; Id = 157, 169, 177, 191, 253; StartTime = $Since } -MaxEvents 300 -ErrorAction Stop) } catch { }
    $start = $entries | Where-Object { $_.Id -eq 177 } | Select-Object -First 1
    $took = $null
    $confirm = $null
    if ($start) { $took = $entries | Where-Object { $_.Id -eq 157 -and $_.TimeCreated -ge $start.TimeCreated } | Select-Object -First 1 }
    if ($took) { $confirm = $entries | Where-Object { $_.Id -eq 169 -and [math]::Abs(($_.TimeCreated - $took.TimeCreated).TotalSeconds) -le 5 } | Select-Object -First 1 }
    $attempt = 0
    $attemptMax = 0
    $seconds = 0
    $parts = New-Object System.Collections.Generic.List[string]
    if ($start) {
        $numbers = @(Get-EventNumber $start)
        if ($numbers.Count -ge 2) {
            $attempt = [int]$numbers[0]
            $attemptMax = [int]$numbers[1]
            $parts.Add(((Get-UiText 'AttestationAttempt') -f $attempt, $attemptMax, (Get-EventTimeText $start)))
        }
        else { $parts.Add(((Get-UiText 'AttestationEventText') -f (Get-ShortText ([string]$start.Message) 120), (Get-EventTimeText $start))) }
    }
    if ($took) {
        $numbers = @(Get-EventNumber $took)
        if ($numbers.Count -ge 1) {
            $seconds = [int][math]::Round($numbers[0] / 1000000)
            $parts.Add(((Get-UiText 'AttestationTook') -f $seconds, (Get-EventTimeText $took)))
        }
        else { $parts.Add(((Get-UiText 'AttestationEventText') -f (Get-ShortText ([string]$took.Message) 120), (Get-EventTimeText $took))) }
    }
    if ($confirm) { $parts.Add(((Get-UiText 'AttestationConfirmed') -f (Get-EventTimeText $confirm))) }
    $newest = [datetime]::MinValue
    foreach ($entry in @($start, $took, $confirm)) {
        if ($null -ne $entry -and $entry.TimeCreated -gt $newest) { $newest = $entry.TimeCreated }
    }
    $currentKnown = ($Current -gt [datetime]::MinValue)
    $currentText = ''
    if ($currentKnown) { $currentText = $Current.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) }
    $older = ($currentKnown -and $parts.Count -gt 0 -and $newest -lt $Current)
    if ($parts.Count -eq 0) {
        if ($currentKnown) { $last = (Get-UiText 'AttestationNoneSince') -f $currentText }
        else { $last = Get-UiText 'AttestationNoneAtAll' }
    }
    else {
        $last = ($parts -join '. ') + '.'
        if ($older) { $last = $last + ' ' + ((Get-UiText 'AttestationOlder') -f $currentText) }
    }
    $aik = ''
    $aikEntry = $entries | Where-Object { $_.Id -eq 253 -or $_.Id -eq 191 } | Select-Object -First 1
    if ($aikEntry) { $aik = (Get-UiText 'AttestationAikSeen') -f (Get-EventTimeText $aikEntry) }
    $tookTime = ''
    if ($took) { $tookTime = $took.TimeCreated.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) }
    return [pscustomobject]@{
        Last            = $last
        Aik             = $aik
        OlderThanCurrent = $older
        NothingNew      = ($older -or ($parts.Count -eq 0 -and $currentKnown))
        Succeeded       = ($null -ne $took -and $null -ne $confirm -and $attempt -gt 0 -and $seconds -gt 0)
        Seconds         = $seconds
        Attempt         = $attempt
        AttemptMax      = $attemptMax
        TookTime        = $tookTime
        CurrentText     = $currentText
    }
}

# The newest five errors and warnings about the TPM, attestation, AIK or EK in the Autopilot and management service logs,
# as lines of time, event id, text and resolved error code. The management service writes event 1005 with HRESULT
# 0x8007029c from tpmoperations.cpp whenever Windows loads its device key; that one is harmless and left out before the
# newest five are taken.
function Get-AttestationErrors {
    param([datetime]$Since)
    $found = New-Object System.Collections.Generic.List[object]
    foreach ($log in $script:AttestationLog, $script:ManagementLog) {
        try {
            foreach ($entry in @(Get-WinEvent -FilterHashtable @{ LogName = $log; Level = 1, 2, 3; StartTime = $Since } -MaxEvents 1000 -ErrorAction Stop)) {
                $text = Get-EventText $entry
                if ($text -notmatch '(?i)\bTPM|attestation|\bAIK\b|\bEK\b') { continue }
                if ($entry.Id -eq 1005 -and $text -match '0x8007029c' -and $text -match 'tpmoperations\.cpp') { continue }
                $found.Add($entry)
            }
        }
        catch { }
    }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($entry in @($found | Sort-Object TimeCreated -Descending | Select-Object -First 5)) {
        $text = Get-EventText $entry
        $shown = [string]$entry.Message
        if (-not $shown.Trim()) { $shown = $text }
        $line = '{0}, event {1}: {2}' -f (Get-EventTimeText $entry), $entry.Id, (Get-ShortText $shown 200)
        if ($text -match '0x[0-9a-fA-F]{8}') { $line = '{0} Error code: {1}' -f $line, (Resolve-ErrorCode $matches[0]) }
        $lines.Add($line)
    }
    return $lines.ToArray()
}

# Runs certreq.exe -enrollaik -config "", the enrollment that Windows itself performs for TPM attestation, once and for
# at most $script:AttestationTestSeconds seconds. Never throws. Returns State (Passed, Failed, Timeout or NotRun), Text
# (for the table), Detail (the error code or a line of text) and the last lines of output.
function Invoke-AttestationTest {
    $limit = [int]$script:AttestationTestSeconds
    $result = [pscustomobject]@{ State = 'NotRun'; Text = ''; Detail = ''; Output = @() }
    $process = $null
    $outTask = $null
    $errTask = $null
    try {
        # A 32-bit process on 64-bit Windows would be redirected to the 32-bit certreq.exe.
        $directory = [Environment]::SystemDirectory
        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $directory = Join-Path $env:windir 'Sysnative' }
        $path = Join-Path $directory 'certreq.exe'
        if (-not (Test-Path -LiteralPath $path)) {
            $result.Text = (Get-UiText 'AttestationTestMissing') -f $path
            return $result
        }
        $startInfo = New-Object System.Diagnostics.ProcessStartInfo
        $startInfo.FileName = $path
        $startInfo.WorkingDirectory = $directory
        $startInfo.Arguments = '-enrollaik -config ""'
        $startInfo.UseShellExecute = $false
        $startInfo.RedirectStandardInput = $true
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $startInfo.CreateNoWindow = $true
        try {
            $oem = [System.Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
            $startInfo.StandardOutputEncoding = $oem
            $startInfo.StandardErrorEncoding = $oem
        }
        catch { }
        $process = [System.Diagnostics.Process]::Start($startInfo)
        # certreq must never wait for a key press.
        $process.StandardInput.Close()
        $outTask = $process.StandardOutput.ReadToEndAsync()
        $errTask = $process.StandardError.ReadToEndAsync()
        if ($process.WaitForExit($limit * 1000)) {
            $text = ''
            if ($outTask.Wait(5000)) { $text = [string]$outTask.Result }
            if ($errTask.Wait(5000)) { $text = $text + "`n" + [string]$errTask.Result }
            $lines = @($text -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $result.Output = @($lines | Select-Object -Last 6 | ForEach-Object { Get-ShortText $_ 200 })
            $exitCode = $process.ExitCode
            if ($exitCode -eq 0) {
                $result.State = 'Passed'
                $result.Text = 'Passed'
            }
            else {
                $codeLine = [string]($lines | Where-Object { $_ -match '0x[0-9a-fA-F]{8}' } | Select-Object -First 1)
                if ($codeLine -match '0x[0-9a-fA-F]{8}') { $code = Resolve-ErrorCode $matches[0] }
                else { $code = Resolve-ErrorCode $exitCode }
                $line = $codeLine
                if (-not $line -and $lines.Count -gt 0) { $line = $lines[$lines.Count - 1] }
                $line = Get-ShortText $line 200
                $result.State = 'Failed'
                $result.Detail = $code
                if (-not $result.Detail) { $result.Detail = $line }
                $result.Text = 'Failed: ' + ((@($code, $line) | Where-Object { $_ }) -join '. ')
            }
        }
        else {
            try { $process.Kill() } catch { }
            [void]$process.WaitForExit(5000)
            $result.State = 'Timeout'
            $result.Text = (Get-UiText 'AttestationTestTimeout') -f $limit
        }
    }
    catch {
        $result.State = 'NotRun'
        $result.Text = Get-ShortText $_.Exception.Message 200
    }
    finally {
        if ($null -ne $outTask -and $outTask.IsCompleted) { try { $outTask.Dispose(); $process.StandardOutput.Dispose() } catch { } }
        if ($null -ne $errTask -and $errTask.IsCompleted) { try { $errTask.Dispose(); $process.StandardError.Dispose() } catch { } }
        if ($null -ne $process) { try { $process.Dispose() } catch { } }
    }
    return $result
}

# The table "TPM attestation": the TPM, whether this deployment needs attestation, what the logs say about the last
# attestation cycle and its errors, and, only when the step "Securing your hardware" failed, a known problem with the TPM
# model and the attestation test ($TestNote says why it did not run, $Test is its result when it ran).
function Get-TpmAttestation {
    param($Tpm, $Scenario, $History, [datetime]$Since, [bool]$StepFailed, [string]$TestNote = '', $Test = $null)
    $rows = [ordered]@{}
    $line = Get-TpmLine -Tpm $Tpm
    if ($line) { $rows['TPM'] = $line }
    if ($null -ne $Tpm -and $Tpm.Contains('EKManufacturerCerts')) {
        $inTpm = [int](Get-DeviceValue $Tpm 'EKManufacturerCerts' '0')
        $extra = [int](Get-DeviceValue $Tpm 'EKAdditionalCerts' '0')
        if ($inTpm + $extra -gt 0) { $rows['EK certificate'] = (Get-UiText 'AttestationEk') -f $inTpm, $extra }
        else { $rows['EK certificate'] = Get-UiText 'AttestationEkMissing' }
    }
    foreach ($pair in @(@('Ready for attestation', 'tpmtool.Ready For Attestation'), @('Capable of attestation', 'tpmtool.Is Capable For Attestation'))) {
        $value = Get-TpmValue $Tpm $pair[1]
        if ($value) { $rows[$pair[0]] = $value }
    }
    if ($Scenario.UsesAttestation) { $rows['Needed by this deployment'] = (Get-UiText 'AttestationNeededYes') -f $Scenario.Text }
    else { $rows['Needed by this deployment'] = Get-UiText 'AttestationNeededNo' }
    $rows['Last attestation'] = $History.Last
    if ($History.Aik) { $rows['AIK events'] = $History.Aik }
    $index = 1
    foreach ($errorLine in @(Get-AttestationErrors -Since $Since)) {
        $rows[('Attestation error {0}' -f $index)] = $errorLine
        $index++
    }
    if ($StepFailed) {
        $makerId = Get-TpmValue $Tpm 'Manufacturer'
        if (-not $makerId) { $makerId = Get-TpmValue $Tpm 'tpmtool.TPM Manufacturer ID' }
        foreach ($prefix in $script:TpmKnownIssueVendors) {
            if ($makerId.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { $rows['Known issue'] = Get-UiText 'TpmKnownIssue' }
        }
        if ($null -ne $Test) {
            if ($Test.State -eq 'NotRun') { $rows['Attestation test'] = (Get-UiText 'AttestationTestNotRun') -f $Test.Text }
            else { $rows['Attestation test'] = (Get-UiText 'AttestationTestRan') -f $Test.Text, [Environment]::UserName }
            if (@($Test.Output).Count -gt 0) { $rows['Attestation test output'] = (@($Test.Output) -join "`r`n") }
        }
        elseif ($TestNote) { $rows['Attestation test'] = $TestNote }
    }
    return $rows
}

# Tpm.AttestationFailed: the step "Securing your hardware" failed on a device that is not enrolled. The sentence and the
# steps are built here because they depend on the deployment and on the logs: the values are the TPM line, the deployment
# mode, the test sentence, the known-issue flag, the message and five steps (an empty step is left out).
function Add-AttestationFinding {
    param($Attestation, $Scenario, $History, $Test, [bool]$TimedOut)
    $tpmLine = Get-DeviceValue $Attestation 'TPM'
    $known = [bool]$Attestation.Contains('Known issue')
    $testSentence = ''
    if ($null -ne $Test) {
        if ($Test.State -eq 'Passed') { $testSentence = Get-UiText 'AttestationTestSentencePassed' }
        elseif ($Test.State -eq 'Failed') { $testSentence = (Get-UiText 'AttestationTestSentenceFailed') -f $Test.Detail }
        elseif ($Test.State -eq 'Timeout') { $testSentence = (Get-UiText 'AttestationTestSentenceTimeout') -f [int]$script:AttestationTestSeconds }
    }
    if ($TimedOut) { $sentences = @(Get-UiText 'AttestationFailedTimeout') }
    else { $sentences = @(Get-UiText 'AttestationFailedText') }
    if ($History.Succeeded) { $sentences += (Get-UiText 'AttestationSlow') -f $History.Attempt, $History.AttemptMax, $History.Seconds, $History.TookTime }
    if ($History.NothingNew) { $sentences += (Get-UiText 'AttestationNothingNew') -f $History.CurrentText }
    if ($tpmLine) { $sentences += (Get-UiText 'AttestationFailedTpm') -f $tpmLine }
    if ($testSentence) { $sentences += $testSentence }
    if ($known) { $sentences += Get-UiText 'TpmKnownIssue' }
    if ($Scenario.Key -eq 'SelfDeploying') {
        $steps = @((Get-UiText 'AttestationStepReset'), (Get-UiText 'AttestationStepSelf2'), (Get-UiText 'AttestationStepSend'))
    }
    else {
        $steps = @((Get-UiText 'AttestationStepReset'), (Get-UiText 'AttestationStepPre2'), (Get-UiText 'AttestationStepPre3'), (Get-UiText 'AttestationStepSend'))
    }
    if ($known) { $steps += Get-UiText 'AttestationStepKnown' }
    while ($steps.Count -lt 5) { $steps += '' }
    Add-Finding -Id 'Tpm.AttestationFailed' -Severity Error -Area 'TPM' -Values (@($tpmLine, $Scenario.Text, $testSentence, $known, ($sentences -join ' ')) + $steps)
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

# A stored value counts when it is not empty text, "null" or the zero GUID.
function Test-ProfileText {
    param([string]$Text)
    $value = $Text.Trim()
    return [bool]($value -and $value -ne 'null' -and $value -notmatch '^\{?0{8}-(?:0{4}-){3}0{12}\}?$')
}

# True when the Autopilot profile data names a tenant. Leftover values from an earlier registration do not count:
# ProfileAvailable 0 means no profile; with the content of the policy cache only its tenant values are used,
# else the registry values.
function Test-AutopilotAssigned {
    param($Autopilot)
    if ($null -eq $Autopilot) { return $false }
    if ($Autopilot.Contains('Cache.ProfileAvailable') -and ([string]$Autopilot['Cache.ProfileAvailable']).Trim() -eq '0') { return $false }
    $prefix = ''
    foreach ($key in @($Autopilot.Keys)) {
        if (([string]$key).StartsWith('Cache.') -and [string]$key -ne 'Cache.Error' -and [string]$key -ne 'Cache.ProfileAvailable') {
            $prefix = 'Cache.'
            break
        }
    }
    foreach ($name in 'CloudAssignedTenantId', 'CloudAssignedTenantDomain') {
        $key = $prefix + $name
        if ($Autopilot.Contains($key) -and (Test-ProfileText ([string]$Autopilot[$key]))) { return $true }
    }
    return $false
}

# True when values of an earlier registration are still stored (profile name, tenant, device IDs, name template).
function Test-AutopilotLeftovers {
    param($Autopilot)
    if ($null -eq $Autopilot) { return $false }
    foreach ($name in 'DeploymentProfileName', 'CloudAssignedTenantId', 'CloudAssignedTenantDomain', 'ZtdRegistrationId', 'AadDeviceId', 'CloudAssignedDeviceName') {
        foreach ($key in $name, ('Cache.' + $name)) {
            if ($Autopilot.Contains($key) -and (Test-ProfileText ([string]$Autopilot[$key]))) { return $true }
        }
    }
    return $false
}

# The text of an event: the rendered message and the data fields, so a missing message text does not hide it.
function Get-EventText {
    param($Entry)
    $values = @($Entry.Properties | ForEach-Object { [string]$_.Value })
    return ('{0} {1}' -f $Entry.Message, ($values -join ' '))
}

function Get-EventTimeText {
    param($Entry)
    return $Entry.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
}

# The time of the newest sign that the technician flow (pre-provisioning) was started on this device, or an empty string.
# Shell-Core event 62404 (CXID AutopilotWhiteGloveLanding) and event 62407 (name CommercialOOBE_WhiteGlove_TechnicianFlow_Started)
# count when they are newer than the last start of Windows, or newer than 24 hours when that time is not known.
function Get-TechnicianFlowTime {
    param([datetime]$Since, [string]$LastBoot)
    $boot = [datetime]::MinValue
    $limit = (Get-Date).AddHours(-24)
    if ([datetime]::TryParse($LastBoot, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$boot)) { $limit = $boot }
    try {
        $filter = @{ LogName = 'Microsoft-Windows-Shell-Core/Operational'; Id = 62404, 62407; StartTime = $Since }
        foreach ($entry in @(Get-WinEvent -FilterHashtable $filter -MaxEvents 300 -ErrorAction Stop)) {
            if ($entry.TimeCreated -le $limit) { break }
            $text = Get-EventText $entry
            if (($entry.Id -eq 62407 -and $text -match 'WhiteGlove_TechnicianFlow_Started') -or ($entry.Id -eq 62404 -and $text -match 'AutopilotWhiteGloveLanding')) {
                return (Get-EventTimeText $entry)
            }
        }
    }
    catch { }
    return ''
}

# Records in the profile the evidence of the technician flow (pre-provisioning): the time of the newest Shell-Core event
# (Derived.TechnicianFlow) and where the evidence came from (Derived.TechnicianFlowSource: 'Event <time>', or 'Policy cache'
# for an AutopilotMode that is not 0 on a profile that is not self-deploying). The Esp step adds 'Setup step'.
function Add-TechnicianEvidence {
    param($Autopilot, [datetime]$Since, [string]$LastBoot)
    $time = Get-TechnicianFlowTime -Since $Since -LastBoot $LastBoot
    if ($time) {
        $Autopilot['Derived.TechnicianFlow'] = $time
        $Autopilot['Derived.TechnicianFlowSource'] = 'Event ' + $time
        return
    }
    $selfDeploying = ($Autopilot.Contains('Derived.SelfDeploying') -and [bool]$Autopilot['Derived.SelfDeploying'])
    $mode = 0
    if (-not $selfDeploying -and [int]::TryParse((Get-ProfileValue $Autopilot 'AutopilotMode'), [ref]$mode) -and $mode -ne 0) {
        $Autopilot['Derived.TechnicianFlowSource'] = 'Policy cache'
    }
}

# The deployment mode. The profile decides between user-driven and self-deploying (its OOBE flags). The technician flow
# (pre-provisioning) is recorded in Derived.TechnicianFlowSource by Add-TechnicianEvidence and the Esp step.
# Self-deploying and the technician flow use TPM attestation.
function Get-DeploymentScenario {
    param($Autopilot, [string]$Language = $script:Lang)
    $selfDeploying = $false
    $technician = $false
    if (Test-AutopilotAssigned $Autopilot) {
        $selfDeploying = ($Autopilot.Contains('Derived.SelfDeploying') -and [bool]$Autopilot['Derived.SelfDeploying'])
        $technician = (-not $selfDeploying -and [bool](Get-ProfileValue $Autopilot 'Derived.TechnicianFlowSource'))
    }
    $key = 'UserDriven'
    if ($selfDeploying) { $key = 'SelfDeploying' }
    elseif ($technician) { $key = 'PreProvisioning' }
    return [pscustomobject]@{
        Key             = $key
        Text            = Get-UiText ('Scenario' + $key) $Language
        UsesAttestation = ($selfDeploying -or $technician)
    }
}

function Get-AutopilotProfile {
    $values = Get-RegistryValues 'HKLM:\SOFTWARE\Microsoft\Provisioning\Diagnostics\AutoPilot'
    $info = [ordered]@{}
    foreach ($key in $values.Keys) { $info[$key] = Get-ShortText ([string]$values[$key]) 200 }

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
    $available = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Provisioning\AutopilotPolicyCache' 'ProfileAvailable'
    if ($null -ne $available) { $info['Cache.ProfileAvailable'] = [string]$available }

    # The OOBE flags come from the diagnostics key, or else from the copy in the policy cache.
    $oobeText = ''
    if ($values.Contains('CloudAssignedOobeConfig')) { $oobeText = [string]$values['CloudAssignedOobeConfig'] }
    elseif ($info.Contains('Cache.CloudAssignedOobeConfig')) { $oobeText = [string]$info['Cache.CloudAssignedOobeConfig'] }
    $oobe = 0
    if ($oobeText -and [int]::TryParse($oobeText.Trim(), [ref]$oobe)) {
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

    if ($values.Contains('IsAutoPilotDisabled') -and [int]$values['IsAutoPilotDisabled'] -eq 1) {
        Add-Finding -Id 'Autopilot.Disabled' -Severity Warning -Area 'Autopilot'
    }
    return $info
}

$script:SetupGroups = @(
    @{
        Key = 'DevicePreparation'; Name = 'Device preparation'
        Steps = @(
            @{ Key = 'TpmAttestationSubcategory'; Name = 'Securing your hardware' }
            @{ Key = 'AadjSubcategory'; Name = "Joining your organization's network" }
            @{ Key = 'MdmEnrollmentSubcategory'; Name = 'Registering your device for mobile management' }
            @{ Key = 'EspProviderInstallationSubcategory'; Name = 'Preparing your device for mobile management' }
        )
    }
    @{
        Key = 'DeviceSetup'; Name = 'Device setup'
        Steps = @(
            @{ Key = 'SecurityPoliciesSubcategory'; Name = 'Security policies' }
            @{ Key = 'CertificatesSubcategory'; Name = 'Certificates' }
            @{ Key = 'NetworkConnectionsSubcategory'; Name = 'Network connections' }
            @{ Key = 'AppsSubcategory'; Name = 'Apps' }
        )
    }
    @{
        Key = 'AccountSetup'; Name = 'Account setup'
        Steps = @(
            @{ Key = 'WaitingForAadRegistrationSubcategory'; Name = "Joining your organization's network"; Optional = $true }
            @{ Key = 'SecurityPoliciesSubcategory'; Name = 'Security policies' }
            @{ Key = 'CertificatesSubcategory'; Name = 'Certificates' }
            @{ Key = 'NetworkConnectionsSubcategory'; Name = 'Network connections' }
            @{ Key = 'AppsSubcategory'; Name = 'Apps' }
        )
    }
)

# done, skipped, blocked, failed, pending, running or unknown, from the state strings of the Enrollment Status Page.
function ConvertTo-SetupState {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return 'pending' }
    $value = $Text.ToLowerInvariant()
    if ($value -eq 'notstarted') { return 'pending' }
    if ($value.StartsWith('succe')) { return 'done' }
    if ($value.StartsWith('failedfrom')) { return 'blocked' }
    if ($value.StartsWith('fail') -or $value.Contains('timeout') -or $value.Contains('timedout') -or $value.Contains('cancel')) { return 'failed' }
    if ($value -eq 'inprogress' -or $value -eq 'running' -or $value -eq 'started' -or $value.Contains('progress')) { return 'running' }
    if ($value -eq 'skipped' -or $value -eq 'notapplicable' -or $value -eq 'notrequired') { return 'skipped' }
    return 'unknown'
}

# The text in the last parentheses of a status text, without the words that carry no information.
function Get-SetupDetail {
    param([string]$Text)
    if ($Text -notmatch '\(([^()]*)\)[^()]*$') { return '' }
    $detail = $matches[1].Trim()
    if ($detail -eq 'Completed' -or $detail -eq 'Previous step failed') { return '' }
    return $detail
}

# Setup progress as the Enrollment Status Page shows it. $Values are the AutopilotSettings registry values, or $null.
# RawState keeps the state string as stored, so a value that is not recognised can be seen in the report.
function Get-SetupProgress {
    param($Values, [bool]$AccountSkipped = $false)
    $groups = New-Object System.Collections.Generic.List[object]
    foreach ($layout in $script:SetupGroups) {
        $valueName = $layout.Key + 'Category.Status'
        $state = 'unknown'
        $rawState = ''
        $statusText = ''
        $json = $null
        if ($null -ne $Values -and $Values.Contains($valueName)) {
            try {
                $json = [string]$Values[$valueName] | ConvertFrom-Json -ErrorAction Stop
                $rawState = [string]$json.categoryState
                $state = ConvertTo-SetupState $rawState
                $statusText = [string]$json.categoryStatusText
            }
            catch { $json = $null }
        }
        $steps = New-Object System.Collections.Generic.List[object]
        foreach ($stepLayout in $layout.Steps) {
            $property = $null
            if ($null -ne $json) { $property = $json.PSObject.Properties[$layout.Key + '.' + $stepLayout.Key] }
            if ($null -eq $property -and $stepLayout.Optional) { continue }
            $stepState = 'pending'
            $stepRaw = ''
            $stepText = ''
            $detail = ''
            if ($null -ne $property -and $null -ne $property.Value) {
                $stepRaw = [string]$property.Value.subcategoryState
                $stepState = ConvertTo-SetupState $stepRaw
                $stepText = [string]$property.Value.subcategoryStatusText
                $detail = Get-SetupDetail $stepText
                if ($stepText -like '*Working on it*') { $stepState = 'running' }
            }
            $steps.Add([pscustomobject]@{
                    Key      = $layout.Key + '.' + $stepLayout.Key
                    Name     = $stepLayout.Name
                    State    = $stepState
                    RawState = $stepRaw
                    Text     = $stepText
                    Detail   = $detail
                })
        }
        # The in-progress state string is not known for sure, so a group with finished and open steps is running.
        if ($state -eq 'pending' -or $state -eq 'running' -or $state -eq 'unknown') {
            $doneCount = @($steps | Where-Object { $_.State -eq 'done' }).Count
            $runningCount = @($steps | Where-Object { $_.State -eq 'running' }).Count
            $open = @($steps | Where-Object { $_.State -ne 'done' -and $_.State -ne 'skipped' })
            if ($runningCount -gt 0 -or ($doneCount -gt 0 -and $open.Count -gt 0)) {
                $state = 'running'
                if ($runningCount -eq 0) { $open[0].State = 'running' }
            }
        }
        $groups.Add([pscustomobject]@{
                Key        = $layout.Key
                Name       = $layout.Name
                State      = $state
                RawState   = $rawState
                StatusText = $statusText
                Reported   = ($null -ne $json)
                Steps      = $steps.ToArray()
            })
    }
    $dp = $groups[0]
    $ds = $groups[1]
    $acc = $groups[2]
    # The Enrollment Status Page profile can turn the account phase off; then it never gets a status of its own.
    if ($AccountSkipped -and ($acc.State -eq 'pending' -or $acc.State -eq 'unknown')) { $acc.State = 'skipped' }
    $dpDone = ($dp.State -eq 'done' -or $dp.State -eq 'skipped')
    $dsDone = ($ds.State -eq 'done' -or $ds.State -eq 'skipped')
    $asDone = ($acc.State -eq 'done' -or $acc.State -eq 'skipped')
    $anyDone = @($groups | Where-Object { $_.State -eq 'done' -or $_.State -eq 'skipped' }).Count -gt 0
    $anyRunning = @($groups | Where-Object { $_.State -eq 'running' }).Count -gt 0
    $stage = 'notstarted'
    if (@($groups | Where-Object { $_.State -eq 'failed' }).Count -gt 0) { $stage = 'failed' }
    elseif ($dpDone -and $dsDone -and $asDone) { $stage = 'complete' }
    elseif ($dpDone -and $dsDone -and $AccountSkipped) { $stage = 'complete' }
    elseif ($dpDone -and $dsDone -and $acc.State -ne 'running') { $stage = 'devicecomplete' }
    elseif ($anyRunning -or $anyDone) { $stage = 'running' }
    return [pscustomobject]@{ Stage = $stage; Groups = $groups.ToArray() }
}

function Add-FactRow {
    param($List, [string]$Name, [string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return }
    $List.Add([pscustomobject]@{ Name = $Name; Value = $Value.Trim() })
}

# A value of the Autopilot profile: the registry value, or else the copy in the policy cache.
function Get-ProfileValue {
    param($Source, [string]$Name)
    if ($null -eq $Source) { return '' }
    foreach ($key in $Name, ('Cache.' + $Name)) {
        if ($Source.Contains($key) -and -not [string]::IsNullOrWhiteSpace([string]$Source[$key])) { return [string]$Source[$key] }
    }
    return ''
}

# The Intune enrollment row, or $null.
function Get-IntuneEnrollment {
    param($Enrollments)
    return (@($Enrollments | Where-Object { $null -ne $_ -and $_.ProviderID -eq 'MS DM Server' }) | Select-Object -First 1)
}

# True when the Enrollment Status Page profile skips the account phase.
function Test-AccountSkipped {
    param($Enrollments)
    $intune = Get-IntuneEnrollment $Enrollments
    if (-not $intune -or -not $script:FirstSyncValues.ContainsKey([string]$intune.EnrollmentId)) { return $false }
    $skip = Get-FirstSyncNumber $script:FirstSyncValues[[string]$intune.EnrollmentId] 'SkipUserStatusPage'
    return ($null -ne $skip -and $skip -ne 0)
}

function Get-FirstSyncNumber {
    param($Values, [string]$Name)
    if ($null -eq $Values -or -not $Values.Contains($Name)) { return $null }
    try { $number = [int64]$Values[$Name] }
    catch { return $null }
    # A true value is stored as 0xFFFFFFFF, which reads as -1 or 4294967295.
    if ($number -eq 4294967295) { $number = -1 }
    return $number
}

# The ESP settings in plain words, from the FirstSync values of the Intune enrollment.
function Get-EspSettingsText {
    param($Values)
    $parts = New-Object System.Collections.Generic.List[string]
    $timeout = Get-FirstSyncNumber $Values 'SyncFailureTimeout'
    if ($null -ne $timeout -and $timeout -gt 0) { $parts.Add(('Timeout {0} min.' -f $timeout)) }
    $device = Get-FirstSyncNumber $Values 'SkipDeviceStatusPage'
    if ($null -ne $device) {
        $word = 'skipped'
        if ($device -eq 0) { $word = 'shown' }
        $parts.Add(('Device phase {0}.' -f $word))
    }
    $account = Get-FirstSyncNumber $Values 'SkipUserStatusPage'
    if ($null -ne $account) {
        $word = 'skipped'
        if ($account -eq 0) { $word = 'shown' }
        $parts.Add(('Account phase {0}.' -f $word))
    }
    $block = Get-FirstSyncNumber $Values 'BlockInStatusPage'
    if ($null -ne $block) {
        $word = 'yes'
        if ($block -eq 0) { $word = 'no' }
        $parts.Add(('Device use blocked until done: {0}.' -f $word))
    }
    return ($parts -join ' ')
}

# Name and value pairs about what the device is deployed with. Uses data collected by the other checks only.
function Get-DeploymentFacts {
    param($Report)
    $facts = New-Object System.Collections.Generic.List[object]
    $ap = $Report['AutopilotProfile']
    $join = $Report['JoinState']
    $device = $Report['Device']

    $entraId = ''
    if (Test-AutopilotAssigned $ap) {
        Add-FactRow $facts 'Autopilot profile' (Get-ProfileValue $ap 'DeploymentProfileName')

        $scenario = Get-DeploymentScenario -Autopilot $ap
        Add-FactRow $facts 'Mode' $scenario.Text
        if ($scenario.UsesAttestation) {
            Add-FactRow $facts 'TPM attestation' (Get-UiText 'FactsAttestationNeeded')
            Add-FactRow $facts 'TPM' (Get-DeviceValue (Get-ReportPart $Report 'TpmAttestation') 'TPM')
        }
        else { Add-FactRow $facts 'TPM attestation' (Get-UiText 'FactsAttestationNotNeeded') }

        $joinText = ''
        if ($null -ne $ap -and $ap.Contains('Derived.JoinType')) { $joinText = [string]$ap['Derived.JoinType'] }
        else {
            switch (Get-ProfileValue $ap 'CloudAssignedDomainJoinMethod') {
                '0' { $joinText = 'Entra join' }
                '1' { $joinText = 'Hybrid Entra join' }
            }
        }
        Add-FactRow $facts 'Join type' $joinText

        $tenant = Get-ProfileValue $ap 'CloudAssignedTenantDomain'
        $tenantId = Get-ProfileValue $ap 'CloudAssignedTenantId'
        if ($tenant -and $tenantId) { $tenant = '{0} ({1})' -f $tenant, $tenantId }
        elseif ($tenantId) { $tenant = $tenantId }
        Add-FactRow $facts 'Tenant' $tenant

        Add-FactRow $facts 'Device name template' (Get-ProfileValue $ap 'CloudAssignedDeviceName')
        Add-FactRow $facts 'Profile downloaded' (Get-ProfileValue $ap 'PolicyDownloadDate')
        Add-FactRow $facts 'Autopilot device ID' (Get-ProfileValue $ap 'ZtdRegistrationId')
        $entraId = Get-ProfileValue $ap 'AadDeviceId'
    }
    else {
        # Values that are still stored belong to an earlier registration and are not shown.
        $none = Get-UiText 'ProfileNone'
        $stamp = Get-ProfileValue $ap 'PolicyDownloadDate'
        if ($stamp) { $none = (Get-UiText 'ProfileChecked') -f $none, $stamp }
        Add-FactRow $facts 'Autopilot profile' $none
    }
    if (-not $entraId -and $null -ne $join -and $join['AzureAdJoined'] -eq 'YES') { $entraId = [string]$join['DeviceId'] }
    Add-FactRow $facts 'Entra device ID' $entraId

    $intune = Get-IntuneEnrollment $Report['MdmEnrollment']
    if ($intune) { Add-FactRow $facts 'Enrolled as' ([string]$intune.UPN) }
    if ($intune -and $script:FirstSyncValues.ContainsKey([string]$intune.EnrollmentId)) {
        $espText = Get-EspSettingsText $script:FirstSyncValues[[string]$intune.EnrollmentId]
        if ($espText) {
            Add-FactRow $facts 'ESP' $espText
            Add-FactRow $facts 'ESP profile name' 'Not stored on the device. See Intune: Devices > Enrollment > Enrollment Status Page.'
        }
    }

    $apps = Get-TrackedApps -Tracking $Report['EspTracking']
    if ($apps.Total -gt 0) {
        $appText = (Get-UiText 'FactsApps') -f $apps.Total, $apps.Done, $apps.Installing, $apps.Waiting, $apps.Failed
        $appNames = ($apps.Names | Select-Object -First 5) -join ', '
        if ($apps.Names.Count -gt 5) { $appNames = '{0} +{1} more' -f $appNames, ($apps.Names.Count - 5) }
        Add-FactRow $facts 'Apps tracked by ESP' ('{0}. {1}' -f $appText, $appNames)
    }

    $ime = $Report['Ime']
    if ($null -ne $ime -and $ime.Contains('Service')) {
        $imeText = [string]$ime['Service']
        if ($ime.Contains('Version') -and $ime['Version']) { $imeText = '{0}, version {1}' -f $imeText, $ime['Version'] }
        Add-FactRow $facts 'Intune Management Extension' $imeText
    }

    $osName = (Get-DeviceValue $device 'OS') -replace '^Microsoft ', ''
    $windows = (@($osName, (Get-DeviceValue $device 'DisplayVersion')) | Where-Object { $_ }) -join ' '
    $build = Get-DeviceValue $device 'OSBuild'
    if ($build) { $windows = ('{0} ({1})' -f $windows, $build).Trim() }
    Add-FactRow $facts 'Windows' $windows
    Add-FactRow $facts 'Model' ('{0} {1}' -f (Get-DeviceValue $device 'Manufacturer'), (Get-DeviceValue $device 'Model'))
    return $facts.ToArray()
}

# One row per Enrollment Status Page group and per step, from the result of Get-SetupProgress, and the findings for a failed group.
function Get-EspCategoryStatus {
    param($Progress, [bool]$Enrolled)
    $rows = @()
    foreach ($group in @($Progress.Groups)) {
        if ($null -eq $group -or -not $group.Reported) { continue }
        $rows += [pscustomobject]@{
            Category = $group.Name
            Step     = ''
            State    = Get-StateWord $group.State
            Text     = $group.StatusText
            RawState = $group.RawState
        }
        foreach ($step in @($group.Steps)) {
            $rows += [pscustomobject]@{
                Category = $group.Name
                Step     = $step.Name
                State    = Get-StateWord $step.State
                Text     = $step.Text
                RawState = $step.RawState
            }
        }
        if ($group.State -ne 'failed') { continue }
        $failedStep = @($group.Steps | Where-Object { $_.State -eq 'failed' }) | Select-Object -First 1
        $detail = [string]$group.Name
        if ($failedStep -and $failedStep.Text) { $detail = '{0}: {1}' -f $group.Name, $failedStep.Text }
        Add-Finding -Id 'Esp.CategoryFailed' -Severity Error -Area 'ESP' -Values @($detail)
        # The page keeps an old enrollment failure even when a later attempt enrolled the device.
        if ($Enrolled -and $failedStep -and ([string]$failedStep.Key) -like '*MdmEnrollment*') {
            Add-Finding -Id 'Esp.StaleFailure' -Severity Error -Area 'ESP' -Values @($failedStep.Text)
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
    param([bool]$NotJoined, [bool]$NotAssigned, $Autopilot, [bool]$InOobe)
    $rows = @()
    $base = 'HKLM:\SOFTWARE\Microsoft\Enrollments'
    $keys = @()
    if (Test-Path $base) { $keys = @(Get-ChildItem $base -ErrorAction SilentlyContinue) }
    foreach ($key in $keys) {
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
        $script:FirstSyncValues[$id] = $firstSync
        $lastSync = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\$id\Protected\ConnInfo" 'ServerLastSuccessTime'
        $lastSyncText = [string]$lastSync
        if ($lastSync) {
            try {
                $syncTime = [datetime]::ParseExact([string]$lastSync, 'yyyyMMddTHHmmssZ', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None)
                $lastSyncText = $syncTime.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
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
    if ($intune.Count -eq 0 -and $NotAssigned) {
        # A device in OOBE, or with Autopilot values left over, gets the Autopilot verdict; a plain PC is simply not managed.
        $leftovers = Test-AutopilotLeftovers $Autopilot
        $cacheStamp = ''
        if ($Autopilot.Contains('Cache.PolicyDownloadDate')) { $cacheStamp = [string]$Autopilot['Cache.PolicyDownloadDate'] }
        if ($InOobe -or $leftovers -or (Test-ProfileText $cacheStamp)) {
            $checked = ''
            $stamp = Get-ProfileValue $Autopilot 'PolicyDownloadDate'
            if ($stamp) { $checked = (Get-UiText 'NotAssignedChecked') -f $stamp }
            $older = ''
            if ($leftovers) { $older = Get-UiText 'NotAssignedLeftovers' }
            Add-Finding -Id 'Autopilot.NotAssigned' -Severity Info -Area 'Autopilot' -Values @($checked, $older)
        }
        else { Add-Finding -Id 'Mdm.Unmanaged' -Severity Info -Area 'MDM' }
    }
    elseif ($intune.Count -eq 0 -and -not $NotJoined) {
        # A device that is not joined yet is not reported here: the Esp step knows the setup stage and decides on Mdm.WaitingForSignIn.
        Add-Finding -Id 'Mdm.NotEnrolled' -Severity Error -Area 'MDM'
    }
    elseif ($intune.Count -gt 1) {
        Add-Finding -Id 'Mdm.MultipleEnrollments' -Severity Warning -Area 'MDM' -Values @($intune.Count)
    }
    return $rows
}

# IME keeps its logs open for writing, so they must be opened with shared access.
# With $TailBytes only the end of the file is read, as UTF-16 when the file has a BOM or many NUL bytes, else as UTF-8.
function Read-SharedText {
    param([string]$Path, [int]$TailBytes = 0)
    $share = [System.IO.FileShare]'ReadWrite, Delete'
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        if ($TailBytes -le 0) {
            $reader = New-Object System.IO.StreamReader($stream)
            return $reader.ReadToEnd()
        }
        $head = New-Object byte[] 2
        $headCount = $stream.Read($head, 0, 2)
        $offset = [long][math]::Max(0, $stream.Length - $TailBytes)
        if ($offset % 2 -eq 1) { $offset++ }
        [void]$stream.Seek($offset, [System.IO.SeekOrigin]::Begin)
        $buffer = New-Object byte[] ([int][math]::Max(0, $stream.Length - $offset))
        $total = 0
        while ($total -lt $buffer.Length) {
            $got = $stream.Read($buffer, $total, $buffer.Length - $total)
            if ($got -le 0) { break }
            $total += $got
        }
        $unicode = ($headCount -eq 2 -and $head[0] -eq 0xFF -and $head[1] -eq 0xFE)
        if (-not $unicode) {
            $sample = [math]::Min($total, 4000)
            $nul = 0
            for ($i = 0; $i -lt $sample; $i++) { if ($buffer[$i] -eq 0) { $nul++ } }
            $unicode = ($sample -gt 0 -and $nul -gt ($sample / 10))
        }
        if ($unicode) { return [System.Text.Encoding]::Unicode.GetString($buffer, 0, ($total - ($total % 2))) }
        return [System.Text.Encoding]::UTF8.GetString($buffer, 0, $total)
    }
    finally { $stream.Dispose() }
}

# The path as the 64-bit file system shows it when the script runs as a 32-bit process on 64-bit Windows.
function Get-NativePath {
    param([string]$Path)
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $system = Join-Path $env:windir 'System32'
        if ($Path.StartsWith($system + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            return ((Join-Path $env:windir 'Sysnative') + $Path.Substring($system.Length))
        }
    }
    return $Path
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

# The Enrollment Status Page phase (a group name) of a tracking path, or an empty string.
function Get-EspPhase {
    param([string]$Path)
    $key = ''
    if ($Path -match '^Device\\DevicePreparation(\\|$)') { $key = 'DevicePreparation' }
    elseif ($Path -match '^Device\\Setup(\\|$)') { $key = 'DeviceSetup' }
    elseif ($Path -match '^[^\\]+\\Setup(\\|$)') { $key = 'AccountSetup' }
    foreach ($layout in $script:SetupGroups) {
        if ($layout.Key -eq $key) { return [string]$layout.Name }
    }
    return ''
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
            Phase = Get-EspPhase $relative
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
            $url = [string]$product.GetValue('CurrentDownloadUrl', '')
            $isAgent = ($url -like '*IntuneWindowsAgent.msi*' -or $product.PSChildName -eq $script:ImeProductCode)
            $name = $display
            if ($isAgent) { $name = $script:ImeAgentName }
            $lastErrorText = Resolve-ErrorCode $lastError
            $rows += [pscustomobject]@{
                ProductCode = $product.PSChildName
                Name        = $name
                IsAgent     = $isAgent
                Context     = $context.PSChildName
                Status      = '{0} ({1})' -f $statusText, $status
                LastError   = $lastErrorText
                DownloadUrl = Get-ShortText $url 100
            }
            # A failed agent install is reported once, as Ime.InstallFailed.
            if (-not $isAgent -and $status -in 30, 60) {
                $appLabel = if ($name) { $name } else { $product.PSChildName }
                $statusDetail = '{0} ({1})' -f $statusText, $status
                if ($null -ne $lastError -and [int64]$lastError -ne 0) { $statusDetail = '{0}, {1}' -f $statusDetail, $lastErrorText }
                Add-Finding -Id 'Apps.MsiFailed' -Severity Error -Area 'Apps' -Values @($product.PSChildName, $appLabel, $statusDetail, $lastErrorText)
            }
        }
    }
    return $rows
}

# Failed MSI installs (event 1924) from the DeviceManagement log. The event data is read first, the message text is the fallback.
function Get-MsiInstallAttempts {
    param([datetime]$Since, [int]$Max, $MsiApps)
    $rows = New-Object System.Collections.Generic.List[object]
    try {
        $names = @{ $script:ImeProductCode = $script:ImeAgentName }
        foreach ($app in @($MsiApps)) {
            if ($null -ne $app -and $app.Name) { $names[([string]$app.ProductCode).ToLower()] = [string]$app.Name }
        }
        $filter = @{ LogName = 'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin'; Id = 1924; StartTime = $Since }
        foreach ($entry in @(Get-WinEvent -FilterHashtable $filter -MaxEvents $Max -ErrorAction Stop)) {
            try {
                $values = New-Object System.Collections.Generic.List[string]
                foreach ($property in @($entry.Properties)) {
                    $value = $property.Value
                    if ($value -is [int] -or $value -is [uint32]) { $values.Add(('0x{0:x8}' -f $value)) }
                    else { $values.Add([string]$value) }
                }
                $message = [string]$entry.Message
                $log = @($values | Where-Object { $_ -like '*.log' }) | Select-Object -First 1
                if (-not $log -and $message -match '[A-Za-z]:\\[^\r\n"]*?\.log') { $log = $matches[0] }
                $guidText = $null
                $guidPattern = '^\{?(' + $script:GuidPattern + ')\}?$'
                foreach ($value in $values) {
                    if ($null -eq $guidText -and $value.Trim() -match $guidPattern) { $guidText = $matches[1] }
                }
                if ($null -eq $guidText -and $message -match "($($script:GuidPattern))") { $guidText = $matches[1] }
                $code = ''
                if ($guidText) { $code = '{' + $guidText.ToLower() + '}' }
                $hex = @($values | Where-Object { $_ -match '^0x[0-9a-fA-F]{1,8}$' }) | Select-Object -Last 1
                if (-not $hex) { $hex = @([regex]::Matches($message, '0x[0-9a-fA-F]{1,8}') | ForEach-Object { $_.Value }) | Select-Object -Last 1 }
                $exitText = ''
                if ($hex) {
                    $number = [Convert]::ToUInt32(([string]$hex).Substring(2), 16)
                    $meaning = Get-ErrorMeaning ('0x{0:x8}' -f $number)
                    if ($meaning.Length -gt 1 -and $meaning.Substring(1, 1) -cmatch '[a-z]') { $meaning = $meaning.Substring(0, 1).ToLower() + $meaning.Substring(1) }
                    $parts = @([string]($number -band 0xFFFF))
                    if ($meaning) { $parts += $meaning.TrimEnd('.') }
                    $exitText = '0x{0:x8} ({1})' -f $number, ($parts -join ', ')
                }
                $name = $code
                if ($code -and $names.ContainsKey($code)) { $name = $names[$code] }
                $rows.Add([pscustomobject]@{
                        Time        = $entry.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
                        Name        = $name
                        ProductCode = $code
                        ExitCode    = $exitText
                        Log         = [string]$log
                    })
            }
            catch { }
        }
    }
    catch { }
    return @($rows | Sort-Object Time)
}

# The failing part of the agent's MSI log: the first "Return value 3" with the action and error lines before it.
# Reads the log named by the newest failed attempt, else the newest log in the mdm folder named after the agent.
function Get-InstallerLogSummary {
    param($MsiApps, $Attempts)
    $path = ''
    try {
        $latest = @($Attempts | Where-Object { $null -ne $_ -and $_.Name -eq $script:ImeAgentName -and $_.Log }) | Select-Object -Last 1
        if ($latest) { $path = [string]$latest.Log }
        else {
            $code = $script:ImeProductCode
            $agent = @($MsiApps | Where-Object { $null -ne $_ -and $_.IsAgent }) | Select-Object -First 1
            if ($agent) { $code = [string]$agent.ProductCode }
            $folder = Get-NativePath (Join-Path $env:windir 'System32\config\systemprofile\AppData\Local\mdm')
            $bare = $code.Trim('{', '}')
            $file = @(Get-ChildItem -LiteralPath $folder -Filter '*.log' -File -ErrorAction Stop | Where-Object { $_.Name -like "*$bare*" } | Sort-Object LastWriteTime) | Select-Object -Last 1
            if ($file) { $path = $file.FullName }
        }
        if (-not $path) { return @() }
        $lines = @((Read-SharedText -Path (Get-NativePath $path) -TailBytes 2097152) -split '\r?\n')
        $index = -1
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -like '*Return value 3*') {
                $index = $i
                break
            }
        }
        if ($index -lt 0) { return @() }
        $context = New-Object System.Collections.Generic.List[string]
        for ($i = $index - 1; $i -ge 0 -and $context.Count -lt 12; $i--) {
            if ($lines[$i] -match '^\s*(Action start|Action ended)|Error|CustomAction') { $context.Insert(0, $lines[$i]) }
        }
        $context.Add($lines[$index])
        return @($context | ForEach-Object { [pscustomobject]@{ Line = Get-ShortText $_ 300 } })
    }
    catch {
        if ($path) { return @([pscustomobject]@{ Line = 'The installer log could not be read: ' + $path }) }
        return @()
    }
}

# Ime.InstallFailed: the agent MSI shows a failure, or the agent is missing although its installer failed.
# Ime.NotInstalled is only added when there is no install failure, because it would contradict it.
function Add-ImeFindings {
    param($Ime, $MsiApps, $Attempts)
    $agent = @($MsiApps | Where-Object { $null -ne $_ -and $_.IsAgent }) | Select-Object -First 1
    $tries = @($Attempts | Where-Object { $null -ne $_ -and $_.Name -eq $script:ImeAgentName })
    $statusText = ''
    $errorText = ''
    $statusNumber = -1
    $failed = $false
    if ($agent) {
        $statusText = [string]$agent.Status
        $errorText = [string]$agent.LastError
        if ($statusText -match '\((\d+)\)\s*$') { $statusNumber = [int]$matches[1] }
        $hasError = ($errorText -ne '' -and $errorText -ne '0')
        $failed = ($statusNumber -ne 70 -and (($statusNumber -in 30, 60) -or ($hasError -and $statusNumber -in 25, 55) -or $tries.Count -gt 0))
    }
    $missing = ($null -ne $Ime -and $Ime.Contains('Service') -and [string]$Ime['Service'] -eq 'Not installed')
    $ran = ($tries.Count -gt 0 -and $statusNumber -ne 70)
    if ($failed -or ($missing -and $ran)) {
        $lastExit = ''
        if ($tries.Count -gt 0) { $lastExit = [string]($tries | Select-Object -Last 1).ExitCode }
        if (-not $lastExit) { $lastExit = Get-UiText 'ValueUnknown' }
        if ($tries.Count -gt 0) { $sentence = (Get-UiText 'ImeFailedAttempts') -f $tries.Count, $lastExit }
        else { $sentence = (Get-UiText 'ImeFailedDownload') -f $statusText, $errorText }
        Add-Finding -Id 'Ime.InstallFailed' -Severity Error -Area 'IME' -Values @($tries.Count, $lastExit, $statusText, $errorText, $sentence)
    }
    elseif ($missing) {
        Add-Finding -Id 'Ime.NotInstalled' -Severity Info -Area 'IME'
    }
}

# Files that Code Integrity or AppLocker blocked (or would block, in audit mode) in the collection window, newest 50 per log.
function Get-BlockedFiles {
    param([datetime]$Since)
    $sources = @(
        @{ Log = 'Microsoft-Windows-CodeIntegrity/Operational'; Source = 'Code Integrity'; Blocked = 3077; Info = 3033; Audit = 3076 }
        @{ Log = 'Microsoft-Windows-AppLocker/MSI and Script'; Source = 'AppLocker MSI and Script'; Blocked = 8004, 8007; Info = $null; Audit = 8003, 8006 }
        @{ Log = 'Microsoft-Windows-AppLocker/EXE and DLL'; Source = 'AppLocker EXE and DLL'; Blocked = 8004, 8007; Info = $null; Audit = 8003, 8006 }
    )
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($source in $sources) {
        try {
            $filter = @{ LogName = $source.Log; Id = (@($source.Blocked) + @($source.Info) + @($source.Audit) | Where-Object { $null -ne $_ }); StartTime = $Since }
            foreach ($entry in @(Get-WinEvent -FilterHashtable $filter -MaxEvents 50 -ErrorAction Stop)) {
                $kind = 'Audit'
                if (@($source.Blocked) -contains [int]$entry.Id) { $kind = 'Blocked' }
                elseif (@($source.Info) -contains [int]$entry.Id) { $kind = 'Info' }
                $rows.Add([pscustomobject]@{
                        Time    = $entry.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
                        Source  = $source.Source
                        Id      = $entry.Id
                        Kind    = $kind
                        Message = Get-ShortText ([string]$entry.Message) 400
                    })
            }
        }
        catch { }
    }
    return @($rows | Sort-Object Time)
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
                # The name map holds the apps Intune currently sends. A failed app outside it is a leftover.
                if (-not $name -and $NameMap.Count -gt 0) {
                    Add-Finding -Id 'Apps.Win32FailedOld' -Severity Info -Area 'Apps' -Values @($appLabel, $appId, $enforcementState, (Resolve-ErrorCode $errorCode))
                }
                else {
                    Add-Finding -Id 'Apps.Win32Failed' -Severity Error -Area 'Apps' -Values @($appLabel, $appId, $enforcementState, (Resolve-ErrorCode $errorCode))
                }
            }
        }
    }
    return $rows
}

# A short readable message from the ResultDetails of a platform script: the error and output fields when the text is JSON, else its start.
function Get-ScriptMessage {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $parts = New-Object System.Collections.Generic.List[string]
    try {
        $json = $Text | ConvertFrom-Json -ErrorAction Stop
        if ($json -is [System.Management.Automation.PSCustomObject]) {
            foreach ($name in 'ErrorMessage', 'ErrorDetails', 'Error', 'StdErr', 'ExecutionMsg', 'Output', 'Message') {
                $property = $json.PSObject.Properties[$name]
                if ($property -and $property.Value -is [string] -and $property.Value.Trim()) { $parts.Add($property.Value.Trim()) }
            }
        }
    }
    catch { }
    if ($parts.Count -gt 0) { return (Get-ShortText ($parts -join '; ') 200) }
    return (Get-ShortText $Text 200)
}

function Get-ScriptState {
    $rows = @()
    $base = 'HKLM:\SOFTWARE\Microsoft\IntuneManagementExtension\Policies'
    if (-not (Test-Path $base)) { return $rows }
    foreach ($userKey in Get-ChildItem $base -ErrorAction SilentlyContinue) {
        $context = $userKey.PSChildName
        if ($context -eq '00000000-0000-0000-0000-000000000000') { $context = 'Device' }
        foreach ($scriptKey in Get-ChildItem -LiteralPath $userKey.PSPath -ErrorAction SilentlyContinue) {
            $result = $scriptKey.GetValue('Result', $null)
            $rows += [pscustomobject]@{
                Script   = $scriptKey.PSChildName
                Context  = $context
                Result   = $result
                ExitCode = $scriptKey.GetValue('ErrorCode', $null)
                Runs     = $scriptKey.GetValue('DownloadCount', $null)
                Message  = Get-ScriptMessage ([string]$scriptKey.GetValue('ResultDetails', ''))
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
                    Time    = $parsed.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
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
            Time    = $entry.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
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
            Result = [ordered]@{ Host = $target.Host; Port = $port; Purpose = $target.Purpose; Tcp = $false; Tls = $false; Ms = ''; Error = ''; Address = ''; Issuer = '' }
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
    param([string]$Folder, [int]$Days = 7)
    New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    $imeLogs = Join-Path $env:ProgramData 'Microsoft\IntuneManagementExtension\Logs'
    if (Test-Path $imeLogs) { Copy-Item $imeLogs (Join-Path $Folder 'IME') -Recurse -Force -ErrorAction SilentlyContinue }
    foreach ($file in (Join-Path $env:windir 'debug\NetSetup.LOG'), (Join-Path $env:windir 'Panther\UnattendGC\setupact.log'), (Join-Path $env:windir 'Panther\setupact.log')) {
        if (Test-Path $file) { Copy-Item $file (Join-Path $Folder ((Split-Path $file -Parent | Split-Path -Leaf) + '_' + (Split-Path $file -Leaf))) -Force -ErrorAction SilentlyContinue }
    }
    & dsregcmd.exe /status 2>&1 | Out-File (Join-Path $Folder 'dsregcmd.txt')
    & mdmdiagnosticstool.exe -area 'Autopilot;DeviceEnrollment;DeviceProvisioning;TPM' -cab (Join-Path $Folder 'MdmDiagnostics.cab') 2>&1 | Out-Null
    try {
        $mdmFolder = Get-NativePath (Join-Path $env:windir 'System32\config\systemprofile\AppData\Local\mdm')
        $msiLogs = @(Get-ChildItem -LiteralPath $mdmFolder -Filter '*.log' -File -ErrorAction Stop | Where-Object { $_.Length -le 20MB } | Sort-Object LastWriteTime -Descending | Select-Object -First 10)
        if ($msiLogs.Count -gt 0) {
            $msiTarget = Join-Path $Folder 'MsiLogs'
            New-Item -ItemType Directory -Path $msiTarget -Force | Out-Null
            # msiexec may still hold a log open, so it is read with shared access.
            foreach ($msiLog in $msiLogs) {
                try {
                    $source = [System.IO.File]::Open($msiLog.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]'ReadWrite, Delete'))
                    try {
                        $copy = [System.IO.File]::Create((Join-Path $msiTarget $msiLog.Name))
                        try { $source.CopyTo($copy) }
                        finally { $copy.Dispose() }
                    }
                    finally { $source.Dispose() }
                }
                catch { }
            }
        }
    }
    catch { }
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
    # The security logs are limited to the collection window with a time filter; a failed export leaves no file.
    $window = '[TimeCreated[timediff(@SystemTime)<=' + ([int64]$Days * 86400000) + ']]'
    $timeQuery = '/q:*[System' + $window + ']'
    foreach ($log in 'Microsoft-Windows-CodeIntegrity/Operational', 'Microsoft-Windows-AppLocker/MSI and Script', 'Microsoft-Windows-AppLocker/EXE and DLL') {
        $target = Join-Path $Folder (($log -replace '[/ ]', '_') + '.evtx')
        & wevtutil.exe epl $log $target $timeQuery /ow:true 2>&1 | Out-Null
    }
    $msiQuery = '/q:*[System[Provider[@Name=''MsiInstaller'']]' + $window + ']'
    & wevtutil.exe epl Application (Join-Path $Folder 'Application_MsiInstaller.evtx') $msiQuery /ow:true 2>&1 | Out-Null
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
$script:SelfPath = ''
$script:PaintError = ''
$script:PaintErrorShown = $false
$script:DwmUnavailable = $false
$script:ThemeUnavailable = $false
$script:DarkModeRequested = $false
$script:DiagHeightSimple = 444
$script:DiagHeightFull = 812
$script:DiagRowHeight = 22

# Colours of the Vice family as 0xRRGGBB. Derived values are plain colours.
$script:DiagPalettes = @{
    Vice  = @{
        IsDark = $true
        Bg = 0x120D26; Card = 0x1C1535; CardAlt = 0x251C45; Divider = 0x352A60
        Text = 0xFFF5FD; Text2 = 0xE6D5F7; Text3 = 0xB39CD6
        Accent = 0xFF4FB4; AccentHover = 0xFF64BD; OnAccent = 0x1A0718; AccentSoft = 0x522353
        Hover = 0x301E44; Pressed = 0x271A3D; Field = 0x211A3F; FieldStroke = 0x3D3070
        ErrBg = 0x4A1638; ErrFg = 0xFF6FA8; WarnBg = 0x4A2C1F; WarnFg = 0xFFB36B; OkFg = 0x2EE6D6
        Zebra = 0x20183D; Header = 0x221A42
    }
    Light = @{
        IsDark = $false
        Bg = 0xEEF1F6; Card = 0xFFFFFF; CardAlt = 0xF5F7FA; Divider = 0xE6E9EF
        Text = 0x111418; Text2 = 0x454B54; Text3 = 0x636A74
        Accent = 0x005FB8; AccentHover = 0x1F72C1; OnAccent = 0xFFFFFF; AccentSoft = 0xDBE9F5
        Hover = 0xF1F1F1; Pressed = 0xF7F7F7; Field = 0xFFFFFF; FieldStroke = 0xD0D5DD
        ErrBg = 0xFDE3E5; ErrFg = 0xC42B1C; WarnBg = 0xFFF1C7; WarnFg = 0x9D5D00; OkFg = 0x0F7B0F
        Zebra = 0xF7F9FC; Header = 0xF7F9FC
    }
    Dark  = @{
        IsDark = $true
        Bg = 0x191B20; Card = 0x24272D; CardAlt = 0x2C3037; Divider = 0x363A42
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
        $fonts['Title'] = New-Object System.Drawing.Font($display, 18)
        $fonts['Headline'] = New-Object System.Drawing.Font($display, 11.5)
    }
    else {
        $fonts['Title'] = New-Object System.Drawing.Font($regular, 18, $bold)
        $fonts['Headline'] = New-Object System.Drawing.Font($regular, 11.5, $bold)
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
            if (-not $Dark -or $script:DwmUnavailable) { return }
            try { Add-Type -Namespace DiagViceNative -Name Dwm -ErrorAction Stop -MemberDefinition '[System.Runtime.InteropServices.DllImport("dwmapi.dll")] public static extern int DwmSetWindowAttribute(System.IntPtr hwnd, int attribute, ref int value, int size);' }
            catch {
                $script:DwmUnavailable = $true
                return
            }
        }
        $value = 0
        if ($Dark) { $value = 1 }
        $result = [DiagViceNative.Dwm]::DwmSetWindowAttribute($Form.Handle, 20, [ref]$value, 4)
        if ($result -ne 0) { [void][DiagViceNative.Dwm]::DwmSetWindowAttribute($Form.Handle, 19, [ref]$value, 4) }
    }
    catch { }
}

function Enable-DiagDoubleBuffer {
    param($Control)
    try {
        $property = $Control.GetType().GetProperty('DoubleBuffered', [System.Reflection.BindingFlags]'Instance,NonPublic')
        if ($property) { $property.SetValue($Control, $true, $null) }
    }
    catch { }
}

# A disabled flat button draws its text in a colour that is hard to read on the dark themes, so it is repainted.
$script:PaintFlatButton = {
    param($ctl, $pe)
    $brush = $null; $pen = $null
    try {
        if (-not $ctl.Enabled) {
            $g = $pe.Graphics
            $brush = New-Object System.Drawing.SolidBrush($script:Palette['Card'])
            $pen = New-Object System.Drawing.Pen($script:Palette['Divider'], 1)
            $g.FillRectangle($brush, $ctl.ClientRectangle)
            $g.DrawRectangle($pen, 0, 0, ($ctl.Width - 1), ($ctl.Height - 1))
            $flags = [System.Windows.Forms.TextFormatFlags]'HorizontalCenter, VerticalCenter, SingleLine, NoPrefix, EndEllipsis'
            [System.Windows.Forms.TextRenderer]::DrawText($g, $ctl.Text, $ctl.Font, $ctl.ClientRectangle, $script:Palette['Text3'], $flags)
        }
    }
    catch { Save-DiagError $_ }
    finally {
        foreach ($item in $brush, $pen) { if ($item) { $item.Dispose() } }
    }
}

# Keeps the first error of a window handler. Handlers never throw: an error would open the WinForms exception dialog.
function Save-DiagError {
    param($ErrorRecord)
    if (-not $script:PaintError) { $script:PaintError = [string]$ErrorRecord.Exception.Message + ' at line ' + $ErrorRecord.InvocationInfo.ScriptLineNumber }
}

# A drawing error would otherwise only show as a button without text, so the first one is written to the log.
function Show-DiagPaintError {
    param($Ui)
    if (-not $script:PaintError -or $script:PaintErrorShown -or $Ui.Form.IsDisposed) { return }
    $script:PaintErrorShown = $true
    Add-DiagLog $Ui ('Drawing error: ' + $script:PaintError) -NoDoEvents
    $Ui.Status.Text = 'Drawing error, see the log'
}

# The uxtheme and user32 calls for dark scrollbars, compiled once. Returns $false when that is not possible.
function Initialize-DiagTheme {
    if ($script:ThemeUnavailable) { return $false }
    if ($null -ne ('DiagViceNative.Theme162' -as [type])) { return $true }
    $members = @(
        '[System.Runtime.InteropServices.DllImport("uxtheme.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)] public static extern int SetWindowTheme(System.IntPtr hwnd, string appName, System.IntPtr idList);'
        '[System.Runtime.InteropServices.DllImport("uxtheme.dll", EntryPoint = "#133")] public static extern bool AllowDarkModeForWindow(System.IntPtr hwnd, bool allow);'
        '[System.Runtime.InteropServices.DllImport("uxtheme.dll", EntryPoint = "#135")] public static extern int SetPreferredAppMode(int mode);'
        '[System.Runtime.InteropServices.DllImport("uxtheme.dll", EntryPoint = "#136")] public static extern void FlushMenuThemes();'
        '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern System.IntPtr SendMessage(System.IntPtr hwnd, int msg, System.IntPtr wParam, System.IntPtr lParam);'
    )
    try { Add-Type -Namespace DiagViceNative -Name Theme162 -ErrorAction Stop -MemberDefinition ($members -join "`n") }
    catch {
        $script:ThemeUnavailable = $true
        return $false
    }
    return $true
}

# Asks for dark system controls on the dark themes (2 = force dark). Windows reads this when a window handle
# is created, so it runs before the first window exists. Optional: every failure is ignored.
function Request-DiagDarkMode {
    try {
        if (-not [bool]$script:Palette['IsDark'] -or $script:DarkModeRequested -or -not (Initialize-DiagTheme)) { return }
        $script:DarkModeRequested = $true
        [void][DiagViceNative.Theme162]::SetPreferredAppMode(2)
        [DiagViceNative.Theme162]::FlushMenuThemes()
    }
    catch { }
}

# Dark scrollbars for a list, text box or grid on the dark themes. Optional: every failure is ignored.
function Set-DiagScrollTheme {
    param($Control)
    try {
        if (-not [bool]$script:Palette['IsDark'] -or $null -eq $Control -or $Control.IsDisposed -or -not $Control.IsHandleCreated) { return }
        if (-not (Initialize-DiagTheme)) { return }
        $handle = $Control.Handle
        try { [void][DiagViceNative.Theme162]::AllowDarkModeForWindow($handle, $true) }
        catch { }
        $class = 'DarkMode_Explorer'
        # The id list must be a real NULL. PowerShell turns $null into an empty string for a string parameter.
        [void][DiagViceNative.Theme162]::SetWindowTheme($handle, $class, [System.IntPtr]::Zero)
        # WM_THEMECHANGED
        [void][DiagViceNative.Theme162]::SendMessage($handle, 0x031A, [System.IntPtr]::Zero, [System.IntPtr]::Zero)
        foreach ($child in @($Control.Controls)) {
            if ($child -is [System.Windows.Forms.ScrollBar]) { Set-DiagScrollTheme -Control $child }
        }
    }
    catch { }
}

$script:ThemeOnHandle = {
    param($ctl, $e)
    Set-DiagScrollTheme -Control $ctl
}

# Themes a control whenever its window handle is created, which also happens when a property such as ScrollBars
# creates the window again. Call it when the control is made, before it has a handle.
function Add-DiagThemeHook {
    param($Control)
    try {
        if (-not [bool]$script:Palette['IsDark']) { return }
        $Control.Add_HandleCreated($script:ThemeOnHandle)
        foreach ($child in @($Control.Controls)) {
            if ($child -is [System.Windows.Forms.ScrollBar]) { $child.Add_HandleCreated($script:ThemeOnHandle) }
        }
    }
    catch { }
}

# Height of a read-only box frame that holds a text without a scrollbar. Update-DiagScroll shows a scrollbar when
# lines * font height + 4 is more than the client height, and the frame adds 10 px (1 px border, 4 px padding, each side).
# The width is measured narrower than the box, so a text measured here never wraps to more lines in the box.
function Get-DiagBoxHeight {
    param([string]$Text, $Font, [int]$FrameWidth)
    if ([string]::IsNullOrEmpty($Text)) { return 0 }
    $width = $FrameWidth - 29
    $line = [math]::Max(1, (Get-DiagTextHeight -Text 'A' -Font $Font -Width $width))
    $lines = [math]::Max(1, [int][math]::Round((Get-DiagTextHeight -Text $Text -Font $Font -Width $width) / $line))
    return ($lines * $Font.Height + 4 + 10)
}

# A vertical scrollbar only when the text is taller than the box. Changing the style creates the window again; the theme hook themes the new one.
function Update-DiagScroll {
    param($Box)
    if ($null -eq $Box -or $Box.IsDisposed) { return }
    $lines = $Box.GetLineFromCharIndex($Box.TextLength) + 1
    $wanted = 'None'
    if ($Box.TextLength -gt 0 -and ($lines * $Box.Font.Height + 4) -gt $Box.ClientSize.Height) { $wanted = 'Vertical' }
    if ([string]$Box.ScrollBars -ne $wanted) { $Box.ScrollBars = $wanted }
}

function Set-DiagBoxText {
    param($Box, [string]$Text)
    if ($null -eq $Box -or $Box.IsDisposed) { return }
    $Box.Text = $Text
    Update-DiagScroll -Box $Box
}

# The deployment facts as name and value, values wrapping under the value column.
function Set-DiagFacts {
    param($Box, $Facts)
    if ($null -eq $Box -or $Box.IsDisposed) { return }
    $Box.Clear()
    foreach ($fact in @($Facts)) {
        if ($null -eq $fact) { continue }
        if ($Box.TextLength -gt 0) { $Box.AppendText("`n") }
        $Box.SelectionStart = $Box.TextLength
        $Box.SelectionLength = 0
        $Box.SelectionIndent = 0
        $Box.SelectionHangingIndent = 150
        $Box.SelectionTabs = [int[]]@(150)
        $Box.SelectionColor = $script:Palette['Text3']
        $Box.AppendText(([string]$fact.Name) + "`t")
        $Box.SelectionColor = $script:Palette['Text']
        $Box.AppendText([string]$fact.Value)
    }
    $Box.SelectionStart = 0
    $Box.SelectionLength = 0
    $Box.ScrollToCaret()
}

function Get-DiagTextHeight {
    param([string]$Text, $Font, [int]$Width)
    if ([string]::IsNullOrEmpty($Text)) { return 0 }
    $flags = [System.Windows.Forms.TextFormatFlags]'WordBreak, NoPrefix'
    $size = [System.Windows.Forms.TextRenderer]::MeasureText($Text, $Font, (New-Object System.Drawing.Size($Width, 2000)), $flags)
    return [int]$size.Height
}

# Glyph and colours of a setup state: pending and unknown are a hollow circle.
function Get-SetupStyle {
    param([string]$State)
    switch ($State) {
        'running' { return @{ Glyph = [string][char]0x25B6; Key = 'Accent'; NameKey = 'Text' } }
        'done' { return @{ Glyph = [string][char]0x2713; Key = 'OkFg'; NameKey = 'Text2' } }
        'skipped' { return @{ Glyph = [string][char]0x2713; Key = 'OkFg'; NameKey = 'Text2' } }
        'failed' { return @{ Glyph = [string][char]0x2715; Key = 'ErrFg'; NameKey = 'Text' } }
        default { return @{ Glyph = [string][char]0x25CB; Key = 'Text3'; NameKey = 'Text3' } }
    }
}

# Palette keys of a row in the findings list.
function Get-FindingColors {
    param([string]$Severity, [bool]$Selected)
    $back = 'Card'
    $fore = 'Text2'
    switch ($Severity) {
        'Error' {
            $back = 'ErrBg'
            $fore = 'ErrFg'
        }
        'Warning' {
            $back = 'WarnBg'
            $fore = 'WarnFg'
        }
    }
    if ($Selected) { $back = 'CardAlt' }
    return @{ Back = $back; Fore = $fore }
}

# Row background of the findings list. A selected row gets the card colour and a bar in the accent colour.
$script:DrawFindingItem = {
    param($ctl, $e)
    $fill = $null; $bar = $null
    try {
        $severity = ''
        if ($e.Item.Tag -is [hashtable]) { $severity = [string]$e.Item.Tag['Severity'] }
        $colors = Get-FindingColors -Severity $severity -Selected ([bool]$e.Item.Selected)
        $rowRect = New-Object System.Drawing.Rectangle(0, $e.Bounds.Y, $ctl.ClientSize.Width, $e.Bounds.Height)
        $fill = New-Object System.Drawing.SolidBrush($script:Palette[$colors.Back])
        $e.Graphics.FillRectangle($fill, $rowRect)
        if ($e.Item.Selected) {
            $bar = New-Object System.Drawing.SolidBrush($script:Palette['Accent'])
            $e.Graphics.FillRectangle($bar, 0, $e.Bounds.Y, 3, $e.Bounds.Height)
        }
    }
    catch { Save-DiagError $_ }
    finally {
        foreach ($item in $fill, $bar) { if ($item) { $item.Dispose() } }
    }
}

# Text of one cell. The column positions come from the column widths, so the header strip above the list lines up.
$script:DrawFindingCell = {
    param($ctl, $e)
    try {
        $severity = ''
        if ($e.Item.Tag -is [hashtable]) { $severity = [string]$e.Item.Tag['Severity'] }
        $colors = Get-FindingColors -Severity $severity -Selected ([bool]$e.Item.Selected)
        $left = 0
        for ($c = 0; $c -lt $e.ColumnIndex; $c++) { $left += $ctl.Columns[$c].Width }
        $width = $ctl.Columns[$e.ColumnIndex].Width
        $textRect = New-Object System.Drawing.Rectangle(($left + 8), $e.Bounds.Y, ($width - 12), $e.Bounds.Height)
        $flags = [System.Windows.Forms.TextFormatFlags]'Left, VerticalCenter, SingleLine, NoPrefix, EndEllipsis'
        [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, [string]$e.SubItem.Text, $ctl.Font, $textRect, $script:Palette[$colors.Fore], $flags)
    }
    catch { Save-DiagError $_ }
}

function New-DiagPanel {
    param($Parent, [string]$Back = 'Bg', [int]$X, [int]$Y, [int]$W, [int]$H)
    $panel = New-Object System.Windows.Forms.Panel
    $panel.BackColor = $script:Palette[$Back]
    $panel.SetBounds($X, $Y, $W, $H)
    [void]$Parent.Controls.Add($panel)
    return $panel
}

function New-DiagLabel {
    param($Parent, [string]$Font = 'Ui', [string]$Back = 'Bg', [string]$Fore = 'Text', [int]$X, [int]$Y, [int]$W, [int]$H, [string]$Align = 'MiddleLeft', [string]$Text = '')
    $label = New-Object System.Windows.Forms.Label
    $label.AutoSize = $false
    $label.UseMnemonic = $false
    $label.AutoEllipsis = $true
    $label.Font = $script:DiagFonts[$Font]
    $label.TextAlign = $Align
    $label.BackColor = $script:Palette[$Back]
    $label.ForeColor = $script:Palette[$Fore]
    $label.Text = $Text
    $label.SetBounds($X, $Y, $W, $H)
    [void]$Parent.Controls.Add($label)
    return $label
}

# A read-only multi-line text box with a one pixel border in a palette colour.
function New-DiagTextBox {
    param($Parent, [string]$Font = 'Ui', [string]$Back = 'Card', [string]$Fore = 'Text2', [string]$Border = 'Divider', [int]$X, [int]$Y, [int]$W, [int]$H, [switch]$Rich)
    $frame = New-DiagPanel -Parent $Parent -Back $Border -X $X -Y $Y -W $W -H $H
    $frame.Padding = New-Object System.Windows.Forms.Padding(1)
    $inner = New-DiagPanel -Parent $frame -Back $Back
    $inner.Dock = 'Fill'
    # No padding on the right, so the scrollbar sits at the frame edge like the one of the findings list.
    $inner.Padding = New-Object System.Windows.Forms.Padding(6, 4, 0, 4)
    if ($Rich) {
        $box = New-Object System.Windows.Forms.RichTextBox
        $box.DetectUrls = $false
    }
    else { $box = New-Object System.Windows.Forms.TextBox }
    $box.Multiline = $true
    $box.ReadOnly = $true
    $box.TabStop = $false
    $box.BorderStyle = 'None'
    $box.ScrollBars = 'None'
    $box.Font = $script:DiagFonts[$Font]
    $box.BackColor = $script:Palette[$Back]
    $box.ForeColor = $script:Palette[$Fore]
    $box.Dock = 'Fill'
    Add-DiagThemeHook -Control $box
    [void]$inner.Controls.Add($box)
    return $box
}

function New-DiagButton {
    param($Parent, [int]$X, [int]$Y, [int]$W, [int]$H, [switch]$Primary)
    $button = New-Object System.Windows.Forms.Button
    $button.SetBounds($X, $Y, $W, $H)
    $button.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $button.UseVisualStyleBackColor = $false
    $button.UseMnemonic = $false
    $button.Cursor = [System.Windows.Forms.Cursors]::Hand
    $button.Font = $script:DiagFonts['Ui']
    $button.FlatAppearance.BorderSize = 1
    if ($Primary) {
        $button.BackColor = $script:Palette['Accent']
        $button.ForeColor = $script:Palette['OnAccent']
        $button.FlatAppearance.BorderColor = $script:Palette['Accent']
        $button.FlatAppearance.MouseOverBackColor = $script:Palette['AccentHover']
        $button.FlatAppearance.MouseDownBackColor = $script:Palette['AccentHover']
    }
    else {
        $button.BackColor = $script:Palette['Card']
        $button.ForeColor = $script:Palette['Text']
        $button.FlatAppearance.BorderColor = $script:Palette['Divider']
        $button.FlatAppearance.MouseOverBackColor = $script:Palette['Hover']
        $button.FlatAppearance.MouseDownBackColor = $script:Palette['Pressed']
    }
    $button.Add_Paint($script:PaintFlatButton)
    [void]$Parent.Controls.Add($button)
    return $button
}

# A single-line text box in a frame, in the Field colours.
function New-DiagField {
    param($Parent, [int]$X, [int]$Y, [int]$W, [switch]$Password)
    $frame = New-DiagPanel -Parent $Parent -Back 'FieldStroke' -X $X -Y $Y -W $W -H 28
    $frame.Padding = New-Object System.Windows.Forms.Padding(1)
    $inner = New-DiagPanel -Parent $frame -Back 'Field'
    $inner.Dock = 'Fill'
    $inner.Padding = New-Object System.Windows.Forms.Padding(6, 4, 6, 0)
    $box = New-Object System.Windows.Forms.TextBox
    $box.BorderStyle = 'None'
    $box.Font = $script:DiagFonts['Ui']
    $box.BackColor = $script:Palette['Field']
    $box.ForeColor = $script:Palette['Text']
    $box.Dock = 'Fill'
    if ($Password) { $box.UseSystemPasswordChar = $true }
    Add-DiagThemeHook -Control $box
    [void]$inner.Controls.Add($box)
    return $box
}

# The share path box is editable with the normal colour when Network share is selected, else read-only and muted.
function Set-DiagPathBox {
    param($Box, [bool]$Active)
    $Box.ReadOnly = (-not $Active)
    $Box.TabStop = $Active
    $Box.BackColor = $script:Palette['Field']
    if ($Active) { $Box.ForeColor = $script:Palette['Text'] }
    else { $Box.ForeColor = $script:Palette['Text3'] }
}

function New-DiagRadio {
    param($Parent, [int]$X, [int]$Y, [int]$W, [string]$Text)
    $radio = New-Object System.Windows.Forms.RadioButton
    $radio.AutoSize = $false
    $radio.AutoEllipsis = $true
    $radio.UseMnemonic = $false
    $radio.Font = $script:DiagFonts['Ui']
    $radio.BackColor = $script:Palette['Bg']
    $radio.ForeColor = $script:Palette['Text']
    $radio.Text = $Text
    $radio.SetBounds($X, $Y, $W, 24)
    [void]$Parent.Controls.Add($radio)
    return $radio
}

# Text of a table cell: arrays are joined, empty values are empty.
function ConvertTo-CellText {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [array]) { return (@($Value) -join ', ') }
    return [string]$Value
}

# Tcp and Tls results as words.
function ConvertTo-CheckWord {
    param($Value)
    if ($Value -isnot [bool]) { return (ConvertTo-CellText $Value) }
    if ($Value) { return 'OK' }
    return 'Failed'
}

# One row of the details window: the cell texts in column order, and the text shown when the row is selected.
function New-DetailRow {
    param($Cells, [string]$Detail = '')
    if (-not $Detail) {
        $lines = foreach ($name in $Cells.Keys) { '{0}: {1}' -f $name, $Cells[$name] }
        $Detail = @($lines) -join "`r`n"
    }
    return [pscustomobject]@{ Cells = $Cells; Detail = $Detail }
}

# The rows of one report table as the details window shows them. The values stay complete; the grid clips them.
function Get-DetailRows {
    param([string]$Key, $Data)
    $rows = New-Object System.Collections.Generic.List[object]
    if ($Data -is [System.Collections.IDictionary]) {
        foreach ($name in $Data.Keys) {
            $rows.Add((New-DetailRow -Cells ([ordered]@{ Name = [string]$name; Value = (ConvertTo-CellText $Data[$name]) })))
        }
        return $rows.ToArray()
    }
    $items = @($Data | Where-Object { $null -ne $_ })
    if ($Key -eq 'Findings') {
        $table = @(ConvertTo-FindingTable -Rows $items)
        for ($i = 0; $i -lt $items.Count; $i++) {
            $cells = [ordered]@{
                Severity = [string]$table[$i].Severity
                Area     = [string]$table[$i].Area
                Message  = [string]$table[$i].Message
                Steps    = [string]$table[$i].Steps
            }
            $lines = @(('Severity: ' + $cells['Severity']), ('Area: ' + $cells['Area']), ('Message: ' + $cells['Message']))
            $stepText = Format-NumberedSteps -Steps @($items[$i].Steps)
            if ($stepText) { $lines += 'Steps:', $stepText }
            $rows.Add((New-DetailRow -Cells $cells -Detail ($lines -join "`r`n")))
        }
        return $rows.ToArray()
    }
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($item in $items) {
        foreach ($name in $item.PSObject.Properties.Name) {
            if (-not $names.Contains($name)) { $names.Add($name) }
        }
    }
    foreach ($item in $items) {
        $cells = [ordered]@{}
        foreach ($name in $names) {
            $value = $item.$name
            $text = ConvertTo-CellText $value
            if ($Key -eq 'Endpoints' -and $name -eq 'Tcp') { $text = ConvertTo-CheckWord $value }
            elseif ($Key -eq 'Endpoints' -and $name -eq 'Tls') {
                $text = ConvertTo-CheckWord $value
                if ($item.Tcp -eq $false) { $text = 'n/a' }
            }
            $cells[$name] = $text
        }
        $rows.Add((New-DetailRow -Cells $cells))
    }
    return $rows.ToArray()
}

# A table for the grid: one column per cell and a hidden RowDetail column with the text for the box under the grid.
function New-DetailTable {
    param($Rows)
    $table = New-Object System.Data.DataTable
    if (@($Rows).Count -eq 0) { return , $table }
    foreach ($name in @($Rows)[0].Cells.Keys) { [void]$table.Columns.Add([string]$name) }
    [void]$table.Columns.Add('RowDetail')
    foreach ($row in @($Rows)) {
        # The cell text is one line; the row text under the grid keeps its line breaks.
        $values = @($row.Cells.Values | ForEach-Object { [string]$_ -replace '[\r\n\t]+', ' ' })
        $values += [string]$row.Detail
        [void]$table.Rows.Add([object[]]$values)
    }
    return , $table
}

# Sizes the columns to their content (at most 420 px) once after binding. The last column takes the rest of the width.
function Set-DetailGridLayout {
    param($Grid)
    if ($Grid.Columns.Count -eq 0) { return }
    $hidden = $Grid.Columns['RowDetail']
    if ($null -ne $hidden) { $hidden.Visible = $false }
    $shown = @($Grid.Columns | Where-Object { $_.Visible })
    $shown[-1].AutoSizeMode = [System.Windows.Forms.DataGridViewAutoSizeColumnMode]::NotSet
    # Small tables are measured in full; large ones (the event timeline) only by the rows on screen.
    $mode = [System.Windows.Forms.DataGridViewAutoSizeColumnsMode]::AllCells
    if ($Grid.Rows.Count -gt 300) { $mode = [System.Windows.Forms.DataGridViewAutoSizeColumnsMode]::DisplayedCells }
    $Grid.AutoResizeColumns($mode)
    foreach ($column in $shown) {
        if ($column.Width -gt 420) { $column.Width = 420 }
    }
    $last = $shown[-1]
    $last.MinimumWidth = 200
    $last.AutoSizeMode = [System.Windows.Forms.DataGridViewAutoSizeColumnMode]::Fill
}

# Row of the table list in the details window: the selected row gets the card colour and a bar in the accent colour.
$script:DrawDetailItem = {
    param($ctl, $e)
    $fill = $null; $bar = $null
    try {
        if ($e.Index -lt 0) { return }
        $selected = ($ctl.SelectedIndex -eq $e.Index)
        $back = 'Card'
        if ($selected) { $back = 'CardAlt' }
        $fill = New-Object System.Drawing.SolidBrush($script:Palette[$back])
        $e.Graphics.FillRectangle($fill, $e.Bounds)
        if ($selected) {
            $bar = New-Object System.Drawing.SolidBrush($script:Palette['Accent'])
            $e.Graphics.FillRectangle($bar, $e.Bounds.X, $e.Bounds.Y, 3, $e.Bounds.Height)
        }
        $textRect = New-Object System.Drawing.Rectangle(($e.Bounds.X + 10), $e.Bounds.Y, ($e.Bounds.Width - 14), $e.Bounds.Height)
        $flags = [System.Windows.Forms.TextFormatFlags]'Left, VerticalCenter, SingleLine, NoPrefix, EndEllipsis'
        [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, [string]$ctl.Items[$e.Index], $ctl.Font, $textRect, $script:Palette['Text'], $flags)
    }
    catch { Save-DiagError $_ }
    finally {
        foreach ($item in $fill, $bar) { if ($item) { $item.Dispose() } }
    }
}

# The window with every table of the report: a list of tables on the left, the selected table as a grid with one line per row,
# and the selected row in full below the grid. $Owner is the main window; the new window opens on its screen.
function Show-ReportWindow {
    param($Report, $Titles, $Owner)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    if ($null -eq $script:Palette) { Set-DiagPalette -Name $script:ThemeName }
    if ($null -eq $script:DiagFonts) { Initialize-DiagFonts }
    Request-DiagDarkMode
    $palette = $script:Palette
    $rowHeight = [math]::Max(22, $script:DiagFonts['Ui'].Height + 8)

    $tables = New-Object System.Collections.Generic.List[object]
    foreach ($key in $Titles.Keys) {
        if (-not $Report.Contains($key)) { continue }
        $rows = @(Get-DetailRows -Key $key -Data $Report[$key])
        $tables.Add(@{ Key = $key; Title = ('{0} ({1})' -f $Titles[$key], $rows.Count); Data = (New-DetailTable -Rows $rows) })
    }

    $area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    if ($null -ne $Owner -and -not $Owner.IsDisposed) { $area = [System.Windows.Forms.Screen]::FromControl($Owner).WorkingArea }
    $width = [int][math]::Min(1100, [math]::Floor($area.Width * 0.9))
    $height = [int][math]::Min(680, [math]::Floor($area.Height * 0.9))
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "DiagVice - $env:COMPUTERNAME"
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::None
    $form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
    $form.SetBounds(($area.X + [int][math]::Floor(($area.Width - $width) / 2)), ($area.Y + [int][math]::Floor(($area.Height - $height) / 2)), $width, $height)
    $form.MinimumSize = New-Object System.Drawing.Size(720, 420)
    $form.TopMost = $true
    $form.KeyPreview = $true
    $form.Font = $script:DiagFonts['Ui']
    $form.BackColor = $palette['Bg']

    # Table list on the left, grid on the right, and under the grid the selected row.
    $layout = New-Object System.Windows.Forms.TableLayoutPanel
    $layout.Dock = 'Fill'
    $layout.BackColor = $palette['Bg']
    $layout.Padding = New-Object System.Windows.Forms.Padding(12)
    $layout.ColumnCount = 2
    $layout.RowCount = 2
    [void]$layout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 190)))
    [void]$layout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    [void]$layout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    [void]$layout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 110)))
    [void]$form.Controls.Add($layout)

    $listFrame = New-DiagPanel -Parent $layout -Back 'Divider' -X 0 -Y 0 -W 100 -H 100
    $listFrame.Dock = 'Fill'
    $listFrame.Padding = New-Object System.Windows.Forms.Padding(1)
    $listFrame.Margin = New-Object System.Windows.Forms.Padding(0, 0, 12, 0)
    $layout.SetColumn($listFrame, 0)
    $layout.SetRow($listFrame, 0)
    $layout.SetRowSpan($listFrame, 2)
    $list = New-Object System.Windows.Forms.ListBox
    $list.Dock = 'Fill'
    $list.BorderStyle = 'None'
    $list.IntegralHeight = $false
    $list.DrawMode = [System.Windows.Forms.DrawMode]::OwnerDrawFixed
    $list.ItemHeight = $rowHeight + 4
    $list.Font = $script:DiagFonts['Ui']
    $list.BackColor = $palette['Card']
    $list.ForeColor = $palette['Text']
    foreach ($entry in $tables) { [void]$list.Items.Add($entry.Title) }
    Add-DiagThemeHook -Control $list
    [void]$listFrame.Controls.Add($list)

    $gridFrame = New-DiagPanel -Parent $layout -Back 'Divider' -X 0 -Y 0 -W 100 -H 100
    $gridFrame.Dock = 'Fill'
    $gridFrame.Padding = New-Object System.Windows.Forms.Padding(1)
    $gridFrame.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 10)
    $layout.SetColumn($gridFrame, 1)
    $layout.SetRow($gridFrame, 0)
    $grid = New-Object System.Windows.Forms.DataGridView
    $grid.Dock = 'Fill'
    $grid.ReadOnly = $true
    $grid.AllowUserToAddRows = $false
    $grid.AllowUserToDeleteRows = $false
    $grid.AllowUserToResizeRows = $false
    $grid.RowHeadersVisible = $false
    $grid.MultiSelect = $false
    $grid.SelectionMode = 'FullRowSelect'
    $grid.AutoSizeColumnsMode = 'None'
    $grid.AutoSizeRowsMode = 'None'
    $grid.ColumnHeadersHeightSizeMode = 'DisableResizing'
    $grid.ColumnHeadersHeight = $rowHeight + 2
    $grid.RowTemplate.Height = $rowHeight
    $grid.ShowCellToolTips = $true
    $grid.BorderStyle = 'None'
    $grid.CellBorderStyle = 'SingleHorizontal'
    $grid.ColumnHeadersBorderStyle = 'Single'
    $grid.EnableHeadersVisualStyles = $false
    $grid.BackgroundColor = $palette['Card']
    $grid.GridColor = $palette['Divider']
    $grid.Font = $script:DiagFonts['Ui']
    $grid.DefaultCellStyle.WrapMode = 'False'
    $grid.DefaultCellStyle.Padding = New-Object System.Windows.Forms.Padding(4, 0, 4, 0)
    $grid.DefaultCellStyle.BackColor = $palette['Card']
    $grid.DefaultCellStyle.ForeColor = $palette['Text']
    $grid.DefaultCellStyle.SelectionBackColor = $palette['CardAlt']
    $grid.DefaultCellStyle.SelectionForeColor = $palette['Text']
    $grid.ColumnHeadersDefaultCellStyle.WrapMode = 'False'
    $grid.ColumnHeadersDefaultCellStyle.Padding = New-Object System.Windows.Forms.Padding(4, 0, 4, 0)
    $grid.ColumnHeadersDefaultCellStyle.Font = $script:DiagFonts['UiSemi']
    $grid.ColumnHeadersDefaultCellStyle.BackColor = $palette['CardAlt']
    $grid.ColumnHeadersDefaultCellStyle.ForeColor = $palette['Text3']
    $grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = $palette['CardAlt']
    $grid.ColumnHeadersDefaultCellStyle.SelectionForeColor = $palette['Text3']
    Add-DiagThemeHook -Control $grid
    [void]$gridFrame.Controls.Add($grid)

    $box = New-DiagTextBox -Parent $layout -Back 'Card' -Fore 'Text2' -X 0 -Y 0 -W 100 -H 110
    $boxFrame = $box.Parent.Parent
    $boxFrame.Dock = 'Fill'
    $boxFrame.Margin = New-Object System.Windows.Forms.Padding(0)
    $layout.SetColumn($boxFrame, 1)
    $layout.SetRow($boxFrame, 1)

    $form.Tag = @{ Tables = $tables; List = $list; Grid = $grid; Box = $box; Current = '' }

    $list.Add_DrawItem($script:DrawDetailItem)
    $list.Add_SelectedIndexChanged({
            try {
                $state = $this.FindForm().Tag
                if ($this.SelectedIndex -lt 0 -or $this.SelectedIndex -ge $state.Tables.Count) { return }
                $table = $state.Tables[$this.SelectedIndex]
                $state.Current = $table.Key
                # Repaint the whole list, or the mark of the previous entry can stay behind.
                $this.Invalidate()
                $state.Grid.DataSource = $table.Data
            }
            catch { Save-DiagError $_ }
        })
    $grid.Add_DataBindingComplete({
            try {
                $state = $this.FindForm().Tag
                if (-not [object]::ReferenceEquals($this.Tag, $this.DataSource)) {
                    $this.Tag = $this.DataSource
                    Set-DetailGridLayout -Grid $this
                }
                if ($state.Current -ne 'Findings') { return }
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
            }
            catch { Save-DiagError $_ }
        })
    $grid.Add_SelectionChanged({
            try {
                $state = $this.FindForm().Tag
                $text = ''
                $row = $null
                if ($this.SelectedRows.Count -gt 0) { $row = $this.SelectedRows[0] }
                if ($null -ne $row -and $this.Columns.Contains('RowDetail')) { $text = [string]$row.Cells['RowDetail'].Value }
                Set-DiagBoxText -Box $state.Box -Text $text
            }
            catch { Save-DiagError $_ }
        })
    $grid.Add_DataError({
            try { $_.ThrowException = $false }
            catch { Save-DiagError $_ }
        })
    $form.Add_Shown({
            try {
                $state = $this.Tag
                if ($state.List.Items.Count -gt 0) { $state.List.SelectedIndex = 0 }
                [void]$state.List.Focus()
            }
            catch { Save-DiagError $_ }
        })
    $form.Add_KeyDown({
            try { if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $this.Close() } }
            catch { Save-DiagError $_ }
        })

    [void]$form.Handle
    Set-DiagTitleBar -Form $form -Dark ([bool]$palette['IsDark'])
    try { [void]$form.ShowDialog() }
    finally {
        $form.Dispose()
        foreach ($entry in $tables) { if ($entry.Data -is [System.IDisposable]) { $entry.Data.Dispose() } }
    }
}

# Asks where the logs go. Returns @{ Action; SharePath } with Action Share, Usb, Send or Collect, or $null when cancelled.
function Show-SendDialog {
    param($Owner, [string]$SharePath, [string]$UploadTarget, [string]$OutputPath)
    $palette = $script:Palette
    $form = New-Object System.Windows.Forms.Form
    $form.Text = Get-UiText 'SendDialogTitle'
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::None
    $form.FormBorderStyle = 'FixedDialog'
    $form.StartPosition = 'CenterParent'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.ShowInTaskbar = $false
    $form.TopMost = $true
    $form.Font = $script:DiagFonts['Ui']
    $form.BackColor = $palette['Bg']

    $share = New-DiagRadio -Parent $form -X 20 -Y 16 -W 420 -Text (Get-UiText 'SendOptionShare')
    $pathBox = New-DiagField -Parent $form -X 44 -Y 44 -W 396
    $pathBox.Text = $SharePath
    [void](New-DiagLabel -Parent $form -Fore 'Text3' -X 44 -Y 76 -W 396 -H 20 -Text (Get-UiText 'SendOptionShareExample'))

    $y = 104
    $usb = New-DiagRadio -Parent $form -X 20 -Y $y -W 420 -Text (Get-UiText 'SendOptionUsb')
    $y += 28
    $upload = $null
    if ($UploadTarget) {
        $upload = New-DiagRadio -Parent $form -X 20 -Y $y -W 420 -Text ((Get-UiText 'SendOptionUpload') -f $UploadTarget)
        $y += 28
    }
    [void](New-DiagRadio -Parent $form -X 20 -Y $y -W 420 -Text ((Get-UiText 'SendOptionKeep') -f $OutputPath))
    $y += 32
    $errorLabel = New-DiagLabel -Parent $form -Fore 'ErrFg' -X 20 -Y $y -W 420 -H 22
    $y += 34
    $sendButton = New-DiagButton -Parent $form -X 232 -Y $y -W 100 -H 32 -Primary
    $sendButton.Text = Get-UiText 'BtnSendConfirm'
    $cancelButton = New-DiagButton -Parent $form -X 340 -Y $y -W 100 -H 32
    $cancelButton.Text = Get-UiText 'BtnCancel'
    $cancelButton.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.ClientSize = New-Object System.Drawing.Size(460, ($y + 48))
    $form.AcceptButton = $sendButton
    $form.CancelButton = $cancelButton

    if ($SharePath) { $share.Checked = $true }
    elseif ($null -ne $upload) { $upload.Checked = $true }
    else { $usb.Checked = $true }
    Set-DiagPathBox -Box $pathBox -Active $share.Checked
    if ($share.Checked) { $form.ActiveControl = $pathBox }

    $form.Tag = @{ Result = $null; Share = $share; Usb = $usb; Upload = $upload; PathBox = $pathBox; ErrorLabel = $errorLabel }

    $share.Add_CheckedChanged({
            try { Set-DiagPathBox -Box $this.FindForm().Tag.PathBox -Active $this.Checked }
            catch { Save-DiagError $_ }
        })
    $pathBox.Add_Click({
            try { $this.FindForm().Tag.Share.Checked = $true }
            catch { Save-DiagError $_ }
        })
    $pathBox.Add_TextChanged({
            try { $this.FindForm().Tag.ErrorLabel.Text = '' }
            catch { Save-DiagError $_ }
        })
    $sendButton.Add_Click({
            try {
                $state = $this.FindForm().Tag
                if ($state.Share.Checked) {
                    $check = Test-SharePath -Path $state.PathBox.Text
                    if (-not $check.Ok) {
                        $state.ErrorLabel.Text = Get-UiText $check.Reason
                        [void]$state.PathBox.Focus()
                        return
                    }
                    $state.Result = @{ Action = 'Share'; SharePath = $check.Path }
                }
                elseif ($state.Usb.Checked) { $state.Result = @{ Action = 'Usb'; SharePath = '' } }
                elseif ($null -ne $state.Upload -and $state.Upload.Checked) { $state.Result = @{ Action = 'Send'; SharePath = '' } }
                else { $state.Result = @{ Action = 'Collect'; SharePath = '' } }
                $this.FindForm().DialogResult = [System.Windows.Forms.DialogResult]::OK
            }
            catch { Save-DiagError $_ }
        })

    $choice = $null
    [void]$form.Handle
    Set-DiagTitleBar -Form $form -Dark ([bool]$palette['IsDark'])
    try {
        if ($form.ShowDialog($Owner) -eq [System.Windows.Forms.DialogResult]::OK) { $choice = $form.Tag.Result }
    }
    finally { $form.Dispose() }
    return $choice
}

# Asks for the account that may write to a share. Returns a credential, or $null when cancelled.
# The password only lives in the text box and in the secure string; the boxes are cleared before the form goes.
function Show-SignInDialog {
    param($Owner, [string]$Root)
    $palette = $script:Palette
    $form = New-Object System.Windows.Forms.Form
    $form.Text = Get-UiText 'SignInTitle'
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::None
    $form.FormBorderStyle = 'FixedDialog'
    $form.StartPosition = 'CenterParent'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.ShowInTaskbar = $false
    $form.TopMost = $true
    $form.Font = $script:DiagFonts['Ui']
    $form.BackColor = $palette['Bg']

    [void](New-DiagLabel -Parent $form -X 20 -Y 16 -W 360 -H 22 -Text ((Get-UiText 'ShareSignInPrompt') -f $Root))
    [void](New-DiagLabel -Parent $form -Font 'UiSemi' -Fore 'Text2' -X 20 -Y 46 -W 360 -H 20 -Text (Get-UiText 'SignInUser'))
    $userBox = New-DiagField -Parent $form -X 20 -Y 68 -W 360
    [void](New-DiagLabel -Parent $form -Fore 'Text3' -X 20 -Y 100 -W 360 -H 20 -Text (Get-UiText 'SignInUserHint'))
    [void](New-DiagLabel -Parent $form -Font 'UiSemi' -Fore 'Text2' -X 20 -Y 128 -W 360 -H 20 -Text (Get-UiText 'SignInPassword'))
    $passwordBox = New-DiagField -Parent $form -X 20 -Y 150 -W 360 -Password
    $errorLabel = New-DiagLabel -Parent $form -Fore 'ErrFg' -X 20 -Y 186 -W 360 -H 22
    $signInButton = New-DiagButton -Parent $form -X 172 -Y 220 -W 100 -H 32 -Primary
    $signInButton.Text = Get-UiText 'BtnSignIn'
    $cancelButton = New-DiagButton -Parent $form -X 280 -Y 220 -W 100 -H 32
    $cancelButton.Text = Get-UiText 'BtnCancel'
    $cancelButton.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.ClientSize = New-Object System.Drawing.Size(400, 268)
    $form.AcceptButton = $signInButton
    $form.CancelButton = $cancelButton
    $form.ActiveControl = $userBox
    $form.Tag = @{ UserBox = $userBox; PasswordBox = $passwordBox; ErrorLabel = $errorLabel }

    # The handlers never write the text of the boxes anywhere.
    $signInButton.Add_Click({
            try {
                $state = $this.FindForm().Tag
                if ($state.UserBox.Text.Trim().Length -eq 0 -or $state.PasswordBox.Text.Length -eq 0) {
                    $state.ErrorLabel.Text = Get-UiText 'SignInMissing'
                    return
                }
                $this.FindForm().DialogResult = [System.Windows.Forms.DialogResult]::OK
            }
            catch { Save-DiagError $_ }
        })
    $userBox.Add_TextChanged({
            try { $this.FindForm().Tag.ErrorLabel.Text = '' }
            catch { Save-DiagError $_ }
        })
    $passwordBox.Add_TextChanged({
            try { $this.FindForm().Tag.ErrorLabel.Text = '' }
            catch { Save-DiagError $_ }
        })

    $credential = $null
    [void]$form.Handle
    Set-DiagTitleBar -Form $form -Dark ([bool]$palette['IsDark'])
    try {
        if ($form.ShowDialog($Owner) -eq [System.Windows.Forms.DialogResult]::OK) {
            $secure = New-Object System.Security.SecureString
            foreach ($char in $passwordBox.Text.ToCharArray()) { $secure.AppendChar($char) }
            $secure.MakeReadOnly()
            $credential = New-Object System.Management.Automation.PSCredential($userBox.Text.Trim(), $secure)
        }
    }
    finally {
        $userBox.Clear()
        $passwordBox.Clear()
        $form.Dispose()
    }
    return $credential
}

function Get-VerdictKey {
    param($Verdict)
    switch ($Verdict.Tone) {
        'error' { return 'ErrFg' }
        'warning' { return 'WarnFg' }
        'active' { return 'Accent' }
        'neutral' { return 'Text3' }
        default { return 'OkFg' }
    }
}

function New-DiagWindow {
    param(
        [string]$Title,
        [string]$Computer,
        [string]$Serial,
        [string]$Version,
        [string]$Author,
        $UpdateState,
        [string[]]$StepKeys,
        [string]$Theme = 'Vice',
        [bool]$Advanced = $false
    )
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    Initialize-DiagFonts
    Set-DiagPalette -Name $Theme
    Request-DiagDarkMode

    $form = New-Object System.Windows.Forms.Form
    $form.Text = '{0} {1} - {2} - {3} - {4}' -f $Title, $Version, (Get-DiagUpdateText -State $UpdateState -NoLink), $Author, $Computer
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::None
    $form.ClientSize = New-Object System.Drawing.Size(780, $script:DiagHeightSimple)
    $form.StartPosition = 'CenterScreen'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.TopMost = $true
    $form.Font = $script:DiagFonts['Ui']
    $form.BackColor = $script:Palette['Bg']

    # Header band with a 2 px accent line under it
    $header = New-DiagPanel -Parent $form -Back 'Card' -X 0 -Y 0 -W 780 -H 64
    [void](New-DiagLabel -Parent $header -Font 'Title' -Back 'Card' -Fore 'Text' -X 16 -Y 2 -W 400 -H 36 -Text $Title)
    $subLabel = New-DiagLabel -Parent $header -Font 'Ui' -Back 'Card' -Fore 'Text2' -X 18 -Y 38 -W 400 -H 22
    $versionLabel = New-DiagLabel -Parent $header -Font 'Ui' -Back 'Card' -Fore 'Text2' -X 424 -Y 8 -W 340 -H 22 -Align 'MiddleRight' -Text ('{0} {1} - {2}' -f (Get-UiText 'Version'), $Version, (Get-DiagUpdateText -State $UpdateState -NoLink))
    [void](New-DiagLabel -Parent $header -Font 'UiSemi' -Back 'Card' -Fore 'Text' -X 424 -Y 32 -W 340 -H 24 -Align 'MiddleRight' -Text ('{0} {1}' -f (Get-UiText 'By'), $Author))
    [void](New-DiagPanel -Parent $form -Back 'Accent' -X 0 -Y 64 -W 780 -H 2)

    # Left column: setup progress as on the Enrollment Status Page. The rows are created once and filled by Update-DiagSetup.
    [void](New-DiagLabel -Parent $form -Font 'UiSemi' -Fore 'Text3' -X 16 -Y 78 -W 290 -H 20 -Text (Get-UiText 'SetupProgress'))
    $groupRows = @()
    for ($i = 0; $i -lt 3; $i++) {
        $glyph = New-DiagLabel -Parent $form -Font 'Ui' -Fore 'Text3' -X 16 -Y 102 -W 20 -H 20 -Align 'TopCenter'
        $name = New-DiagLabel -Parent $form -Font 'Ui' -Fore 'Text3' -X 40 -Y 102 -W 266 -H 20 -Align 'TopLeft'
        $glyph.AutoEllipsis = $false
        $groupRows += @{ Glyph = $glyph; Name = $name }
    }
    $stepRows = @()
    for ($i = 0; $i -lt 5; $i++) {
        $glyph = New-DiagLabel -Parent $form -Font 'Ui' -Fore 'Text3' -X 36 -Y 102 -W 20 -H 20 -Align 'TopCenter'
        $name = New-DiagLabel -Parent $form -Font 'Ui' -Fore 'Text3' -X 60 -Y 102 -W 246 -H 20 -Align 'TopLeft'
        $glyph.AutoEllipsis = $false
        $glyph.Visible = $false
        $name.Visible = $false
        $stepRows += @{ Glyph = $glyph; Name = $name }
    }

    # Right column: verdict card, then the steps to take. Update-DiagView sizes them to the text.
    $verdictCard = New-DiagPanel -Parent $form -Back 'Card' -X 318 -Y 78 -W 446 -H 64
    $verdictBar = New-DiagPanel -Parent $verdictCard -Back 'Text3' -X 0 -Y 0 -W 6 -H 64
    $verdictHeadline = New-DiagLabel -Parent $verdictCard -Font 'Headline' -Back 'Card' -Fore 'Text' -X 20 -Y 8 -W 416 -H 26
    $verdictBox = New-DiagTextBox -Parent $verdictCard -Back 'Card' -Border 'Card' -X 14 -Y 34 -W 428 -H 20
    $verdictFrame = $verdictBox.Parent.Parent
    $stepsHeading = New-DiagLabel -Parent $form -Font 'UiSemi' -Fore 'Text' -X 318 -Y 150 -W 446 -H 20
    $stepsBox = New-DiagTextBox -Parent $form -X 318 -Y 172 -W 446 -H 180
    $stepsFrame = $stepsBox.Parent.Parent

    # Progress bar and status line
    $progressTrack = New-DiagPanel -Parent $form -Back 'CardAlt' -X 16 -Y 360 -W 748 -H 8
    $progressFill = New-DiagPanel -Parent $progressTrack -Back 'Accent' -X 0 -Y 0 -W 0 -H 8
    $status = New-DiagLabel -Parent $form -Font 'Ui' -Fore 'Text3' -X 16 -Y 372 -W 748 -H 22

    # Buttons, placed by Set-DiagButtonLayout
    $buttons = @{}
    foreach ($key in 'Copy', 'Toggle', 'SendLogs', 'Rerun', 'Close') {
        $buttons[$key] = New-DiagButton -Parent $form -X 16 -Y 402 -W 100 -H 32 -Primary:($key -eq 'Copy')
    }
    foreach ($key in 'Copy', 'SendLogs', 'Rerun') { $buttons[$key].Enabled = $false }
    $buttons['Copy'].Text = Get-UiText 'BtnCopy'
    $buttons['Toggle'].Text = Get-UiText 'BtnShowDetails'
    $buttons['SendLogs'].Text = Get-UiText 'BtnSendLogs'
    $buttons['Rerun'].Text = Get-UiText 'BtnRerun'
    $buttons['Close'].Text = Get-UiText 'BtnClose'

    # Details area below the buttons, shown when the form grows: deployment facts, findings, the selected finding and the log
    $details = New-DiagPanel -Parent $form -Back 'Bg' -X 0 -Y $script:DiagHeightSimple -W 780 -H ($script:DiagHeightFull - $script:DiagHeightSimple)
    $details.Visible = $false
    $details.AutoScroll = $true
    Add-DiagThemeHook -Control $details
    $details.AutoScrollMinSize = New-Object System.Drawing.Size(0, ($script:DiagHeightFull - $script:DiagHeightSimple))
    [void](New-DiagLabel -Parent $details -Font 'UiSemi' -Fore 'Text' -X 16 -Y 4 -W 300 -H 26 -Text (Get-UiText 'Deployment'))
    $buttons['OpenReport'] = New-DiagButton -Parent $details -X 430 -Y 4 -W 150 -H 26
    $buttons['AllDetails'] = New-DiagButton -Parent $details -X 588 -Y 4 -W 150 -H 26
    $buttons['OpenReport'].Text = Get-UiText 'BtnOpenReport'
    $buttons['AllDetails'].Text = Get-UiText 'BtnAllDetails'
    $buttons['OpenReport'].Enabled = $false
    $buttons['AllDetails'].Enabled = $false
    $facts = New-DiagTextBox -Parent $details -Rich -X 16 -Y 32 -W 730 -H 112
    $facts.ScrollBars = 'Vertical'

    $strip = New-DiagPanel -Parent $details -Back 'Header' -X 16 -Y 150 -W 730 -H 20
    foreach ($entry in @(@{ Key = 'ColSeverity'; X = 9; W = 70 }, @{ Key = 'ColArea'; X = 89; W = 90 }, @{ Key = 'ColFinding'; X = 189; W = 520 })) {
        [void](New-DiagLabel -Parent $strip -Font 'SmallSemi' -Back 'Header' -Fore 'Text3' -X $entry.X -Y 0 -W $entry.W -H 20 -Text (Get-UiText $entry.Key))
    }
    # Five whole rows: the row height is set by the image list, and the frame is exactly five rows plus its border.
    $listFrame = New-DiagPanel -Parent $details -Back 'Divider' -X 16 -Y 170 -W 730 -H (5 * $script:DiagRowHeight + 2)
    $listFrame.Padding = New-Object System.Windows.Forms.Padding(1)
    $list = New-Object System.Windows.Forms.ListView
    $list.Dock = 'Fill'
    $list.BorderStyle = 'None'
    $list.View = 'Details'
    $list.HeaderStyle = 'None'
    $list.FullRowSelect = $true
    $list.HideSelection = $false
    $list.MultiSelect = $false
    $list.ShowItemToolTips = $true
    $list.OwnerDraw = $true
    $list.Font = $script:DiagFonts['Ui']
    $list.BackColor = $script:Palette['Card']
    $list.ForeColor = $script:Palette['Text2']
    $rowImages = New-Object System.Windows.Forms.ImageList
    $rowImages.ImageSize = New-Object System.Drawing.Size(1, $script:DiagRowHeight)
    $list.SmallImageList = $rowImages
    [void]$list.Columns.Add('', 80)
    [void]$list.Columns.Add('', 100)
    [void]$list.Columns.Add('', 528)
    Enable-DiagDoubleBuffer -Control $list
    Add-DiagThemeHook -Control $list
    $list.Add_DrawItem($script:DrawFindingItem)
    $list.Add_DrawSubItem($script:DrawFindingCell)
    $list.Add_SelectedIndexChanged({
            $state = $this.FindForm().Tag
            if ($state -and $this.SelectedItems.Count -gt 0) { Set-DiagBoxText -Box $state.Detail -Text ([string]$this.SelectedItems[0].Tag['Detail']) }
        })
    [void]$listFrame.Controls.Add($list)
    $detail = New-DiagTextBox -Parent $details -X 16 -Y 288 -W 360 -H 76
    $log = New-DiagTextBox -Parent $details -Font 'Mono' -Back 'Field' -Fore 'Text2' -Border 'FieldStroke' -X 384 -Y 288 -W 362 -H 76

    $form.CancelButton = $buttons['Close']
    $form.ActiveControl = $buttons['Close']
    $buttons['Close'].Add_Click({ $this.FindForm().Close() })
    $buttons['Copy'].Add_Click({ Copy-DiagTicket -Ui ($this.FindForm().Tag) })
    $buttons['Toggle'].Add_Click({
            $state = $this.FindForm().Tag
            Set-DiagDetails -Ui $state -Visible (-not $state.DetailsVisible)
        })
    $buttons['SendLogs'].Add_Click({
            try { Start-DiagSend -Ui ($this.FindForm().Tag) }
            catch {
                Save-DiagError $_
                try {
                    $state = $this.FindForm().Tag
                    if ($null -eq $state.Job) { Enable-DiagJobButtons -Ui $state }
                }
                catch { }
            }
        })
    $buttons['Rerun'].Add_Click({ Start-DiagRerun -Ui ($this.FindForm().Tag) })
    $buttons['OpenReport'].Add_Click({
            $state = $this.FindForm().Tag
            $state.Form.TopMost = $false
            try { Start-Process $state.HtmlPath -ErrorAction Stop }
            catch { Add-DiagLog $state (Get-UiText 'LogOpenFailed') }
        })
    $buttons['AllDetails'].Add_Click({
            $state = $this.FindForm().Tag
            try {
                $state.Report['Findings'] = @(Get-FindingRows -Findings $state.Findings -Language $script:Lang)
                Show-ReportWindow -Report $state.Report -Titles $state.Titles -Owner $state.Form
            }
            catch { Add-DiagLog $state ([string]$_.Exception.Message) }
        })

    # One timer follows both the check worker and the log job
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 100
    $timer.Add_Tick({
            $state = $this.Tag
            if ($state -isnot [hashtable]) { return }
            Update-DiagWorker -Ui $state
            if ($state.Rerun -and $state.WorkerFinished) { Complete-DiagRerun -Ui $state }
            Update-DiagJob -Ui $state
            Update-DiagUpdateView -Ui $state
            if ($null -eq $state.Worker -and $null -eq $state.Job -and $state.UpdateApplied) { $this.Stop() }
        })
    $form.Add_FormClosed({
            $state = $this.Tag
            if ($state -is [hashtable]) {
                if ($state.Timer) {
                    $state.Timer.Stop()
                    $state.Timer.Dispose()
                    $state.Timer = $null
                }
                Stop-DiagRunspace -Ui $state -Name 'Worker'
                Stop-DiagRunspace -Ui $state -Name 'Job'
                foreach ($item in $state.Tip, $state.RowImages) { if ($item) { $item.Dispose() } }
            }
        })

    $window = @{
        Form = $form; Computer = $Computer; Serial = $Serial
        Title = $Title; Version = $Version; Author = $Author; Update = $UpdateState; UpdateApplied = $false; VersionLabel = $versionLabel
        SubLabel = $subLabel; Buttons = $buttons; SharePath = ''
        StepKeys = $StepKeys; Tip = (New-Object System.Windows.Forms.ToolTip); RowImages = $rowImages
        StepStates = [string[]](@('pending') * @($StepKeys).Count); StepCounts = [int[]](@(0) * @($StepKeys).Count); ActiveIndex = -1
        GroupRows = $groupRows; StepRows = $stepRows; Pending = (Get-SetupProgress -Values $null); Progress = $null
        VerdictCard = $verdictCard; VerdictBar = $verdictBar; VerdictHeadline = $verdictHeadline; VerdictFrame = $verdictFrame; VerdictBox = $verdictBox
        StepsHeading = $stepsHeading; StepsFrame = $stepsFrame; StepsBox = $stepsBox
        ProgressTrack = $progressTrack; ProgressFill = $progressFill; Status = $status
        DetailsPanel = $details; DetailsVisible = $false; Facts = $facts; List = $list; Detail = $detail; Log = $log
        Done = $false; Findings = @(); Report = $null; Titles = $null
        HtmlPath = $null; JsonPath = $null; TxtPath = $null; OutputPath = $null; BaseName = $null
        ZipPath = $null; UploadUrl = $null; UploadTarget = $null; ErrorCount = 0; WarningCount = 0; InfoCount = 0
        Timer = $timer; Worker = $null; WorkerFinished = $false; WorkerResult = $null; WorkerError = ''; DeviceApplied = $false
        Job = $null; Rerun = $false; PrevStates = $null; WorkerParameters = $null; UploadCheck = $null
    }
    $form.Tag = $window
    $timer.Tag = $window

    Set-DiagButtonLayout -Ui $window
    Update-DiagView -Ui $window
    if ($Advanced) { Set-DiagDetails -Ui $window -Visible $true }
    $form.Show()
    [System.Windows.Forms.Application]::DoEvents()
    Set-DiagTitleBar -Form $form -Dark ([bool]$script:Palette['IsDark'])
    Update-DiagUpdateView -Ui $window
    return $window
}

# Each button is as wide as its text needs, and the leftover width of the 748 px row is shared equally.
function Set-DiagButtonLayout {
    param($Ui)
    $keys = @('Copy', 'Toggle', 'SendLogs', 'Rerun', 'Close')
    $gap = 8
    $widths = @()
    $total = 0
    foreach ($key in $keys) {
        $button = $Ui.Buttons[$key]
        $texts = @($button.Text)
        if ($key -eq 'Toggle') { $texts = @((Get-UiText 'BtnShowDetails'), (Get-UiText 'BtnHideDetails')) }
        $wide = 0
        foreach ($text in $texts) { $wide = [math]::Max($wide, [System.Windows.Forms.TextRenderer]::MeasureText($text, $button.Font).Width) }
        $widths += [math]::Max(72, $wide + 28)
        $total += $widths[-1]
    }
    $free = 748 - $gap * ($keys.Count - 1)
    $share = [int][math]::Floor(($free - $total) / $keys.Count)
    $rest = $free - $total - $share * $keys.Count
    if ($share -lt 0) {
        $share = 0
        $widths = @([int][math]::Floor($free / $keys.Count)) * $keys.Count
        $rest = $free - $widths[0] * $keys.Count
    }
    $x = 16
    for ($i = 0; $i -lt $keys.Count; $i++) {
        $width = $widths[$i] + $share
        if ($i -eq $keys.Count - 1) { $width += $rest }
        $Ui.Buttons[$keys[$i]].SetBounds($x, 402, $width, 32)
        $x += $width + $gap
    }
}

function Set-DiagDetails {
    param($Ui, [bool]$Visible)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.DetailsVisible = $Visible
    $area = [System.Windows.Forms.Screen]::FromControl($Ui.Form).WorkingArea
    $height = $script:DiagHeightSimple
    $key = 'BtnShowDetails'
    if ($Visible) {
        # On a low screen the details get less height and scroll.
        $chrome = $Ui.Form.Height - $Ui.Form.ClientSize.Height
        $height = [math]::Max($script:DiagHeightSimple + 150, [math]::Min($script:DiagHeightFull, $area.Height - $chrome))
        $Ui.DetailsPanel.Height = $height - $script:DiagHeightSimple
        $key = 'BtnHideDetails'
    }
    $Ui.DetailsPanel.Visible = $Visible
    $Ui.Form.ClientSize = New-Object System.Drawing.Size(780, $height)
    if ($Ui.Form.Bottom -gt $area.Bottom) { $Ui.Form.Top = [math]::Max($area.Top, $area.Bottom - $Ui.Form.Height) }
    $Ui.Buttons['Toggle'].Text = Get-UiText $key
    if ($Visible) {
        foreach ($box in $Ui.Detail, $Ui.Log) { Update-DiagScroll -Box $box }
    }
    Show-DiagPaintError -Ui $Ui
}

function Update-DiagSubtitle {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.SubLabel.Text = '{0}   {1}: {2}' -f $Ui.Computer, (Get-UiText 'SerialNumber'), $Ui.Serial
}

function Update-DiagDevice {
    param($Ui, $Device)
    if ($Ui.Form.IsDisposed) { return }
    $serial = Get-DeviceValue $Device 'SerialNumber'
    if ($serial) { $Ui.Serial = $serial }
    Update-DiagSubtitle -Ui $Ui
}

# Height of a row of the left column: long text wraps, at most two lines.
function Get-DiagRowHeight {
    param($Row, [string]$Text)
    $measured = Get-DiagTextHeight -Text $Text -Font $Row.Name.Font -Width ($Row.Name.Width - 6)
    return [math]::Min(38, [math]::Max(20, $measured + 4))
}

function Set-DiagSetupRow {
    param($Row, [string]$State, [string]$Text, [int]$Y, [int]$Height, $Tip)
    $style = Get-SetupStyle $State
    $Row.Glyph.Text = $style.Glyph
    $Row.Glyph.ForeColor = $script:Palette[$style.Key]
    $Row.Glyph.SetBounds($Row.Glyph.Left, $Y, $Row.Glyph.Width, 20)
    $Row.Name.Text = $Text
    $Row.Name.ForeColor = $script:Palette[$style.NameKey]
    $Row.Name.SetBounds($Row.Name.Left, $Y, $Row.Name.Width, $Height)
    $Tip.SetToolTip($Row.Name, $Text)
    $Row.Glyph.Visible = $true
    $Row.Name.Visible = $true
}

# The left column: the three groups of the Enrollment Status Page. Only the failed group, or else the running one, shows its steps.
function Update-DiagSetup {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $progress = $Ui.Progress
    if (-not $Ui.Done -or $null -eq $progress) { $progress = $Ui.Pending }
    foreach ($row in @($Ui.GroupRows) + @($Ui.StepRows)) {
        $row.Glyph.Visible = $false
        $row.Name.Visible = $false
    }
    $expand = @($progress.Groups) | Where-Object { $_.State -eq 'failed' } | Select-Object -First 1
    if (-not $expand) { $expand = @($progress.Groups) | Where-Object { $_.State -eq 'running' } | Select-Object -First 1 }
    $limit = 356
    $y = 102
    $groupIndex = 0
    $stepIndex = 0
    foreach ($group in @($progress.Groups)) {
        if ($null -eq $group -or $groupIndex -ge @($Ui.GroupRows).Count) { continue }
        $row = $Ui.GroupRows[$groupIndex]
        $groupText = [string]$group.Name
        if ($group.State -eq 'skipped') { $groupText = '{0} ({1})' -f $group.Name, (Get-UiText 'StateSkipped') }
        $height = Get-DiagRowHeight -Row $row -Text $groupText
        if ($y + $height -gt $limit) { break }
        Set-DiagSetupRow -Row $row -State $group.State -Text $groupText -Y $y -Height $height -Tip $Ui.Tip
        $y += $height + 2
        $groupIndex++
        if (-not $expand -or $group.Key -ne $expand.Key) { continue }
        foreach ($step in @($group.Steps)) {
            if ($stepIndex -ge @($Ui.StepRows).Count) { break }
            $text = [string]$step.Name
            if ($step.Detail) { $text = '{0} ({1})' -f $step.Name, $step.Detail }
            $row = $Ui.StepRows[$stepIndex]
            $height = Get-DiagRowHeight -Row $row -Text $text
            if ($y + $height -gt $limit) { break }
            Set-DiagSetupRow -Row $row -State $step.State -Text $text -Y $y -Height $height -Tip $Ui.Tip
            $y += $height + 2
            $stepIndex++
        }
    }
}

function Update-DiagProgress {
    param($Ui)
    $total = [math]::Max(1, @($Ui.StepKeys).Count)
    $completed = 0
    foreach ($state in $Ui.StepStates) {
        if ($state -ne 'pending' -and $state -ne 'active') { $completed++ }
    }
    $Ui.ProgressFill.Width = [int][math]::Floor($Ui.ProgressTrack.Width * $completed / $total)
}

function Update-DiagStatus {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    if ($Ui.Done) {
        $Ui.Status.Text = (Get-UiText 'StatusDone') -f @($Ui.StepKeys).Count, $Ui.ErrorCount, $Ui.WarningCount, $Ui.InfoCount
    }
    elseif ($Ui.ActiveIndex -ge 0) {
        $Ui.Status.Text = (Get-UiText 'StatusChecking') -f (Get-UiText $Ui.StepKeys[$Ui.ActiveIndex])
    }
    else {
        $Ui.Status.Text = Get-UiText 'StatusStarting'
    }
}

# The live part of the window: progress bar and status line.
function Update-DiagRunView {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    Update-DiagProgress -Ui $Ui
    Update-DiagStatus -Ui $Ui
}

function Update-DiagFindings {
    param($Ui)
    $lang = $script:Lang
    $list = $Ui.List
    $list.BeginUpdate()
    $list.Items.Clear()
    if ($Ui.Done) {
        foreach ($finding in @($Ui.Findings)) {
            if ($null -eq $finding) { continue }
            $text = Get-FindingText -Finding $finding -Language $lang
            $item = New-Object System.Windows.Forms.ListViewItem((Get-UiText ('Sev' + $finding.Severity) $lang))
            [void]$item.SubItems.Add([string]$finding.Area)
            [void]$item.SubItems.Add($text.Message)
            $detailText = $text.Message
            if (@($text.Steps).Count -gt 0) { $detailText = $detailText + "`r`n`r`n" + (Format-NumberedSteps $text.Steps) }
            $item.Tag = @{ Severity = [string]$finding.Severity; Detail = $detailText }
            $item.ToolTipText = $text.Message
            [void]$list.Items.Add($item)
        }
    }
    $list.EndUpdate()
    $detailText = ''
    if ($Ui.Done -and $list.Items.Count -eq 0) { $detailText = Get-UiText 'NoFindings' $lang }
    elseif ($Ui.Done) { $detailText = Get-UiText 'SelectFinding' $lang }
    Set-DiagBoxText -Box $Ui.Detail -Text $detailText
}

# Everything that depends on the results: left column, verdict, steps to take, deployment facts and the findings list.
function Update-DiagView {
    param($Ui)
    if ($null -eq $Ui -or $Ui.Form.IsDisposed) { return }
    $lang = $script:Lang
    $Ui.Form.SuspendLayout()
    try {
        Update-DiagSubtitle -Ui $Ui
        Update-DiagRunView -Ui $Ui
        Update-DiagSetup -Ui $Ui

        $headline = Get-UiText 'Running' $lang
        $message = ''
        $barKey = 'Text3'
        $headlineKey = 'Text'
        $stepList = @()
        $deployment = $null
        if ($Ui.Done) {
            if ($null -ne $Ui.Report) { $deployment = $Ui.Report['Deployment'] }
            $verdict = Get-Verdict -Findings $Ui.Findings -Progress $Ui.Progress -Report $Ui.Report -Language $lang
            $headline = $verdict.Headline
            $message = $verdict.Message
            $barKey = Get-VerdictKey $verdict
            $headlineKey = $barKey
            $stepList = @($verdict.Steps)
        }
        $Ui.VerdictBar.BackColor = $script:Palette[$barKey]
        $Ui.VerdictHeadline.ForeColor = $script:Palette[$headlineKey]
        $Ui.VerdictHeadline.Text = $headline

        # The card grows with the message. The message and the steps share the column; the one that does not fit scrolls.
        $stepsText = Format-NumberedSteps $stepList
        $messageNeed = Get-DiagBoxHeight -Text $message -Font $script:DiagFonts['Ui'] -FrameWidth 428
        $stepsNeed = Get-DiagBoxHeight -Text $stepsText -Font $script:DiagFonts['Ui'] -FrameWidth 446
        # Column height 274 (y 78 to 352) less the card (frame at y 34, 8 px below it); with steps also the heading and gaps (30).
        $space = 232
        $messageHeight = $messageNeed
        if ($stepsNeed -gt 0) {
            $space = 202
            $reserve = [math]::Max(44, [math]::Min($stepsNeed, [math]::Max(80, $space - $messageNeed)))
            $messageHeight = [math]::Min($messageNeed, $space - $reserve)
        }
        $messageHeight = [math]::Max(20, [math]::Min($messageHeight, $space))
        $cardHeight = [math]::Max(64, 42 + $messageHeight)
        $Ui.VerdictFrame.Height = $messageHeight
        $Ui.VerdictCard.Height = $cardHeight
        $Ui.VerdictBar.Height = $cardHeight
        Set-DiagBoxText -Box $Ui.VerdictBox -Text $message
        $top = 78 + $cardHeight + 8
        $Ui.StepsHeading.Top = $top
        $Ui.StepsFrame.SetBounds(318, ($top + 22), 446, [math]::Max(40, 352 - ($top + 22)))
        $hasSteps = ($stepList.Count -gt 0)
        $Ui.StepsHeading.Text = Get-UiText 'DoNow' $lang
        $Ui.StepsHeading.Visible = $hasSteps
        $Ui.StepsFrame.Visible = $hasSteps
        Set-DiagBoxText -Box $Ui.StepsBox -Text $stepsText

        Set-DiagFacts -Box $Ui.Facts -Facts $deployment
        Update-DiagFindings -Ui $Ui
    }
    finally { $Ui.Form.ResumeLayout($true) }
    Show-DiagPaintError -Ui $Ui
}

function Reset-DiagRun {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    for ($i = 0; $i -lt $Ui.StepStates.Length; $i++) {
        $Ui.StepStates[$i] = 'pending'
        $Ui.StepCounts[$i] = 0
    }
    $Ui.ActiveIndex = -1
    Update-DiagRunView -Ui $Ui
}

function Start-DiagRunspace {
    param([string]$ScriptPath, [hashtable]$Parameters)
    $ps = [powershell]::Create()
    try {
        [void]$ps.AddCommand($ScriptPath)
        foreach ($name in $Parameters.Keys) { [void]$ps.AddParameter($name, $Parameters[$name]) }
        $handle = $ps.BeginInvoke()
    }
    catch {
        $ps.Dispose()
        throw
    }
    return @{ Ps = $ps; Handle = $handle }
}

# Stops the worker or the job named in the window state. Safe to call when nothing runs.
function Stop-DiagRunspace {
    param($Ui, [string]$Name)
    if ($null -eq $Ui) { return }
    $run = $Ui[$Name]
    if ($null -eq $run) { return }
    $Ui[$Name] = $null
    $running = $false
    try { $running = ([string]$run.Ps.InvocationStateInfo.State -eq 'Running') } catch { }
    if ($running) {
        # Asynchronous stop, and no Dispose: both would block until the current command returns.
        try { [void]$run.Ps.BeginStop($null, $null) } catch { }
        return
    }
    try { $run.Ps.Dispose() } catch { }
}

# Runs the checks in a second runspace (this script with -WorkerState) and follows its progress with the timer.
function Start-DiagWorker {
    param($Ui, [string]$ScriptPath, [hashtable]$Parameters)
    $sync = [hashtable]::Synchronized(@{
            Done = $false; Error = ''; States = $null; StepCounts = $null; DeviceInfo = $null; Result = $null
        })
    $Parameters['WorkerState'] = $sync
    $run = Start-DiagRunspace -ScriptPath $ScriptPath -Parameters $Parameters
    $run['Sync'] = $sync
    $Ui.Worker = $run
    $Ui.WorkerFinished = $false
    $Ui.WorkerResult = $null
    $Ui.WorkerError = ''
    $Ui.Timer.Start()
}

# Called by the timer. Reads the shared hashtable, updates the view, never throws.
function Update-DiagWorker {
    param($Ui)
    try {
        $worker = $Ui.Worker
        if ($null -eq $worker -or $Ui.WorkerFinished) { return }
        if ($Ui.Form.IsDisposed) {
            Stop-DiagRunspace -Ui $Ui -Name 'Worker'
            return
        }
        $sync = $worker.Sync
        # Read in this order: when the worker has ended, its last states and its Done flag are already visible.
        $ended = ([string]$worker.Ps.InvocationStateInfo.State -in 'Failed', 'Stopped', 'Completed')
        $finished = [bool]$sync['Done']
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
        $device = $sync['DeviceInfo']
        if ($null -ne $device -and -not $Ui.DeviceApplied) {
            $Ui.DeviceApplied = $true
            Update-DiagDevice -Ui $Ui -Device $device
        }
        if ($changed) { Update-DiagRunView -Ui $Ui }
        Show-DiagPaintError -Ui $Ui
        if ($finished) {
            if ($sync['Error']) { $Ui.WorkerError = [string]$sync['Error'] }
            else { $Ui.WorkerResult = $sync['Result'] }
            $Ui.WorkerFinished = $true
        }
        elseif ($ended) {
            $Ui.WorkerError = 'The worker ended without a result.'
            $Ui.WorkerFinished = $true
        }
    }
    catch {
        $Ui.WorkerError = [string]$_.Exception.Message
        $Ui.WorkerFinished = $true
    }
}

# The one place where finished results are shown, for the worker path and the in-thread path.
function Show-DiagResults {
    param($Ui, $Report, $Titles, $Findings, $Progress, [string]$HtmlPath, [string]$JsonPath, [string]$TxtPath, [string]$OutputPath, [string]$BaseName, [string]$UploadAddress, $UploadCheck)
    if ($Ui.Form.IsDisposed) { return }
    Update-DiagUpdateView -Ui $Ui
    $errors = 0
    $warnings = 0
    $notes = 0
    foreach ($finding in @($Findings)) {
        if ($null -eq $finding) { continue }
        if ($finding.Severity -eq 'Error') { $errors++ }
        elseif ($finding.Severity -eq 'Warning') { $warnings++ }
        else { $notes++ }
    }
    $Ui.Report = $Report
    $Ui.Titles = $Titles
    $Ui.Findings = @($Findings)
    $Ui.Progress = $Progress
    $Ui.HtmlPath = $HtmlPath
    $Ui.JsonPath = $JsonPath
    $Ui.TxtPath = $TxtPath
    $Ui.OutputPath = $OutputPath
    $Ui.BaseName = $BaseName
    $Ui.ErrorCount = $errors
    $Ui.WarningCount = $warnings
    $Ui.InfoCount = $notes
    for ($i = 0; $i -lt $Ui.StepStates.Length; $i++) {
        if ($Ui.StepStates[$i] -eq 'pending' -or $Ui.StepStates[$i] -eq 'active') { $Ui.StepStates[$i] = 'done' }
    }
    $Ui.Done = $true
    Update-DiagView -Ui $Ui

    $reportExists = ($HtmlPath -and (Test-Path -LiteralPath $HtmlPath))
    if ($reportExists) { Add-DiagLog $Ui ((Get-UiText 'LogReport') -f $HtmlPath) }
    if ($TxtPath -and (Test-Path -LiteralPath $TxtPath)) { Add-DiagLog $Ui ((Get-UiText 'LogTicketFile') -f $TxtPath) }
    if ($Ui.Form.IsDisposed) { return }
    $Ui.Buttons['OpenReport'].Enabled = [bool]$reportExists
    $Ui.Buttons['AllDetails'].Enabled = $true
    $Ui.Buttons['Copy'].Enabled = $true
    $Ui.Buttons['SendLogs'].Enabled = $true
    $Ui.Buttons['Rerun'].Enabled = [bool]$Ui.WorkerParameters
    $Ui.UploadCheck = $UploadCheck
    if ($UploadCheck -and $UploadCheck.Ok) {
        $Ui.UploadUrl = $UploadAddress
        $Ui.UploadTarget = $UploadCheck.Target
    }
    elseif ($UploadCheck) {
        Add-DiagLog $Ui ((Get-UiText 'LogUploadRejected') -f (Get-UiText $UploadCheck.Reason))
    }
    Show-DiagPaintError -Ui $Ui
}

# Runs the checks again from the window. The previous result comes back if the new run fails.
function Start-DiagRerun {
    param($Ui)
    if ($Ui.Form.IsDisposed -or -not $Ui.Done -or $null -ne $Ui.Worker -or $null -ne $Ui.Job -or -not $Ui.WorkerParameters) { return }
    foreach ($key in 'Copy', 'SendLogs', 'Rerun', 'OpenReport', 'AllDetails') { $Ui.Buttons[$key].Enabled = $false }
    $Ui.PrevStates = $Ui.StepStates.Clone()
    $Ui.Done = $false
    $Ui.Rerun = $true
    $Ui.DeviceApplied = $false
    $Ui.WorkerResult = $null
    $Ui.WorkerError = ''
    $Ui.WorkerFinished = $false
    Reset-DiagRun -Ui $Ui
    Update-DiagView -Ui $Ui
    Add-DiagLog $Ui (Get-UiText 'LogRerun') -NoDoEvents
    try { Start-DiagWorker -Ui $Ui -ScriptPath $script:SelfPath -Parameters $Ui.WorkerParameters }
    catch {
        $Ui.WorkerError = [string]$_.Exception.Message
        Complete-DiagRerun -Ui $Ui
    }
}

# Called by the timer when the worker of a second run has finished. Never throws.
function Complete-DiagRerun {
    param($Ui)
    try {
        $Ui.Rerun = $false
        $result = $Ui.WorkerResult
        Stop-DiagRunspace -Ui $Ui -Name 'Worker'
        if ($Ui.Form.IsDisposed) { return }
        if ($result) {
            $Ui.ZipPath = $null
            $check = $null
            if ($Ui.UploadUrl) { $check = $Ui.UploadCheck }
            Show-DiagResults -Ui $Ui -Report $result['Report'] -Titles $result['Titles'] -Findings @($result['Findings']) -Progress $result['Progress'] -HtmlPath $result['HtmlPath'] -JsonPath $result['JsonPath'] -TxtPath $result['TxtPath'] -OutputPath $Ui.OutputPath -BaseName $result['BaseName'] -UploadAddress $Ui.UploadUrl -UploadCheck $check
            return
        }
        Add-DiagLog $Ui ((Get-UiText 'LogRerunFailed') -f $Ui.WorkerError) -NoDoEvents
        for ($i = 0; $i -lt $Ui.StepStates.Length; $i++) { $Ui.StepStates[$i] = $Ui.PrevStates[$i] }
        $Ui.Done = $true
        Update-DiagView -Ui $Ui
        foreach ($key in 'Copy', 'SendLogs', 'AllDetails', 'Rerun') { $Ui.Buttons[$key].Enabled = $true }
        $Ui.Buttons['OpenReport'].Enabled = [bool]($Ui.HtmlPath -and (Test-Path -LiteralPath $Ui.HtmlPath))
    }
    catch {
        try { Add-DiagLog $Ui ([string]$_.Exception.Message) -NoDoEvents } catch { }
    }
}

function Set-DiagStep {
    param($Ui, [int]$Index, [string]$State, [int]$FindingCount = 0)
    if ($Ui.Form.IsDisposed) { return }
    Update-DiagUpdateView -Ui $Ui
    $Ui.StepStates[$Index] = $State
    if ($State -eq 'active') { $Ui.ActiveIndex = $Index }
    else { $Ui.StepCounts[$Index] = $FindingCount }
    Update-DiagRunView -Ui $Ui
    [System.Windows.Forms.Application]::DoEvents()
}

function Add-DiagLog {
    param($Ui, [string]$Text, [switch]$NoDoEvents)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.Log.AppendText(('{0}  {1}' -f (Get-Date -Format 'HH:mm:ss'), $Text) + "`r`n")
    Update-DiagScroll -Box $Ui.Log
    $Ui.Log.SelectionStart = $Ui.Log.TextLength
    $Ui.Log.ScrollToCaret()
    if (-not $NoDoEvents) { [System.Windows.Forms.Application]::DoEvents() }
}

function Copy-DiagTicket {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    try {
        $text = Get-TicketText -Report $Ui.Report -Findings $Ui.Findings -Progress $Ui.Progress -ReportPath $Ui.HtmlPath -Language $script:Lang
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

# Checks a network share path. Returns Ok, a Ui text key in Reason, the normalised Path, the Root (\\server\share) and the SubPath.
function Test-SharePath {
    param([string]$Path)
    $result = @{ Ok = $false; Reason = 'SharePathFormat'; Path = ''; Root = ''; SubPath = '' }
    $text = ([string]$Path).Trim().Trim([char]34, [char]39).Trim().Replace('/', '\')
    if ($text.EndsWith('\')) { $text = $text.Substring(0, $text.Length - 1) }
    if ($text -match '^\\\\[?.]\\') { return $result }
    if (-not ($text -match '^\\\\([^\\]+)\\([^\\]+)((?:\\[^\\]+)*)$')) { return $result }
    $root = '\\' + $Matches[1] + '\' + $Matches[2]
    $subPath = $Matches[3]
    if ($text -match '[<>"|?*:`\[\]\x00-\x1F]') {
        $result.Reason = 'SharePathChars'
        return $result
    }
    if ($text.Length -gt 240) {
        $result.Reason = 'SharePathLong'
        return $result
    }
    foreach ($part in $text.Split('\')) {
        if ($part -match '^[. ]+$' -or $part -match '[. ]$') {
            $result.Reason = 'SharePathDots'
            return $result
        }
    }
    $result.Ok = $true
    $result.Reason = ''
    $result.Path = $text
    $result.Root = $root
    $result.SubPath = $subPath
    return $result
}

# The Win32 error code behind an exception, 0 when there is none.
function Get-ShareErrorCode {
    param($Exception)
    for ($ex = $Exception; $null -ne $ex; $ex = $ex.InnerException) {
        if ($ex -is [System.ComponentModel.Win32Exception]) { return [int]$ex.NativeErrorCode }
        $hresult = [int]$ex.HResult
        if ((($hresult -shr 16) -band 0x7FF) -eq 7) { return ($hresult -band 0xFFFF) }
    }
    return 0
}

# True when the share refused the account: access denied, wrong password, logon failure or a connection with other credentials.
function Test-ShareAccessError {
    param($Exception)
    for ($ex = $Exception; $null -ne $ex; $ex = $ex.InnerException) {
        if ($ex -is [System.UnauthorizedAccessException]) { return $true }
    }
    if ((Get-ShareErrorCode -Exception $Exception) -in 5, 86, 1219, 1272, 1326, 1327, 1330, 1331, 1385, 1909, 2202) { return $true }
    return ([string]$Exception.Message -match 'access is denied|logon failure|user name or password|network password|multiple connections')
}

# True when the error is a session to the server that already exists with other credentials (1219).
function Test-ShareSessionError {
    param($Exception)
    return ((Get-ShareErrorCode -Exception $Exception) -eq 1219 -or [string]$Exception.Message -match 'multiple connections')
}

# The IPv4 address of a server name, or an empty string when the name is already an address or does not resolve.
function Get-ShareServerAddress {
    param([string]$Server)
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($Server, [ref]$parsed)) { return '' }
    try {
        foreach ($address in [System.Net.Dns]::GetHostAddresses($Server)) {
            if ($address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { return $address.ToString() }
        }
    }
    catch { }
    return ''
}

# Creates the folder and copies the zip with .NET, so the path is used as it is. With a credential the
# share root is connected through a temporary drive for the copy only, and the drive is always removed again.
function Copy-DiagShareFile {
    param([string]$ZipPath, [string]$Root, [string]$SubPath, $Credential)
    $drive = ''
    try {
        if ($Credential) {
            $driveName = 'DiagVice' + (Get-Random -Minimum 1000 -Maximum 9999)
            [void](New-PSDrive -Name $driveName -PSProvider FileSystem -Root $Root -Credential $Credential -ErrorAction Stop)
            $drive = $driveName
        }
        $folder = $Root + $SubPath
        [void][System.IO.Directory]::CreateDirectory($folder)
        $target = [System.IO.Path]::Combine($folder, (Split-Path $ZipPath -Leaf))
        [System.IO.File]::Copy($ZipPath, $target, $true)
    }
    finally {
        if ($drive) { Remove-PSDrive -Name $drive -Force -ErrorAction SilentlyContinue }
    }
    return $target
}

# Copies the zip to the share and returns the full file path. When a session to the server already exists with
# another account, the copy is tried once more with the server address, which Windows keeps as a separate session.
function Copy-DiagToShare {
    param([string]$ZipPath, [string]$SharePath, $Credential)
    $check = Test-SharePath -Path $SharePath
    if (-not $check.Ok) { throw (Get-UiText $check.Reason) }
    try { return (Copy-DiagShareFile -ZipPath $ZipPath -Root $check.Root -SubPath $check.SubPath -Credential $Credential) }
    catch {
        if (-not $Credential -or -not (Test-ShareSessionError -Exception $_.Exception)) { throw }
    }
    $server = $check.Root.Substring(2).Split('\')[0]
    $address = Get-ShareServerAddress -Server $server
    if ($address) {
        $addressRoot = '\\' + $address + $check.Root.Substring(2 + $server.Length)
        try { return (Copy-DiagShareFile -ZipPath $ZipPath -Root $addressRoot -SubPath $check.SubPath -Credential $Credential) }
        catch { }
    }
    throw (Get-UiText 'ShareConnectionExists')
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
        if ($file -and (Test-Path -LiteralPath $file)) { Copy-Item $file $target -Force -ErrorAction Stop }
    }
    return $target
}

# Builds the log package. Runs in the job runspace; the job state carries the paths and the stage text.
function New-DiagZip {
    param([hashtable]$Job)
    $zip = [string]$Job['ZipPath']
    if ($zip -and (Test-Path -LiteralPath $zip)) { return $zip }
    $Job['Stage'] = Get-UiText 'LogCollecting'
    $folder = Join-Path $Job['OutputPath'] ($Job['BaseName'] + '-logs')
    Invoke-LogCollection -Folder $folder -Days ([int]$Job['Days']) | Out-Null
    $Job['Stage'] = Get-UiText 'JobZipping'
    foreach ($path in $Job['JsonPath'], $Job['HtmlPath'], $Job['TxtPath']) {
        if ($path -and (Test-Path -LiteralPath $path)) { Copy-Item $path $folder -Force -ErrorAction SilentlyContinue }
    }
    $zip = $folder + '.zip'
    Compress-Archive -Path (Join-Path $folder '*') -DestinationPath $zip -Force
    $Job['ZipPath'] = $zip
    return $zip
}

# Performs Collect, Usb, Share or Send. Runs in the job runspace (this script with -JobState), or in the
# window thread when no runspace could be created. Never throws; the outcome is written to the state.
# A share that refuses the account ends with NeedCredential, and the window asks for a sign-in.
function Invoke-DiagJob {
    param([hashtable]$Job)
    # The credential is used by this call only and leaves the shared state at once.
    $credential = $Job['Credential']
    $Job.Remove('Credential')
    try {
        $zip = @(New-DiagZip -Job $Job) | Select-Object -Last 1
        if ($Job['Action'] -eq 'Usb') {
            $Job['Stage'] = Get-UiText 'JobUsb'
            $Job['Result'] = [string](Copy-DiagToUsb -Files @($zip, $Job['TxtPath'], $Job['HtmlPath']))
        }
        elseif ($Job['Action'] -eq 'Share') {
            $Job['Stage'] = (Get-UiText 'LogSharing') -f $Job['SharePath']
            # A problem with the local file must never look like a share access problem.
            try { [System.IO.File]::OpenRead($zip).Dispose() }
            catch { throw ((Get-UiText 'ShareZipUnreadable') -f $_.Exception.Message) }
            try { $Job['Result'] = [string](Copy-DiagToShare -ZipPath $zip -SharePath $Job['SharePath'] -Credential $credential) }
            catch {
                if ($credential -or -not (Test-ShareAccessError -Exception $_.Exception)) { throw }
                $Job['Result'] = ''
                $Job['AccessError'] = [string]$_.Exception.Message
                $Job['NeedCredential'] = $true
            }
        }
        elseif ($Job['Action'] -eq 'Send') {
            $Job['Stage'] = (Get-UiText 'LogSending') -f $Job['UploadTarget']
            $Job['Result'] = [string](Send-DiagUpload -ZipPath $zip -Url $Job['UploadUrl'])
        }
    }
    catch { $Job['Error'] = Hide-UploadSecret ([string]$_.Exception.Message) }
    $Job['Done'] = $true
}

# Enables the buttons that a job disables.
function Enable-DiagJobButtons {
    param($Ui)
    if ($Ui.Form.IsDisposed) { return }
    $Ui.Buttons['SendLogs'].Enabled = $true
    $Ui.Buttons['Rerun'].Enabled = [bool]$Ui.WorkerParameters
}

# Asks where the logs go and starts that job.
function Start-DiagSend {
    param($Ui)
    if ($Ui.Form.IsDisposed -or $null -ne $Ui.Job) { return }
    $path = [string]$script:LastSharePath
    if (-not $path) { $path = [string]$Ui.SharePath }
    $target = ''
    if ($Ui.UploadUrl) { $target = [string]$Ui.UploadTarget }
    $choice = Show-SendDialog -Owner $Ui.Form -SharePath $path -UploadTarget $target -OutputPath ([string]$Ui.OutputPath)
    if ($null -eq $choice) { return }
    if ($choice.Action -eq 'Share') { $script:LastSharePath = $choice.SharePath }
    Start-DiagJob -Ui $Ui -Action $choice.Action -SharePath $choice.SharePath
}

function Start-DiagJob {
    param($Ui, [string]$Action, [string]$SharePath = '', $Credential = $null)
    if ($Ui.Form.IsDisposed -or $null -ne $Ui.Job) { return }
    if ($Action -eq 'Send') {
        if (-not $Ui.UploadUrl) { return }
        $check = Test-UploadUrl -Url $Ui.UploadUrl
        if (-not $check.Ok) {
            Add-DiagLog $Ui ((Get-UiText 'LogUploadRejected') -f (Get-UiText $check.Reason)) -NoDoEvents
            return
        }
    }
    foreach ($key in 'SendLogs', 'Rerun') { $Ui.Buttons[$key].Enabled = $false }
    $stage = ''
    if (-not ($Ui.ZipPath -and (Test-Path -LiteralPath $Ui.ZipPath))) {
        $stage = Get-UiText 'LogCollecting'
        Add-DiagLog $Ui $stage -NoDoEvents
    }
    $sync = [hashtable]::Synchronized(@{
            Action = $Action; Days = $Days; OutputPath = [string]$Ui.OutputPath; BaseName = [string]$Ui.BaseName
            JsonPath = [string]$Ui.JsonPath; HtmlPath = [string]$Ui.HtmlPath; TxtPath = [string]$Ui.TxtPath
            ZipPath = [string]$Ui.ZipPath; UploadUrl = [string]$Ui.UploadUrl; UploadTarget = [string]$Ui.UploadTarget
            SharePath = $SharePath; Credential = $Credential; NeedCredential = $false; AccessError = ''
            Stage = ''; Done = $false; Error = ''; Result = ''
        })
    $run = $null
    if ($script:SelfPath -and (Test-Path -LiteralPath $script:SelfPath)) {
        try { $run = Start-DiagRunspace -ScriptPath $script:SelfPath -Parameters @{ JobState = $sync } }
        catch { $run = $null }
    }
    if ($null -eq $run) {
        $Ui.Status.Text = $stage
        [System.Windows.Forms.Application]::DoEvents()
        Invoke-DiagJob -Job $sync
        Complete-DiagJob -Ui $Ui -Action $Action -Sync $sync
        return
    }
    $run['Sync'] = $sync
    $run['Action'] = $Action
    $run['Started'] = [datetime]::Now
    $run['Stage'] = $stage
    $Ui.Job = $run
    $Ui.Timer.Start()
}

# Called by the timer: shows the stage and the elapsed time, and finishes the job when it is done.
function Update-DiagJob {
    param($Ui)
    try {
        $job = $Ui.Job
        if ($null -eq $job) { return }
        if ($Ui.Form.IsDisposed) {
            Stop-DiagRunspace -Ui $Ui -Name 'Job'
            return
        }
        $sync = $job.Sync
        $ended = ([string]$job.Ps.InvocationStateInfo.State -in 'Failed', 'Stopped', 'Completed')
        $finished = [bool]$sync['Done']
        if (-not $finished -and $ended) {
            $sync['Error'] = 'The job ended without a result.'
            $finished = $true
        }
        if (-not $finished) {
            $stage = [string]$sync['Stage']
            if ($stage -and $stage -ne $job.Stage) {
                $job.Stage = $stage
                Add-DiagLog $Ui $stage -NoDoEvents
            }
            $seconds = [int]([datetime]::Now - $job.Started).TotalSeconds
            $Ui.Status.Text = (Get-UiText 'JobElapsed') -f $job.Stage, $seconds
            return
        }
        Stop-DiagRunspace -Ui $Ui -Name 'Job'
        Complete-DiagJob -Ui $Ui -Action $job.Action -Sync $sync
    }
    catch {
        try {
            Stop-DiagRunspace -Ui $Ui -Name 'Job'
            Add-DiagLog $Ui ([string]$_.Exception.Message) -NoDoEvents
            Enable-DiagJobButtons -Ui $Ui
        }
        catch { }
    }
}

# Shows the outcome of a job in the log and enables the buttons again. A share that needs a sign-in is tried once more with the credential.
function Complete-DiagJob {
    param($Ui, [string]$Action, $Sync)
    if ($Ui.Form.IsDisposed) { return }
    $failure = [string]$Sync['Error']
    $zip = [string]$Sync['ZipPath']
    $result = [string]$Sync['Result']
    $hadZip = [bool]$Ui.ZipPath
    if ($zip -and (Test-Path -LiteralPath $zip)) {
        $Ui.ZipPath = $zip
        if (-not $hadZip -or $Action -eq 'Collect') { Add-DiagLog $Ui ((Get-UiText 'LogCollected') -f $zip) -NoDoEvents }
    }
    switch ($Action) {
        'Collect' {
            if ($failure) { Add-DiagLog $Ui ((Get-UiText 'LogCollectFailed') -f $failure) -NoDoEvents }
        }
        'Usb' {
            if ($failure) { Add-DiagLog $Ui ((Get-UiText 'LogUsbFailed') -f $failure) -NoDoEvents }
            elseif ($result) { Add-DiagLog $Ui ((Get-UiText 'LogUsbSaved') -f $result) -NoDoEvents }
            else { Add-DiagLog $Ui (Get-UiText 'LogUsbNone') -NoDoEvents }
        }
        'Share' {
            if ($failure) { Add-DiagLog $Ui ((Get-UiText 'LogShareFailed') -f $failure) -NoDoEvents }
            elseif ($Sync['NeedCredential']) {
                Add-DiagLog $Ui ((Get-UiText 'LogShareNeedSignIn') -f $Sync['AccessError']) -NoDoEvents
                $shareTarget = [string]$Sync['SharePath']
                $credential = $null
                $shown = $true
                try { $credential = Show-SignInDialog -Owner $Ui.Form -Root ([string](Test-SharePath -Path $shareTarget).Root) }
                catch { $shown = $false }
                if ($Ui.Form.IsDisposed) { return }
                if ($credential) {
                    Start-DiagJob -Ui $Ui -Action 'Share' -SharePath $shareTarget -Credential $credential
                    return
                }
                if ($shown) { Add-DiagLog $Ui ((Get-UiText 'LogShareCancelled') -f $Ui.ZipPath) -NoDoEvents }
                else { Add-DiagLog $Ui (Get-UiText 'LogShareSignInFailed') -NoDoEvents }
            }
            else { Add-DiagLog $Ui ((Get-UiText 'LogShareSaved') -f $result) -NoDoEvents }
        }
        'Send' {
            if ($failure) { Add-DiagLog $Ui ((Get-UiText 'LogSendFailed') -f $failure) -NoDoEvents }
            else { Add-DiagLog $Ui ((Get-UiText 'LogSent') -f $result) -NoDoEvents }
        }
    }
    Enable-DiagJobButtons -Ui $Ui
    Update-DiagStatus -Ui $Ui
    Show-DiagPaintError -Ui $Ui
}

# Main

# Update check. The script reads the .VERSION line of the script on GitHub (first 4 KB) in a second runspace and compares it
# with its own version. It never downloads or replaces itself. The state is a synchronized hashtable shared with the window.
$script:UpdateRawUrl = 'https://raw.githubusercontent.com/Baldissera88/Intune-PowerShell/main/DiagVice/DiagVice.ps1'
$script:UpdateLinkUrl = 'https://github.com/Baldissera88/Intune-PowerShell/blob/main/DiagVice/DiagVice.ps1'
$script:UpdateSeconds = 3

# Returns the reason the check must not run, or an empty string when it may run.
function Get-DiagUpdateOffReason {
    param([bool]$Switch, [bool]$IsSystem, [bool]$IsWinPE, [string]$UserName, [string]$OutputPath, $PolicyValue)
    if ($Switch) { return 'Switch' }
    if ($IsSystem) { return 'System' }
    if ($IsWinPE) { return 'WinPE' }
    if ($UserName -eq 'defaultuser0') { return 'Oobe' }
    if ($OutputPath -and $OutputPath.StartsWith('\\')) { return 'Share' }
    if ($null -ne $PolicyValue -and [string]$PolicyValue -eq '1') { return 'Policy' }
    return ''
}

function Get-DiagUpdateEnvironment {
    $facts = @{ IsSystem = $false; IsWinPE = $false; UserName = [string]$env:USERNAME; Policy = $null }
    try { $facts.IsSystem = ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18') } catch { }
    try { $facts.IsWinPE = (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\MiniNT') } catch { }
    try { $facts.Policy = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Vice\DiagVice' -Name 'DisableUpdateCheck' -ErrorAction Stop).DisableUpdateCheck } catch { }
    return $facts
}

# Reads the version from the text of the first bytes of a script, or returns $null.
function Get-DiagLatestVersion {
    param([string]$Text)
    if (-not $Text) { return $null }
    $match = [regex]::Match($Text, '(?m)^\s*\.VERSION\s+(\d+(?:\.\d+){1,3})\s*$')
    if (-not $match.Success) { return $null }
    $version = $null
    if ([version]::TryParse($match.Groups[1].Value, [ref]$version)) { return $version }
    return $null
}

# Sets Status to UpToDate, Newer or Failed once the answer is in or the time is up. Never waits.
function Update-DiagUpdateState {
    param([hashtable]$State, [string]$Current)
    if ($null -eq $State -or $State['Status'] -ne 'Checking') { return }
    if ($State['Done']) {
        $latest = Get-DiagLatestVersion -Text ([string]$State['Raw'])
        $now = $null
        if ($null -eq $latest -or -not [version]::TryParse($Current, [ref]$now)) { $State['Status'] = 'Failed' }
        else {
            $State['Latest'] = $latest.ToString()
            if ($latest -gt $now) { $State['Status'] = 'Newer' } else { $State['Status'] = 'UpToDate' }
        }
    }
    elseif (([datetime]::UtcNow - [datetime]$State['Started']).TotalSeconds -gt ($script:UpdateSeconds + 1)) {
        $State['Status'] = 'Failed'
    }
}

# Waits for the answer for at most the time the check has left, then settles the state.
function Wait-DiagUpdateState {
    param([hashtable]$State, [string]$Current)
    if ($null -eq $State) { return }
    while ($State['Status'] -eq 'Checking' -and -not $State['Done'] -and ([datetime]::UtcNow - [datetime]$State['Started']).TotalSeconds -le ($script:UpdateSeconds + 1)) {
        Start-Sleep -Milliseconds 50
    }
    Update-DiagUpdateState -State $State -Current $Current
}

function Get-DiagUpdateText {
    param($State, [switch]$NoLink)
    if ($null -eq $State) { return (Get-UiText 'UpdateOff') }
    switch ([string]$State['Status']) {
        'UpToDate' { return (Get-UiText 'UpdateUpToDate') }
        'Newer' {
            if ($NoLink) { return ((Get-UiText 'UpdateNewer') -f $State['Latest']) }
            return ((Get-UiText 'UpdateNewerLink') -f $State['Latest'], $script:UpdateLinkUrl)
        }
        'Failed' { return (Get-UiText 'UpdateFailed') }
        'Off' { return (Get-UiText 'UpdateOff') }
        default { return (Get-UiText 'UpdateChecking') }
    }
}

# Starts the check in a second runspace and returns the state. When the check is off the state is Off and nothing starts.
function New-DiagUpdateState {
    param([string]$OffReason)
    $state = [hashtable]::Synchronized(@{ Status = 'Off'; Reason = $OffReason; Done = $true; Raw = ''; Error = ''; Latest = ''; Started = [datetime]::UtcNow; Ps = $null })
    if ($OffReason) { return $state }
    $state['Status'] = 'Checking'
    $state['Done'] = $false
    try {
        $ps = [powershell]::Create()
        [void]$ps.AddScript({
                param($State, $Url, $Seconds)
                try {
                    [Net.ServicePointManager]::SecurityProtocol = ([Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12)
                    $request = [Net.HttpWebRequest]::Create($Url)
                    $request.Timeout = $Seconds * 1000
                    $request.ReadWriteTimeout = $Seconds * 1000
                    $request.UserAgent = 'DiagVice'
                    $request.AddRange(0, 4095)
                    $request.Proxy = [Net.WebRequest]::GetSystemWebProxy()
                    $request.Proxy.Credentials = [Net.CredentialCache]::DefaultCredentials
                    $response = $request.GetResponse()
                    try {
                        $stream = $response.GetResponseStream()
                        $buffer = New-Object byte[] 4096
                        $count = 0
                        while ($count -lt 4096) {
                            $read = $stream.Read($buffer, $count, 4096 - $count)
                            if ($read -le 0) { break }
                            $count += $read
                        }
                        $State['Raw'] = [Text.Encoding]::UTF8.GetString($buffer, 0, $count)
                    }
                    finally { $response.Close() }
                }
                catch { $State['Error'] = [string]$_.Exception.Message }
                $State['Done'] = $true
            })
        [void]$ps.AddArgument($state).AddArgument($script:UpdateRawUrl).AddArgument($script:UpdateSeconds)
        [void]$ps.BeginInvoke()
        $state['Ps'] = $ps
    }
    catch {
        $state['Status'] = 'Failed'
        $state['Done'] = $true
    }
    return $state
}

# Prints the update line to the console once, as soon as it is known.
function Write-DiagUpdateLine {
    param([hashtable]$State, [string]$Current, [switch]$Wait)
    if ($null -eq $State -or $State['Printed']) { return }
    if ($Wait) { Wait-DiagUpdateState -State $State -Current $Current }
    else { Update-DiagUpdateState -State $State -Current $Current }
    if ($State['Status'] -eq 'Checking') { return }
    $State['Printed'] = $true
    Write-Host ('  {0}' -f (Get-DiagUpdateText -State $State))
}

# Window: shows the state in the title and at the top once it is known. Cheap; called by the timer and between the steps.
function Update-DiagUpdateView {
    param($Ui)
    try {
        if ($Ui.Form.IsDisposed -or $Ui.UpdateApplied -or $null -eq $Ui.Update) { return }
        Update-DiagUpdateState -State $Ui.Update -Current $Ui.Version
        $status = [string]$Ui.Update['Status']
        if ($status -eq 'Checking') { return }
        $Ui.UpdateApplied = $true
        $Ui.Form.Text = '{0} {1} - {2} - {3} - {4}' -f $Ui.Title, $Ui.Version, (Get-DiagUpdateText -State $Ui.Update -NoLink), $Ui.Author, $Ui.Computer
        $Ui.VersionLabel.Text = '{0} {1} - {2}' -f (Get-UiText 'Version'), $Ui.Version, (Get-DiagUpdateText -State $Ui.Update -NoLink)
        if ($status -eq 'Newer') {
            $Ui.VersionLabel.Cursor = [System.Windows.Forms.Cursors]::Hand
            $Ui.VersionLabel.ForeColor = $script:Palette['Accent']
            $Ui.Tip.SetToolTip($Ui.VersionLabel, $script:UpdateLinkUrl)
            $Ui.VersionLabel.Add_Click({ try { Start-Process -FilePath $script:UpdateLinkUrl } catch { } })
        }
        Add-DiagLog $Ui ((Get-UiText 'LogUpdate') -f (Get-DiagUpdateText -State $Ui.Update)) -NoDoEvents
    }
    catch { }
}

# In worker or job mode an unhandled error ends the run and is reported to the window.
# Otherwise the error is written and the script carries on with the next statement.
trap {
    $channel = $WorkerState
    if ($JobState) { $channel = $JobState }
    if ($channel) {
        $channel['Error'] = [string]$_.Exception.Message
        $channel['Done'] = $true
        break
    }
}

$ScriptVersion = '1.8.0'
$ScriptAuthor = 'Daniel L. Baldissera'
$BrandTitle = 'DiagVice'

$script:Lang = Resolve-DiagLanguage -Requested $Language
$script:ThemeName = $Theme
$script:SelfPath = $PSCommandPath

# Job mode: log collection, USB copy or upload for the window, without checks and without a window.
if ($JobState) {
    Invoke-DiagJob -Job $JobState
    return
}

# Update check: starts in the background here and never delays the checks. The window passes its state to the worker.
$updateState = $UpdateState
if ($null -eq $updateState) {
    $updateReason = 'Worker'
    if (-not $WorkerState) {
        $updateFacts = Get-DiagUpdateEnvironment
        $updateReason = Get-DiagUpdateOffReason -Switch ([bool]$NoUpdateCheck) -IsSystem $updateFacts.IsSystem -IsWinPE $updateFacts.IsWinPE -UserName $updateFacts.UserName -OutputPath $OutputPath -PolicyValue $updateFacts.Policy
    }
    $updateState = New-DiagUpdateState -OffReason $updateReason
}

# The upload address and the share path are never stored in the script: parameter first, then a config file.
# A share path from the config file in the output folder only fills in the dialog; it is not used for an automatic copy.
$uploadAddress = $UploadUrl
$shareAddress = $SharePath
$shareSource = ''
if ($shareAddress) { $shareSource = 'Parameter' }
$configFiles = @()
if ($PSScriptRoot) { $configFiles += @{ Path = (Join-Path $PSScriptRoot 'DiagVice.config.json'); Source = 'ScriptConfig' } }
$configFiles += @{ Path = (Join-Path $OutputPath 'DiagVice.config.json'); Source = 'OutputConfig' }
foreach ($configFile in $configFiles) {
    if ($uploadAddress -and $shareAddress) { break }
    if (-not (Test-Path -LiteralPath $configFile.Path)) { continue }
    try {
        $config = Get-Content -LiteralPath $configFile.Path -Raw -ErrorAction Stop | ConvertFrom-Json
        if (-not $uploadAddress) { $uploadAddress = [string]$config.UploadUrl }
        if (-not $shareAddress) {
            $shareAddress = [string]$config.SharePath
            if ($shareAddress) { $shareSource = $configFile.Source }
        }
    }
    catch { Write-Warning ('Could not read {0}: {1}' -f $configFile.Path, $_.Exception.Message) }
}
$uploadCheck = $null
if ($uploadAddress) {
    $uploadCheck = Test-UploadUrl -Url $uploadAddress
    if (-not $uploadCheck.Ok) { Write-Warning ((Get-UiText 'LogUploadRejected') -f (Get-UiText $uploadCheck.Reason)) }
}
$shareCheck = $null
if ($shareAddress) {
    $shareCheck = Test-SharePath -Path $shareAddress
    if (-not $shareCheck.Ok) { Write-Warning ((Get-UiText 'LogShareRejected') -f (Get-UiText $shareCheck.Reason)) }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Add-Finding -Id 'Script.NotElevated' -Severity Warning -Area 'Script'
}

$since = (Get-Date).AddDays(-$Days)
$report = [ordered]@{}
$report['Generated'] = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
$report['Tool'] = "DiagVice $ScriptVersion by $ScriptAuthor"
$device = [ordered]@{}
$autopilot = [ordered]@{}
$join = [ordered]@{}
$appNames = @{}
$events = @()
$errorCodes = @()
$scenario = Get-DeploymentScenario -Autopilot $null
$profileIsHybrid = $false
$profileAssigned = $false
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
            $profileAssigned = Test-AutopilotAssigned $autopilot
            if ($profileAssigned) { Add-TechnicianEvidence -Autopilot $autopilot -Since $since -LastBoot (Get-DeviceValue $device 'LastBoot') }
            $report['AutopilotProfile'] = $autopilot
            $scenario = Get-DeploymentScenario -Autopilot $autopilot
            $profileIsHybrid = ($profileAssigned -and $autopilot['Derived.JoinType'] -eq 'Hybrid Entra join')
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
    @{ Key = 'Tpm'; Action = { $report['Tpm'] = Get-TpmInfo -AttestationRequired $scenario.UsesAttestation } }
    @{ Key = 'Mdm'; Action = {
            $notJoined = ($join['AzureAdJoined'] -eq 'NO' -and $join['DomainJoined'] -eq 'NO')
            $inOobe = ((Get-DeviceValue $device 'OOBEInProgress') -eq '1')
            $report['MdmEnrollment'] = @(Get-MdmEnrollment -NotJoined $notJoined -NotAssigned ($notJoined -and -not $profileAssigned) -Autopilot $autopilot -InOobe $inOobe)
            $enrolledNow = (@($report['MdmEnrollment'] | Where-Object { $_.ProviderID -eq 'MS DM Server' }).Count -gt 0)
            # Not assigned, not enrolled, and not the unmanaged or not-assigned cases that explain it already.
            if (-not $profileAssigned -and -not $enrolledNow -and -not $notJoined) {
                Add-Finding -Id 'Autopilot.NoProfile' -Severity Warning -Area 'Autopilot'
            }
            $report['EnrollmentAttempts'] = @(Get-EnrollmentAttempts)
            $failedAttempts = @($report['EnrollmentAttempts'] | Where-Object { $_.Failed })
            if ($failedAttempts.Count -gt 0) {
                $latestAttempt = $failedAttempts | Select-Object -Last 1
                $attemptSeverity = 'Error'
                if ($enrolledNow) {
                    $attemptSeverity = 'Warning'
                    # An old failure on a device that enrolled afterwards is history, not something to act on.
                    $attemptTime = [datetime]::MinValue
                    if ([datetime]::TryParse([string]$latestAttempt.Time, [ref]$attemptTime) -and $attemptTime -lt (Get-Date).AddDays(-7)) { $attemptSeverity = 'Info' }
                }
                # Only HTTP 429 answers on a device that enrolled afterwards: the service throttled and the retry worked.
                if ($enrolledNow -and @($failedAttempts | Where-Object { ([string]$_.Error) -notlike '0x801901ad*' }).Count -eq 0) {
                    Add-Finding -Id 'Mdm.AttemptsThrottled' -Severity Info -Area 'MDM' -Values @($failedAttempts.Count, $latestAttempt.Time)
                }
                else { Add-Finding -Id 'Mdm.AttemptsFailed' -Severity $attemptSeverity -Area 'MDM' -Values @($failedAttempts.Count, $latestAttempt.Error, $latestAttempt.Time) }
            }
        }
    }
    @{ Key = 'Esp'; Action = {
            $espValues = Get-RegistryValues 'HKLM:\SOFTWARE\Microsoft\Provisioning\AutopilotSettings'
            $report['SetupProgress'] = Get-SetupProgress -Values $espValues -AccountSkipped (Test-AccountSkipped $report['MdmEnrollment'])
            # The device is not signed in yet only on the user-driven path, and before the setup page has started or failed.
            $setupStage = $report['SetupProgress'].Stage
            if ($notJoined -and $profileAssigned -and -not $enrolledNow -and $scenario.Key -eq 'UserDriven' -and $setupStage -ne 'failed' -and $setupStage -ne 'running') {
                Add-Finding -Id 'Mdm.WaitingForSignIn' -Severity Info -Area 'MDM'
            }
            $report['EspCategories'] = @(Get-EspCategoryStatus -Progress $report['SetupProgress'] -Enrolled $enrolledNow)
            $espFailed = ($report['SetupProgress'].Stage -eq 'failed')
            $appNames = Get-ImeAppNames
            $report['EspTracking'] = @(Get-EspTracking -NameMap $appNames -EspFailed $espFailed)
            $report['EspExpectedItems'] = @(Get-EspExpectedItems)
        }
    }
    @{ Key = 'Attestation'; Action = {
            $tpmStep = Get-TpmFailedStep -Progress $report['SetupProgress']
            $tpmStepFailed = ($null -ne $tpmStep)
            # A failed step "Securing your hardware" on a user-driven profile is itself the sign of pre-provisioning.
            if ($tpmStepFailed -and $profileAssigned -and $scenario.Key -eq 'UserDriven') {
                $autopilot['Derived.TechnicianFlowSource'] = 'Setup step'
                $scenario = Get-DeploymentScenario -Autopilot $autopilot
            }
            # The finding and the test only make sense while the device is not enrolled.
            $raise = ($tpmStepFailed -and -not $enrolledNow)
            $attestationTest = $null
            $testNote = ''
            if ($tpmStepFailed) {
                if (-not $TestAttestation) { $testNote = (Get-UiText 'AttestationTestNotRequested') -f [int][math]::Ceiling($script:AttestationTestSeconds / 60) }
                elseif (-not $raise) { $testNote = (Get-UiText 'AttestationTestNotRun') -f (Get-UiText 'AttestationReasonEnrolled') }
                elseif (-not $isAdmin) { $testNote = (Get-UiText 'AttestationTestNotRun') -f (Get-UiText 'AttestationReasonElevation') }
                elseif ($ui) { $testNote = (Get-UiText 'AttestationTestNotRun') -f (Get-UiText 'AttestationReasonWindow') }
                else { $attestationTest = Invoke-AttestationTest }
            }
            $attemptTime = Get-CurrentAttemptTime -Autopilot $autopilot -Device $device
            $history = Get-AttestationHistory -Since $since -Current $attemptTime
            $report['TpmAttestation'] = Get-TpmAttestation -Tpm $report['Tpm'] -Scenario $scenario -History $history -Since $since -StepFailed $tpmStepFailed -TestNote $testNote -Test $attestationTest
            if ($raise) {
                $timedOut = ((([string]$tpmStep.Text) + ' ' + ([string]$tpmStep.Detail)) -match '0x800705b4')
                Add-AttestationFinding -Attestation $report['TpmAttestation'] -Scenario $scenario -History $history -Test $attestationTest -TimedOut $timedOut
            }
        }
    }
    @{ Key = 'Apps'; Action = {
            $report['Ime'] = Get-ImeStatus
            $report['Win32Apps'] = @(Get-Win32AppState -NameMap $appNames)
            $report['MsiApps'] = @(Get-MsiAppState)
            $report['MsiInstallAttempts'] = @(Get-MsiInstallAttempts -Since $since -Max $MaxEventsPerLog -MsiApps $report['MsiApps'])
            $report['InstallerLog'] = @(Get-InstallerLogSummary -MsiApps $report['MsiApps'] -Attempts $report['MsiInstallAttempts'])
            Add-ImeFindings -Ime $report['Ime'] -MsiApps $report['MsiApps'] -Attempts $report['MsiInstallAttempts']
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
            $report['BlockedFiles'] = @(Get-BlockedFiles -Since $since)
            $blocked = @($report['BlockedFiles'] | Where-Object { $_.Kind -eq 'Blocked' })
            if ($blocked.Count -gt 0 -and (Test-RecentProvisioning -Report $report)) {
                $newestBlocked = $blocked | Select-Object -Last 1
                Add-Finding -Id 'Security.FilesBlocked' -Severity Warning -Area 'Security' -Values @($blocked.Count, $Days, ('{0} {1}' -f $newestBlocked.Time, (Get-ShortText $newestBlocked.Message 200)))
            }
            $errorCodes = @(Get-EventErrorCodes -Events $events)
            $report['EventErrorCodes'] = $errorCodes
            foreach ($code in ($errorCodes | Select-Object -First 5)) {
                if ($code.Known) {
                    Add-Finding -Id 'Events.KnownCode' -Severity Info -Area 'Events' -Values @($code.Code, $code.Count, $code.Meaning)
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
        $ui = New-DiagWindow -Title $BrandTitle -Computer $env:COMPUTERNAME -Serial $serial -Version $ScriptVersion -Author $ScriptAuthor -UpdateState $updateState -StepKeys $stepKeys -Theme $Theme -Advanced ([bool]$Advanced)
    }
    catch {
        Write-Warning "Could not open the window, continuing in the console: $($_.Exception.Message)"
        $ui = $null
    }
}
if (-not $ui -and -not $WorkerState) {
    Write-Host ('{0} {1}' -f $BrandTitle, $ScriptVersion)
    if ($updateState['Status'] -ne 'Checking') { Write-DiagUpdateLine -State $updateState -Current $ScriptVersion }
}
if ($ui -and $shareCheck) {
    if ($shareCheck.Ok) { $ui.SharePath = $shareCheck.Path }
    else { Add-DiagLog $ui ((Get-UiText 'LogShareRejected') -f (Get-UiText $shareCheck.Reason)) -NoDoEvents }
}

# Window mode: the checks run in a second runspace (this script with -WorkerState) so the window never freezes.
# Without a script file, or if the worker cannot start or fails, the checks run in this thread as a fallback.
$runInThread = $true
$workerResult = $null
if ($ui) {
    $workerStarted = $false
    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
        $workerParameters = @{ OutputPath = $OutputPath; Days = $Days; MaxEventsPerLog = $MaxEventsPerLog; Language = $script:Lang; Console = $true }
        $workerParameters['UpdateState'] = $updateState
        if ($SkipNetwork) { $workerParameters['SkipNetwork'] = $true }
        if ($TestAttestation) { $workerParameters['TestAttestation'] = $true }
        $ui.WorkerParameters = $workerParameters
        try {
            Start-DiagWorker -Ui $ui -ScriptPath $PSCommandPath -Parameters $workerParameters
            $workerStarted = $true
        }
        catch {
            Stop-DiagRunspace -Ui $ui -Name 'Worker'
            $ui.WorkerError = [string]$_.Exception.Message
        }
    }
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
        Stop-DiagRunspace -Ui $ui -Name 'Worker'
    }
}

if ($ui -and $runInThread -and $ui.WorkerError) { Add-DiagLog $ui ((Get-UiText 'LogWorkerFailed') -f $ui.WorkerError) }

if ($runInThread) {
    $stepIndex = 0
    if ($WorkerState) {
        $WorkerState['States'] = [string[]](@('pending') * $steps.Count)
        $WorkerState['StepCounts'] = [int[]](@(0) * $steps.Count)
    }
    foreach ($step in $steps) {
        $before = $script:Findings.Count
        $stepName = Get-UiText ('Step' + $step.Key)
        if ($ui) { Set-DiagStep $ui $stepIndex 'active' }
        elseif ($WorkerState) { Set-WorkerProgress -State $WorkerState -Index $stepIndex -StepState 'active' -FindingCount 0 }
        else { Write-Progress -Activity $BrandTitle -Status $stepName -PercentComplete (100 * $stepIndex / $steps.Count) }
        $state = 'done'
        try { . $step.Action }
        catch {
            $state = 'failed'
            Add-Finding -Id 'Script.CheckFailed' -Severity Warning -Area 'Script' -Values @((Get-UiText ('Step' + $step.Key) 'en'), $_.Exception.Message)
        }
        if ($state -eq 'done') { $state = Get-StepState -From $before }
        if (-not $ui -and -not $WorkerState) { Write-DiagUpdateLine -State $updateState -Current $ScriptVersion }
        if ($ui) {
            Set-DiagStep $ui $stepIndex $state ($script:Findings.Count - $before)
            if ($step.Key -eq 'Device') { Update-DiagDevice -Ui $ui -Device $device }
            Add-DiagLog $ui ((Get-UiText 'LogStepDone') -f $stepName, ($script:Findings.Count - $before))
        }
        elseif ($WorkerState) {
            if ($step.Key -eq 'Device') {
                $WorkerState['DeviceInfo'] = @{ SerialNumber = (Get-DeviceValue $device 'SerialNumber') }
            }
            Set-WorkerProgress -State $WorkerState -Index $stepIndex -StepState $state -FindingCount ($script:Findings.Count - $before)
        }
        $stepIndex++
    }
    if (-not $ui -and -not $WorkerState) { Write-Progress -Activity $BrandTitle -Completed }

    $order = @{ Error = 0; Warning = 1; Info = 2 }
    $sortedFindings = @($script:Findings | Sort-Object { $order[$_.Severity] }, Priority, Area, Id)
    $progress = $report['SetupProgress']
    if ($null -eq $progress) {
        $progress = Get-SetupProgress -Values $null
        $report['SetupProgress'] = $progress
    }
    try { $report['Deployment'] = @(Get-DeploymentFacts -Report $report) }
    catch { $report['Deployment'] = @() }
    $verdict = Get-Verdict -Findings $sortedFindings -Progress $progress -Report $report -Language $script:Lang
    $report['Findings'] = @(Get-FindingRows -Findings $sortedFindings -Language $script:Lang)
    $report['Verdict'] = [ordered]@{
        Tone      = $verdict.Tone
        FindingId = $verdict.FindingId
        Headline  = $verdict.Headline
        Message   = $verdict.Message
        Steps     = @($verdict.Steps)
    }

    Wait-DiagUpdateState -State $updateState -Current $ScriptVersion
    $report['UpdateCheck'] = Get-DiagUpdateText -State $updateState
    if (-not $ui -and -not $WorkerState) { Write-DiagUpdateLine -State $updateState -Current $ScriptVersion }

    # Console output

    Write-Section 'Deployment' $report['Deployment']
    Write-Section 'Device' $device
    Write-Section 'Autopilot profile' $autopilot
    Write-Section 'Join state (dsregcmd)' $join
    Write-Section 'Hybrid join' $report['Hybrid']
    Write-Section 'TPM' $report['Tpm']
    Write-Section 'TPM attestation' $report['TpmAttestation']
    Write-Section 'MDM enrollment' $report['MdmEnrollment'] -AsList
    Write-Section 'MDM enrollment attempts' ($report['EnrollmentAttempts'] | Select-Object Time, Error)
    Write-Section 'ESP categories' ($report['EspCategories'] | Select-Object Category, Step, State, Text)
    Write-Section 'ESP tracked items' ($report['EspTracking'] | Select-Object Item, State, Phase)
    Write-Section 'Intune Management Extension' $report['Ime']
    Write-Section 'Win32 apps' ($report['Win32Apps'] | Select-Object Name, Context, Enforcement, ErrorCode)
    Write-Section 'MSI (LOB) apps' ($report['MsiApps'] | Select-Object Name, ProductCode, Status, LastError)
    Write-Section 'MSI install attempts' $report['MsiInstallAttempts']
    Write-Section 'Agent installer log (failure)' $report['InstallerLog']
    Write-Section 'Blocked files (Code Integrity and AppLocker)' ($report['BlockedFiles'] | Select-Object Time, Source, Id, Kind, Message)
    Write-Section 'Platform scripts' ($report['Scripts'] | Select-Object Script, Result, ExitCode)
    Write-Section 'IME log errors (latest 10)' ($report['ImeLogErrors'] | Select-Object -Last 10)
    if (-not $SkipNetwork) {
        Write-Section 'Network' $report['Network']
        Write-Section 'Endpoints' ($report['Endpoints'] | Select-Object Host, Port, Tcp, Tls, Ms, Error)
    }
    Write-Section 'Other' $report['Misc']
    Write-Section 'Event timeline, warnings and errors (latest 25)' ($events | Where-Object { $_.LevelId -in 1, 2, 3 } | Select-Object -Last 25 | Select-Object Time, Log, Id, Message)
    Write-Section 'Error codes in events' $errorCodes

    Write-ConsoleFindings -Findings $sortedFindings -Verdict $verdict -Progress $progress -Language $script:Lang

    # Reports

    $titles = [ordered]@{
        Findings = 'Findings'; Deployment = 'Deployment'; Device = 'Device'; AutopilotProfile = 'Autopilot profile'; JoinState = 'Join state (dsregcmd)'
        Hybrid = 'Hybrid join'; Tpm = 'TPM'; TpmAttestation = 'TPM attestation'; MdmEnrollment = 'MDM enrollment'; EnrollmentAttempts = 'MDM enrollment attempts'; EspCategories = 'ESP categories'
        EspTracking = 'ESP tracked items'; EspExpectedItems = 'ESP expected items'; Ime = 'Intune Management Extension'
        Win32Apps = 'Win32 apps'; MsiApps = 'MSI (LOB) apps'; MsiInstallAttempts = 'MSI install attempts'; InstallerLog = 'Agent installer log (failure)'
        BlockedFiles = 'Blocked files (Code Integrity and AppLocker)'; Scripts = 'Platform scripts'; ImeLogErrors = 'IME log errors'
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
        $report | ConvertTo-Json -Depth 8 | Out-File -FilePath $jsonPath -Encoding utf8

        $body = '<h1>DiagVice: {0}</h1><p>{1}<br>{2}<br>{3}</p>' -f [System.Net.WebUtility]::HtmlEncode($env:COMPUTERNAME), $report['Generated'], $report['Tool'], [System.Net.WebUtility]::HtmlEncode($report['UpdateCheck'])
        $body += ConvertTo-HtmlSummary -Verdict $verdict -Progress $progress -Language $script:Lang
        foreach ($key in $titles.Keys) {
            if (-not $report.Contains($key)) { continue }
            $data = $report[$key]
            if ($key -eq 'Findings') { $data = ConvertTo-FindingTable -Rows $data }
            $body += ConvertTo-HtmlSection -Title $titles[$key] -Data $data
        }
        $style = 'body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;margin:24px}h2{margin-top:28px;border-bottom:1px solid #ccc}table{border-collapse:collapse}td,th{border:1px solid #ddd;padding:3px 8px;text-align:left;vertical-align:top}th{background:#f3f3f3}'
        $style += '.verdict{border-left:6px solid #107c10;padding:6px 14px;margin:12px 0;background:#f7f7f7}.verdict h2{margin:4px 0;border:0}.verdict.bad{border-color:#b22222}.verdict.warn{border-color:#ff8c00}.verdict.neutral{border-color:#888}.verdict.active{border-color:#0067b8}'
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>DiagVice</title><style>$style</style></head><body>$body</body></html>" |
            Out-File -FilePath $htmlPath -Encoding utf8

        Get-TicketText -Report $report -Findings $sortedFindings -Progress $progress -ReportPath $htmlPath -Language $script:Lang |
            Out-File -FilePath $txtPath -Encoding utf8

        if (-not $WorkerState) {
            Write-Host ''
            Write-Host ('{0}: {1}' -f (Get-UiText 'ConsoleReport'), $htmlPath)
            Write-Host ('{0}: {1}' -f (Get-UiText 'ConsoleJson'), $jsonPath)
            Write-Host ('{0}: {1}' -f (Get-UiText 'ConsoleTicket'), $txtPath)
        }

        if ($Collect) {
            $collectFolder = Join-Path $OutputPath "$baseName-logs"
            Invoke-LogCollection -Folder $collectFolder -Days $Days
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
            if ($shareCheck -and $shareCheck.Ok -and $shareSource -eq 'OutputConfig') { Write-Warning (Get-UiText 'LogShareNotTrusted') }
            elseif ($shareCheck -and $shareCheck.Ok) {
                try { Write-Host ((Get-UiText 'LogShareSaved') -f (Copy-DiagToShare -ZipPath $zipPath -SharePath $shareCheck.Path)) }
                catch { Write-Warning ((Get-UiText 'LogShareFailed') -f $_.Exception.Message) }
            }
        }
    }
    catch {
        Write-Warning "Could not write reports to $OutputPath : $($_.Exception.Message)"
    }

    if ($WorkerState) {
        $WorkerState['Result'] = @{
            Report   = $report
            Findings = $sortedFindings
            Progress = $progress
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
    $sortedFindings = @($workerResult['Findings'])
    $progress = $workerResult['Progress']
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
    Show-DiagResults -Ui $ui -Report $report -Titles $titles -Findings $sortedFindings -Progress $progress -HtmlPath $htmlPath -JsonPath $jsonPath -TxtPath $txtPath -OutputPath $OutputPath -BaseName $baseName -UploadAddress $uploadAddress -UploadCheck $uploadCheck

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
