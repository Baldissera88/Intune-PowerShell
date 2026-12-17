# Tests for the update check of DiagVice. Run: powershell -File .\tests\Test-UpdateCheck.ps1
# The functions are read from DiagVice.ps1 without running the script. Nothing is sent over the network.
[CmdletBinding()]
param([string]$ScriptPath = (Join-Path $PSScriptRoot '..\DiagVice.ps1'))

$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $ScriptPath).Path, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { Write-Host ('Parse errors: {0}' -f $errors.Count); exit 1 }

$wanted = 'Get-DiagUpdateOffReason', 'Get-DiagLatestVersion', 'Update-DiagUpdateState', 'Wait-DiagUpdateState', 'Get-DiagUpdateText', 'New-DiagUpdateState'
$functions = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $wanted }, $true)
if (@($functions).Count -ne $wanted.Count) { Write-Host 'Could not find all update check functions in the script.'; exit 1 }
foreach ($function in $functions) { . ([scriptblock]::Create($function.Extent.Text)) }

$script:UpdateSeconds = 3
$script:UpdateRawUrl = 'https://example.invalid/DiagVice.ps1'
$script:UpdateLinkUrl = 'https://github.com/Baldissera88/Intune-PowerShell/blob/main/DiagVice/DiagVice.ps1'
$ui = @{
    UpdateUpToDate = 'Up to date'; UpdateNewer = 'DiagVice {0} is out'; UpdateNewerLink = 'DiagVice {0} is out: {1}'
    UpdateFailed = 'Could not check'; UpdateOff = 'Update check turned off'; UpdateChecking = 'Checking for updates...'
}
function Get-UiText { param([string]$Key) return $ui[$Key] }

$failed = 0
function Test-Equal {
    param([string]$Name, $Actual, $Expected)
    if ("$Actual" -ceq "$Expected") { Write-Host ('ok    {0}' -f $Name) }
    else { Write-Host ('FAIL  {0}: expected "{1}", got "{2}"' -f $Name, $Expected, $Actual); $script:failed++ }
}
function New-State {
    param([string]$Raw, [bool]$Done = $true, [int]$AgeSeconds = 0)
    return @{ Status = 'Checking'; Done = $Done; Raw = $Raw; Error = ''; Latest = ''; Started = [datetime]::UtcNow.AddSeconds(-$AgeSeconds) }
}

# Reading the version line
Test-Equal 'version line, CRLF and BOM' (Get-DiagLatestVersion -Text ([string][char]0xFEFF + "<#PSScriptInfo`r`n`r`n.VERSION 1.8.0`r`n`r`n.GUID x`r`n")) '1.8.0'
Test-Equal 'version line, LF' (Get-DiagLatestVersion -Text "<#PSScriptInfo`n.VERSION 2.0.1`n") '2.0.1'
Test-Equal 'no version line' (Get-DiagLatestVersion -Text 'Write-Host hello') ''
Test-Equal 'empty text' (Get-DiagLatestVersion -Text '') ''
Test-Equal 'html answer' (Get-DiagLatestVersion -Text '<html><body>Blocked</body></html>') ''

# Compare as [version]: 1.10.0 is newer than 1.9.0
$cases = @(
    @{ Raw = ".VERSION 1.8.1`r`n"; Current = '1.8.0'; Status = 'Newer' }
    @{ Raw = ".VERSION 1.10.0`r`n"; Current = '1.9.0'; Status = 'Newer' }
    @{ Raw = ".VERSION 1.8.0`r`n"; Current = '1.8.0'; Status = 'UpToDate' }
    @{ Raw = ".VERSION 1.7.3`r`n"; Current = '1.8.0'; Status = 'UpToDate' }
    @{ Raw = ".VERSION 1.8`r`n"; Current = '1.8.0'; Status = 'UpToDate' }
    @{ Raw = 'garbage'; Current = '1.8.0'; Status = 'Failed' }
)
foreach ($case in $cases) {
    $state = New-State -Raw $case.Raw
    Update-DiagUpdateState -State $state -Current $case.Current
    Test-Equal ('compare {0} with {1}' -f ($case.Raw.Trim()), $case.Current) $state['Status'] $case.Status
}

# Waiting, answer lost, and the texts
$state = New-State -Raw '' -Done $false -AgeSeconds 0
Update-DiagUpdateState -State $state -Current '1.8.0'
Test-Equal 'still waiting' $state['Status'] 'Checking'
$state = New-State -Raw '' -Done $false -AgeSeconds 10
Update-DiagUpdateState -State $state -Current '1.8.0'
Test-Equal 'no answer in time' $state['Status'] 'Failed'
$state = New-State -Raw ".VERSION 1.9.0`r`n"
Update-DiagUpdateState -State $state -Current '1.8.0'
Test-Equal 'text newer with link' (Get-DiagUpdateText -State $state) ('DiagVice 1.9.0 is out: ' + $script:UpdateLinkUrl)
Test-Equal 'text newer without link' (Get-DiagUpdateText -State $state -NoLink) 'DiagVice 1.9.0 is out'
Test-Equal 'text failed' (Get-DiagUpdateText -State @{ Status = 'Failed' }) 'Could not check'
Test-Equal 'text up to date' (Get-DiagUpdateText -State @{ Status = 'UpToDate' }) 'Up to date'
Test-Equal 'text off' (Get-DiagUpdateText -State @{ Status = 'Off' }) 'Update check turned off'

# The quiet cases
Test-Equal 'normal run' (Get-DiagUpdateOffReason -Switch $false -IsSystem $false -IsWinPE $false -UserName 'daniel' -OutputPath 'C:\ProgramData\DiagVice' -PolicyValue $null) ''
Test-Equal 'policy 0 does not turn it off' (Get-DiagUpdateOffReason -Switch $false -IsSystem $false -IsWinPE $false -UserName 'daniel' -OutputPath 'C:\x' -PolicyValue 0) ''
Test-Equal '-NoUpdateCheck' (Get-DiagUpdateOffReason -Switch $true -IsSystem $false -IsWinPE $false -UserName 'daniel' -OutputPath 'C:\x' -PolicyValue $null) 'Switch'
Test-Equal 'SYSTEM' (Get-DiagUpdateOffReason -Switch $false -IsSystem $true -IsWinPE $false -UserName 'SYSTEM' -OutputPath 'C:\x' -PolicyValue $null) 'System'
Test-Equal 'WinPE' (Get-DiagUpdateOffReason -Switch $false -IsSystem $false -IsWinPE $true -UserName 'SYSTEM' -OutputPath 'X:\x' -PolicyValue $null) 'WinPE'
Test-Equal 'OOBE and ESP' (Get-DiagUpdateOffReason -Switch $false -IsSystem $false -IsWinPE $false -UserName 'defaultuser0' -OutputPath 'C:\x' -PolicyValue $null) 'Oobe'
Test-Equal 'output on a share' (Get-DiagUpdateOffReason -Switch $false -IsSystem $false -IsWinPE $false -UserName 'daniel' -OutputPath '\\server\share\DiagVice' -PolicyValue $null) 'Share'
Test-Equal 'policy DisableUpdateCheck=1' (Get-DiagUpdateOffReason -Switch $false -IsSystem $false -IsWinPE $false -UserName 'daniel' -OutputPath 'C:\x' -PolicyValue 1) 'Policy'

# A quiet case starts nothing
$state = New-DiagUpdateState -OffReason 'Switch'
Test-Equal 'off state status' $state['Status'] 'Off'
Test-Equal 'off state starts no runspace' ($null -eq $state['Ps']) 'True'

if ($failed -gt 0) { Write-Host ('{0} test(s) failed.' -f $failed); exit 1 }
Write-Host 'All tests passed.'
