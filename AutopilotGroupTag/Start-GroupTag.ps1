$Log    = 'C:\Windows\Setup\Scripts\GroupTag.log';
$Target = 'C:\Windows\Setup\Scripts\GroupTag';

$Source = Get-PSDrive -PSProvider FileSystem |
    ForEach-Object { Join-Path $_.Root 'GroupTag' } |
    Where-Object { Test-Path (Join-Path $_ 'Set-AutopilotGroupTag.ps1') } |
    Select-Object -First 1;

if (-not $Source) {
    "$(Get-Date) GroupTag folder not found on any drive. Skipping." | Out-File $Log -Append;
    return;
}

"$(Get-Date) Starting group tag tool from $Source" | Out-File $Log -Append;
Copy-Item -Path $Source -Destination $Target -Recurse -Force;
try {
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-STA -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "C:\Windows\Setup\Scripts\GroupTag\Set-AutopilotGroupTag.ps1" -NoRestart' -Wait -PassThru;
    "$(Get-Date) Group tag tool exited with code $($p.ExitCode)" | Out-File $Log -Append;
}
finally {
    Remove-Item -Path $Target -Recurse -Force -ErrorAction SilentlyContinue;
}
		
