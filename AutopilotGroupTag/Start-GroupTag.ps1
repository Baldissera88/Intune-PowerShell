$Log    = 'C:\Windows\Setup\Scripts\GroupTag.log';
$Target = 'C:\Windows\Setup\Scripts\GroupTag';

# Find the GroupTag folder on the USB stick
$Source = Get-PSDrive -PSProvider FileSystem |
    Where-Object { $_.Root -ne "$env:SystemDrive\" } |
    ForEach-Object { Join-Path $_.Root 'GroupTag' } |
    Where-Object { Test-Path (Join-Path $_ 'Set-AutopilotGroupTag*.ps1') } |
    Select-Object -First 1;

if (-not $Source) {
    "$(Get-Date) GroupTag folder not found on any drive. Skipping." | Out-File $Log -Append;
    return;
}

Copy-Item -Path $Source -Destination $Target -Recurse -Force;

# Newest version: highest _vX.Y.Z in the file name, otherwise the newest file
$Script = Get-ChildItem -Path $Target -Filter 'Set-AutopilotGroupTag*.ps1' |
    Sort-Object -Property @{ Expression = { if ($_.BaseName -match '_v(\d+(\.\d+){1,3})$') { [version]$Matches[1] } else { [version]'0.0' } } }, LastWriteTime -Descending |
    Select-Object -First 1;

"$(Get-Date) Starting $($Script.Name) from $Source" | Out-File $Log -Append;
try {
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList "-STA -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$($Script.FullName)`" -NoRestart" -Wait -PassThru;
    "$(Get-Date) $($Script.Name) exited with code $($p.ExitCode)" | Out-File $Log -Append;
}
finally {
    Remove-Item -Path $Target -Recurse -Force -ErrorAction SilentlyContinue;
}
