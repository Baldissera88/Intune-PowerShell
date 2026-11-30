# Install DiagVice

DiagVice is one script file. Nothing is installed on the device apart from that file, and it needs no modules. It runs in Windows PowerShell 5.1, which is part of Windows.

Pick the way that fits the situation.

## During Autopilot (OOBE)

Press **Shift+F10** (on some laptops **Shift+Fn+F10**) to open a command window, then type:

```
powershell
irm https://raw.githubusercontent.com/Baldissera88/Intune-PowerShell/main/DiagVice/DiagVice.ps1 -OutFile C:\DiagVice.ps1
powershell -STA -ExecutionPolicy Bypass -File C:\DiagVice.ps1
```

The device needs internet access for the second line.

## From PowerShell Gallery

In PowerShell as administrator:

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
Install-Script -Name DiagVice -Force
$env:Path += ";$env:ProgramFiles\WindowsPowerShell\Scripts"
DiagVice.ps1
```

The first time, PowerShell asks to install the NuGet provider. Answer yes.

To get a newer version later:

```powershell
Update-Script -Name DiagVice
```

To see which version is installed:

```powershell
Get-InstalledScript -Name DiagVice
```

## Without internet on the device

1. On another PC, download `DiagVice.ps1` from this folder and copy it to a USB drive.
2. On the device, open the command window (Shift+F10) and find the drive letter, for example `D:`.
3. Run it from the drive:

```
powershell -STA -ExecutionPolicy Bypass -File D:\DiagVice.ps1
```

## Optional: the support upload and the network share

The "Support upload" choice in Send logs is only shown when an upload address is configured, and the "Network share" choice has its path filled in when a share path is configured. Put a file named `DiagVice.config.json` next to the script or in `C:\ProgramData\DiagVice`. Both keys are optional; backslashes are doubled in JSON:

```json
{
  "UploadUrl": "https://<account>.blob.core.windows.net/<container>?<write-only SAS>",
  "SharePath": "\\\\server\\share\\DiagVice"
}
```

The same values can be given with `-UploadUrl` and `-SharePath`. Use a storage account your organisation owns and a SAS that can only create and write. The logs contain user names, tenant and device IDs. See the [README](README.md) for the requirements.

## Remove it

Delete the script file. Installed from PowerShell Gallery:

```powershell
Uninstall-Script -Name DiagVice
```

Reports and collected logs are in `C:\ProgramData\DiagVice`. Delete that folder when the case is closed.

## Next

How to read the result: [guide for supporters](GUIDE.md).
