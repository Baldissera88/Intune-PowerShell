# Autopilot Deep Diag

A single PowerShell script that diagnoses Windows Autopilot and Intune enrollment problems on the device itself. It reads registry, event logs, Intune Management Extension logs, TPM, join state and network reachability, and turns them into a list of findings with resolved error codes.

It runs in OOBE (Shift+F10) and in the full OS. No modules and no Graph access are needed.

Status: first version, not yet verified on a device. Expect fixes.

## Usage

Console output:

```powershell
.\Get-AutopilotDeepDiag.ps1
```

Window with live progress, findings and buttons for report and log collection:

```powershell
powershell.exe -STA -ExecutionPolicy Bypass -File .\Get-AutopilotDeepDiag.ps1 -Gui
```

Run elevated.

## Parameters

| Parameter | Purpose |
|---|---|
| `-Gui` | Show the window instead of relying on console output. |
| `-Collect` | Also collect raw logs (IME logs, MDM diagnostics cab, event logs, registry exports) into a zip. |
| `-Days` | How far back to read event logs. Default 7. |
| `-SkipNetwork` | Skip endpoint, TLS and time checks. |
| `-OutputPath` | Folder for reports. Default `C:\ProgramData\AutopilotDeepDiag`. |
| `-PassThru` | Return the report object to the pipeline. |

## What it checks

- Device: model, serial number, OS build, Secure Boot, disk space, pending reboot.
- Autopilot profile, including the decoded OOBE configuration and join type.
- Join state from `dsregcmd`, and for hybrid join the domain controller lookup and `NetSetup.LOG`.
- TPM version, attestation capability and EK certificate, judged against the profile.
- MDM enrollment, MDM certificate, scheduled tasks and last successful sync.
- Enrollment Status Page categories and tracked items, with app names resolved from the IME logs.
- Win32 apps, MSI (LOB) apps and platform scripts, plus the latest errors in the IME logs.
- TLS handshake to the Autopilot, Intune and Entra endpoints, signs of TLS inspection, proxy and clock offset.
- A merged timeline from the relevant event logs and a count of the error codes found in it.

## Output

An HTML and a JSON report are written to the output folder. The endpoint test connects directly and does not use a proxy.

Branding for the window (title and colour) is set with `$BrandTitle` and `$BrandColor` in the main section of the script.
