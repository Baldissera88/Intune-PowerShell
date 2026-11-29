# DiagVice

A single PowerShell script that diagnoses Windows Autopilot and Intune enrollment problems on the device itself. It reads registry, event logs, Intune Management Extension logs, TPM, join state and network reachability, and turns them into a list of findings with resolved error codes.

It runs in OOBE (Shift+F10) and in the full OS. No modules and no Graph access are needed.

Status: version 1.0 ran on one unmanaged PC. Everything added since then, including the verdict, phases, window layout and languages in 1.2.0 and the USB and upload transfer in 1.3.0, has not been run on a device yet. Expect fixes.

## Usage

Window with live progress, a verdict, the steps to take and buttons for ticket text and log collection (default):

```powershell
powershell.exe -STA -ExecutionPolicy Bypass -File .\DiagVice.ps1
```

Console output only:

```powershell
.\DiagVice.ps1 -Console
```

Run elevated.

## Parameters

| Parameter | Purpose |
|---|---|
| `-Console` | Do not open the window; write everything to the console. Used automatically when the session is not interactive. |
| `-Advanced` | Open the window with the details (findings list, log, report buttons) already expanded. |
| `-Language` | `auto` (default), `da`, `en`, `de`, `fr` or `it`. Language of the window, the console summary and the reports. `auto` uses the Windows display language and falls back to English. |
| `-UploadUrl` | Azure Blob Storage container address with a write-only SAS. Enables "Send to support". See below. |
| `-Collect` | Also collect raw logs (IME logs, MDM diagnostics cab, event logs, registry exports) into a zip. |
| `-Days` | How far back to read event logs. Default 7. |
| `-SkipNetwork` | Skip endpoint, TLS and time checks. |
| `-OutputPath` | Folder for reports. Default `C:\ProgramData\DiagVice`. |
| `-PassThru` | Return the report object to the pipeline. |

## Window

The default view is built for a first-line supporter:

- A verdict with a colour: red when a problem was found, amber for things to check, green when nothing was found, grey while running or when the device is simply not managed.
- A conclusion in one sentence and a short numbered list under "Do this now". The verdict shows the most likely root cause: the highest severity first, and within it the finding that usually causes the others (clock and network, TPM, profile, join, enrollment, ESP, apps).
- A phase line with five phases: Profile, Join, Enrollment, Device setup and User setup. A phase after a failed phase is shown as pending.
- `Copy to ticket` puts a plain-text summary on the clipboard: tool and version, time, computer, serial number, model, OS build, verdict, phases, steps, and all errors and warnings. The same text is written to a `.txt` file next to the reports on every run.
- `Show details` expands the findings list (with the steps for the selected finding), the log, `Open report` and `All details`. `-Advanced` starts expanded.

## Getting the logs off the device

The window has two ways to hand over the log package (a zip with the reports, IME logs, MDM diagnostics cab, event logs and registry exports):

- **Save to USB** copies the zip, the ticket text and the HTML report to a `DiagVice` folder on the first USB drive found. Needs no setup and no network.
- **Send to support** uploads the zip to an Azure Blob Storage container. The button is only shown when an upload address is configured.

The upload address is a container URL with a SAS token. It is never stored in the script. Give it with `-UploadUrl`, or put it in a `DiagVice.config.json` next to the script or in the output folder:

```json
{ "UploadUrl": "https://<account>.blob.core.windows.net/<container>?sv=...&sp=c&se=...&spr=https&sig=..." }
```

The script refuses the address unless it is https, points at `*.blob.core.windows.net`, is signed, has not expired, and only has the permissions create, write or add. A SAS that can read, list or delete is rejected, so the address cannot be used to see what other devices uploaded. The signature is never written to the log.

Recommended SAS: a private container, permission **Create** only, HTTPS only, a short expiry, and issued from a stored access policy so it can be revoked. The log package contains user names, tenant and device IDs, so only upload to storage owned by the organisation the device belongs to.

With `-Console -Collect`, the zip is uploaded automatically when a valid address is configured.

## Languages

Danish, English, German, French and Italian. The drop-down in the window header switches every text immediately without running the checks again. In the console and the reports the language comes from `-Language`. Raw technical data (registry values, event messages, error code descriptions, the `All details` tables) stays in English.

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

An HTML report, a JSON report and a plain-text summary for tickets are written to the output folder. The HTML report starts with the verdict, the phases and the steps. In the JSON report each finding has `Id`, `Severity`, `Area`, `Priority`, `Message`, `Steps` and `Values`; `Verdict` and `Phases` are included. The endpoint test connects directly and does not use a proxy.

Branding for the window (title and colour) is set with `$BrandTitle` and `$BrandColor` in the main section of the script.
