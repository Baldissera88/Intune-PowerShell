# DiagVice

A single PowerShell script that diagnoses Windows Autopilot and Intune enrollment problems on the device itself. It reads registry, event logs, Intune Management Extension logs, TPM, join state and network reachability, and turns them into a list of findings with resolved error codes.

It runs in OOBE (Shift+F10) and in the full OS. No modules and no Graph access are needed.

Status: version 1.0 ran on one unmanaged PC. Everything added since then, including the verdict, phases, window layout and languages in 1.2.0, the USB and upload transfer in 1.3.0, and the new window with themes, tabs and background checks in 1.4.0, has not been run on a device yet. Expect fixes.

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
| `-Advanced` | Open the window on the Findings tab instead of the Overview tab. |
| `-Theme` | `Vice` (default), `Light` or `Dark`. Colours of the window; can also be changed with the Theme button. Nothing is saved between runs. |
| `-Language` | `auto` (default), `da`, `en`, `de`, `fr` or `it`. Language of the window, the console summary and the reports. `auto` uses the Windows display language and falls back to English. |
| `-UploadUrl` | Azure Blob Storage container address with a write-only SAS. Enables "Send to support". See below. |
| `-Collect` | Also collect raw logs (IME logs, MDM diagnostics cab, event logs, registry exports) into a zip. |
| `-Days` | How far back to read event logs. Default 7. |
| `-SkipNetwork` | Skip endpoint, TLS and time checks. |
| `-OutputPath` | Folder for reports. Default `C:\ProgramData\DiagVice`. |
| `-PassThru` | Return the report object to the pipeline. |

## Window

The window is built for a first-line supporter and follows the look of the other Vice tools. It is a fixed 900 x 640 window, so it fits on a 1024 x 768 OOBE screen.

- **Header:** the title, and under it computer name, serial number, model and OS build. Flat buttons on the right: `Copy to ticket`, `Save to USB`, `Send to support` (only when a valid upload address is configured), `Collect logs`, `Language` and `Theme`. The first four are disabled until the checks are done. `Language` and `Theme` open a menu. Theme and language change at once, without running the checks again.
- **Stat cards:** Errors, Warnings, Info and Checks (for example `7 / 12` while running). They update after every check.
- **Tabs:** Overview, Findings (n), Checks and Log. `-Advanced` opens on Findings.
  - **Overview:** a verdict card with a colour bar and a badge (red when a problem was found, amber for things to check, green when nothing was found, grey while running or when the device is simply not managed), the conclusion in one sentence, the five phases (Profile, Join, Enrollment, Device setup, User setup; a phase after a failed phase is shown as pending), the numbered steps under "Do this now", and up to four more errors and warnings under "Needs a look", each with an `Open` button that jumps to the finding. The verdict shows the most likely root cause: the highest severity first, and within it the finding that usually causes the others (clock and network, TPM, profile, join, enrollment, ESP, apps).
  - **Findings:** all findings, errors first, with the message and the numbered steps of the selected one.
  - **Checks:** the checks with their state and the number of findings each produced, live.
  - **Log:** the log, `Open report` and `All details`.
- **Status line:** the current check or result on the left, the tool name and version on the right (the author is shown as a tooltip).
- `Copy to ticket` puts a plain-text summary on the clipboard: tool and version, time, computer, serial number, model, OS build, verdict, phases, steps, and all errors and warnings. The same text is written to a `.txt` file next to the reports on every run. `Ctrl+C` on the Overview tab does the same, `Esc` closes the window and `Ctrl+Tab` switches tab.
- **Themes:** `Vice` (default, dark with magenta accent), `Light` and `Dark`. The title bar is made dark on dark themes where Windows allows it.

The checks run in a second runspace (the script starts itself with `-Console -WorkerState`), so the window stays responsive while slow checks run. If the script is not running from a file, or the worker cannot start, the checks run in the window's own thread instead. Closing the window stops the checks. The endpoint test starts all TCP connections at once and then does the TLS handshakes one by one.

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

Danish, English, German, French and Italian. The `Language` menu in the window header switches every text immediately without running the checks again. In the console and the reports the language comes from `-Language`. Raw technical data (registry values, event messages, error code descriptions, the `All details` tables) stays in English.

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

The window title is set with `$BrandTitle` in the main section of the script.
