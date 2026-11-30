# DiagVice

A single PowerShell script that diagnoses Windows Autopilot and Intune enrollment problems on the device itself. It reads registry, event logs, Intune Management Extension logs, TPM, join state and network reachability, and turns them into a list of findings with resolved error codes.

It runs in OOBE (Shift+F10) and in the full OS. No modules and no Graph access are needed.

Status: run on an unmanaged PC and on a device with a failed Enrollment Status Page. Not yet run across the other failure types it checks for, so expect fixes.

Install: see [INSTALL.md](INSTALL.md). Supporters: see the [guide](GUIDE.md).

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
| `-Advanced` | Open the window with the details already shown. |
| `-Theme` | `Vice` (default), `Light` or `Dark`. Colours of the window. Nothing is saved between runs. |
| `-UploadUrl` | Azure Blob Storage container address with a write-only SAS. Enables "Send to support". See below. |
| `-Collect` | Also collect raw logs (IME logs, MDM diagnostics cab, event logs, registry exports) into a zip. |
| `-Days` | How far back to read event logs. Default 7. |
| `-SkipNetwork` | Skip endpoint, TLS and time checks. |
| `-OutputPath` | Folder for reports. Default `C:\ProgramData\DiagVice`. |
| `-PassThru` | Return the report object to the pipeline. |

## Window

The window is built for a first-line supporter. It has the layout of the 1.3 window with the look of the other Vice tools. It is a fixed 780 px wide window, 438 px high, so it fits on a 1024 x 768 OOBE screen. The details fold out below and make it 720 px high.

- **Header:** the title, and under it computer name and serial number. On the right the version and the author. A line in the accent colour separates the header from the rest. The title bar shows the tool, version, author and computer name.
- **Left column:** one row per check, live. A hollow circle is waiting, a triangle is running, a green check mark is done without findings, an amber check mark is done with warnings and a red cross is done with errors.
- **Right column:**
  - A verdict card with a colour bar (red when a problem was found, amber for things to check, green when nothing was found, grey while running or when the device is simply not managed), the headline and the conclusion in one sentence. The verdict shows the most likely root cause: the highest severity first, and within it the finding that usually causes the others (clock and network, TPM, profile, join, enrollment, ESP, apps).
  - The five phases (Profile, Join, Enrollment, Device setup, User setup; a phase after a failed phase is shown as pending).
  - The numbered steps under "Do this now".
- **Progress bar and status line** across the full width.
- **Buttons:** `Copy to ticket`, `Show details` / `Hide details`, `Collect logs`, `Save to USB`, `Send to support` (only when a valid upload address is configured), `Run again` and `Close`. `Run again` repeats all checks in the same window and writes a new report. The buttons that need results are disabled until the checks are done. `Esc` closes the window.
- **Details** fold out below the buttons: all findings (severity, area, finding) with the message and steps of the selected one, the log, `Open report` and `All details`. `-Advanced` opens the window with the details already shown.
- `Copy to ticket` puts a plain-text summary on the clipboard: tool and version, time, computer, serial number, model, OS build, verdict, phases, steps, and all errors and warnings. The same text is written to a `.txt` file next to the reports on every run.
- **Themes:** `Vice` (default, dark with magenta accent), `Light` and `Dark`, chosen with `-Theme`. The title bar is made dark on dark themes where Windows allows it.

The checks run in a second runspace (the script starts itself with `-Console -WorkerState`), so the window stays responsive while slow checks run. If the script is not running from a file, or the worker cannot start, the checks run in the window's own thread instead. Closing the window stops the checks. The endpoint test starts all TCP connections at once and then does the TLS handshakes one by one.

Collecting logs, saving to USB and sending to support run the same way, in a third runspace (the script starts itself with `-JobState`). While one runs, the three buttons are disabled and the status line shows the current step and the elapsed seconds. Closing the window stops the job. If the runspace cannot be created, the work runs in the window's own thread and the window does not respond until it is done.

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

## Language

The tool is English only.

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
