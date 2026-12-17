# DiagVice

A single PowerShell script that diagnoses Windows Autopilot and Intune enrollment problems on the device itself. It reads registry, event logs, Intune Management Extension logs, TPM, join state and network reachability, and turns them into a list of findings with resolved error codes.

It runs in OOBE (Shift+F10) and in the full OS. No modules and no Graph access are needed.

Status: run on an unmanaged PC and on a device with a failed Enrollment Status Page. Not yet run across the other failure types it checks for, so expect fixes.

Install: see [INSTALL.md](INSTALL.md). Supporters: see the [guide](GUIDE.md).

## Usage

Window with live progress, a verdict, the steps to take and buttons for ticket text and sending the logs (default):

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
| `-UploadUrl` | Azure Blob Storage container address with a write-only SAS. Enables "Support upload" in Send logs. See below. |
| `-SharePath` | Network share folder for the logs, for example `\\server\share\DiagVice`. Enables "Network share" with the path filled in. See below. |
| `-Collect` | Also collect raw logs (IME logs, MDM diagnostics cab, event logs, registry exports) into a zip, and copy it to the share or upload it when one is configured. |
| `-Days` | How far back to read event logs. Default 7. |
| `-SkipNetwork` | Skip endpoint, TLS and time checks. |
| `-TestAttestation` | Run the TPM attestation test when setup stopped at "Securing your hardware" (see "TPM attestation" below). Without it DiagVice only reads. |
| `-OutputPath` | Folder for reports. Default `C:\ProgramData\DiagVice`. |
| `-NoUpdateCheck` | Do not look for a newer DiagVice at start. See "Updates" below. |
| `-PassThru` | Return the report object to the pipeline. |

## Window

The window is built for a first-line supporter. It has the layout of the 1.3 window with the look of the other Vice tools. It is a fixed 780 px wide window, 444 px high, so it fits on a 1024 x 768 OOBE screen. The details fold out below and make it up to 812 px high. On a low screen the details area gets less height and scrolls, and the window moves up when it would leave the screen.

- **Header:** the title, and under it computer name and serial number. On the right the version and the author. A line in the accent colour separates the header from the rest. The title bar shows the tool, version, author and computer name.
- **Left column:** "Setup progress", the three groups of the Enrollment Status Page: Device preparation, Device setup and Account setup. A hollow circle is waiting, a triangle is running, a check mark is done and a cross is failed. The group that has failed, or else the one that is running, opens and shows its steps, for example "Registering your device for mobile management (6, 0x80180005)". Each step takes at most two lines; the full text is in a tooltip. The data is the status the Enrollment Status Page itself writes to the registry, so the column shows what the user sees on the screen. The technical checks no longer have rows; their results are in the log under the details.
- **Right column:**
  - A verdict card with a colour bar and the headline and conclusion. There are six outcomes: "Setup failed" (red), which names the failed parts of the Enrollment Status Page ("all 4 parts show an error", or the one failed step with the meaning of its error code), says what the apps the page tracks were doing when it stopped (the failed app, or how many were installed, which one was installing and how many had not started), adds a sentence when the event logs hold 10 or more network errors (for example "server name could not be resolved") and when a platform script in the device context failed (both only on a device provisioned in the last 48 hours), "A problem was found" (red), "Setup is running" (accent colour: nothing is wrong, wait), "Things to check" (amber), "Device setup is complete" (green: the device phase finished and account setup waits for the user to sign in) and "Setup is complete" or "No problems found" (green). While setup is running, "not enrolled yet" and "not domain joined yet" are not reported as problems. A device that is not managed, that waits for sign-in, or that has no Autopilot profile assigned (for example because it was removed from Autopilot) gets a grey card. Error codes seen in the event logs never decide the verdict by themselves, but network error codes are mentioned when setup failed on a newly provisioned device. When the Autopilot profile name is known, "Setup is running" and "Waiting for sign-in" name it.
  - The numbered steps under "Do this now".
- **Progress bar and status line** across the full width. When done, the status line reads for example "13 checks done. 0 error(s), 1 warning(s), 3 note(s)."
- **Buttons:** `Copy to ticket`, `Show details` / `Hide details`, `Send logs`, `Run again` and `Close`. `Send logs` opens a small dialog, "Send logs to", where you pick the destination (see below); `Enter` sends and `Esc` cancels. `Run again` repeats all checks in the same window and writes a new report. The buttons are as wide as their text needs. The buttons that need results are disabled until the checks are done. `Esc` closes the window.
- **Details** fold out below the buttons: the **Deployment** list (Autopilot profile, mode, join type, tenant, device name template, when the profile was downloaded, Autopilot and Entra device IDs, the account the device enrolled with, the Enrollment Status Page settings in words, the apps the page tracks, Windows version and model), all findings (severity, area, finding) with a selected row in the window colours, the message and steps of the selected finding, the log, `Open report` and `All details`. `All details` opens a window with a list of every table the tool collected on the left and the selected table on the right, one line per row. Columns fit their content (at most 420 px) and the last one takes the rest. Clipped values show in full in a tooltip, and selecting a row shows the whole row in the box under the grid. The window is resizable, opens centred on the screen of the main window, `Up` and `Down` change table and `Esc` closes it. The name of the ESP profile is not stored on the device, so the list points to Intune for it. `-Advanced` opens the window with the details already shown.
- `Copy to ticket` puts a plain-text summary on the clipboard: tool and version, time, computer, serial number, model, OS build, verdict, setup progress, the deployment lines (profile, mode, join type, tenant, ESP settings), steps, and all errors and warnings. The same text is written to a `.txt` file next to the reports on every run.
- **Themes:** `Vice` (default, dark with magenta accent), `Light` and `Dark`, chosen with `-Theme`. The title bar is made dark on dark themes where Windows allows it.

The checks run in a second runspace (the script starts itself with `-Console -WorkerState`), so the window stays responsive while slow checks run. If the script is not running from a file, or the worker cannot start, the checks run in the window's own thread instead. Closing the window stops the checks. The endpoint test starts all TCP connections at once and then does the TLS handshakes one by one.

Collecting logs, copying to a share or a USB drive and the upload run the same way, in a third runspace (the script starts itself with `-JobState`). While one runs, `Send logs` and `Run again` are disabled and the status line shows the current step and the elapsed seconds. Closing the window stops the job. If the runspace cannot be created, the work runs in the window's own thread and the window does not respond until it is done.

## Getting the logs off the device

`Send logs` hands over the log package (a zip with the reports, IME logs, MDM diagnostics cab, event logs and registry exports) to one of four destinations. The package also holds the MSI installer logs from `C:\Windows\System32\config\systemprofile\AppData\Local\mdm` (the 10 newest, up to 20 MB each, in `MsiLogs`) and the event logs Code Integrity, AppLocker (MSI and Script, EXE and DLL) and the MsiInstaller events of the Application log. Blocked-file events can contain file paths:

- **Network share** copies the zip to a folder on a share, for example `\\server\share\DiagVice`. The path box is filled in from `-SharePath`, the config file or the path used earlier in the session. The first part (`\\server\share`) must exist; the folders after it are created. The path must be a UNC path of at most 240 characters without `<>"|?*:[]`, the backtick and control characters, and no folder name may be only dots, or end with a dot or a space (so no `..`).
- **USB drive** copies the zip, the ticket text and the HTML report to a `DiagVice` folder on the first USB drive found. Needs no setup and no network.
- **Support upload** uploads the zip to an Azure Blob Storage container. Only shown when a valid upload address is configured.
- **Keep on this PC** builds the zip and leaves it in the output folder.

The zip is built once and reused for the next destination. `Run again` makes a new one.

The share is first tried with the account that runs the script. During Autopilot setup that is the local system account, which a file server usually refuses, so DiagVice then shows its own small "Sign in" window ("Sign in to \\server\share to save the logs.") with a user name and a password box. Only one sign-in is asked per click. The user name and password are used for that copy only: the share is connected for the copy and disconnected again, and nothing is written to the log, the report or the config file, or kept for a later click. If the sign-in is cancelled the log says so and names where the zip is. If Windows already has a connection to that server with another account (error 1219), the copy is tried once more with the server's IPv4 address, because Windows keeps a separate session per spelling; if that fails too, the message says to disconnect it or restart first.

The upload address is a container URL with a SAS token. It is never stored in the script. Give it with `-UploadUrl`, or put it in a `DiagVice.config.json` next to the script or in the output folder. The share path works the same way with `-SharePath` or the `SharePath` key (the parameter wins, then the file next to the script, then the one in the output folder). Backslashes are doubled in JSON:

```json
{
  "UploadUrl": "https://<account>.blob.core.windows.net/<container>?sv=...&sp=c&se=...&spr=https&sig=...",
  "SharePath": "\\\\server\\share\\DiagVice"
}
```

An invalid share path gives a warning in the console and a line in the log, and is then ignored. A config file that cannot be read gives a warning. A share path that only comes from the config file in the output folder fills in the dialog, but `-Console -Collect` does not copy to it automatically; use `-SharePath` or the file next to the script for that.

The script refuses the address unless it is https, points at `*.blob.core.windows.net`, is signed, has not expired, and only has the permissions create, write or add. A SAS that can read, list or delete is rejected, so the address cannot be used to see what other devices uploaded. The signature is never written to the log.

Recommended SAS: a private container, permission **Create** only, HTTPS only, a short expiry, and issued from a stored access policy so it can be revoked. The log package contains user names, tenant and device IDs, so only upload to storage owned by the organisation the device belongs to.

With `-Console -Collect`, the zip is uploaded automatically when a valid address is configured, and copied to the share when a valid share path is configured. There is no sign-in prompt in console mode; if the share refuses the account, a warning with the message is written.

## Updates

The window title, the top of the window, the first lines of the console and the reports show the version and the update state: `Up to date`, `DiagVice X.Y.Z is out: <link to the script on GitHub>`, `Could not check` or `Update check turned off`.

At every start DiagVice reads the version line of `DiagVice.ps1` on GitHub (the first 4 KB, TLS 1.2, 3 second timeout) in the background, so an offline device is not slowed down. It only tells you that a newer script is out. It never downloads or replaces itself; download the new script yourself.

The check is off with `-NoUpdateCheck`, when running as SYSTEM, in WinPE, in OOBE and the Enrollment Status Page (user `defaultuser0`), when the output folder is a network share, and when the policy value `DisableUpdateCheck` = 1 (DWORD) exists under `HKLM\SOFTWARE\Policies\Vice\DiagVice`.

## Language

The tool is English only.

## What it checks

- Device: model, serial number, OS build, Secure Boot, disk space, pending reboot.
- Autopilot profile, including the decoded OOBE configuration and join type.
- Join state from `dsregcmd`, and for hybrid join the domain controller lookup and `NetSetup.LOG`.
- The deployment mode: user-driven, self-deploying, or user-driven with pre-provisioning (technician flow).
- TPM version, attestation capability and EK certificate, judged against the deployment mode, and the table "TPM attestation" (see below).
- MDM enrollment, MDM certificate, scheduled tasks and last successful sync.
- Enrollment Status Page categories and steps, and tracked items, with app names resolved from the IME logs.
- Win32 apps, MSI (LOB) apps and platform scripts, plus the latest errors in the IME logs.
- Whether the Intune Management Extension itself could not be installed: its MSI row, the failed installer attempts (event 1924) with exit code and log path, and the failing part of the installer log. When setup stops at "Preparing your device for mobile management", the verdict names this cause.
- Files that Code Integrity or AppLocker blocked (or would block, in audit mode) in the event window.
- TLS handshake to the Autopilot, Intune and Entra endpoints, signs of TLS inspection, proxy and clock offset.
- A merged timeline from the relevant event logs and a count of the error codes found in it.

## Deployment mode and TPM attestation

The mode in the Deployment list is one of three texts:

- **User-driven**: the profile does not use TPM attestation and the technician flow was not started.
- **Self-deploying**: the profile uses the self-deploying flags (the same test as before: the TPM required or device authentication bit of the OOBE configuration). Self-deploying stays self-deploying when it was started from the technician screen.
- **User-driven with pre-provisioning (technician flow)**: the profile is user-driven, but the technician flow was started (Windows key five times). The tool sees this in the Shell-Core event log (event 62404 with the screen `AutopilotWhiteGloveLanding`, or event 62407 named `CommercialOOBE_WhiteGlove_TechnicianFlow_Started`, newer than the last start of Windows), or in a policy cache `AutopilotMode` that is not 0. The raw `AutopilotMode` value is only shown in the table "Autopilot profile", together with `Derived.TechnicianFlow`, the time of the newest event that was found.

Self-deploying and the technician flow need TPM attestation. The Deployment list shows "TPM attestation: Needed" and the TPM (maker, model, firmware, version) in that case, and "Not needed" otherwise. The ticket text adds the TPM line when attestation is needed or when the step "Securing your hardware" failed.

The table "TPM attestation" (after "TPM" in All details and in the reports) has these rows, and leaves out the ones that are empty:

- `TPM`: maker, model and firmware, for example `ST Microelectronics ST33KTPM2XSPI, firmware 9.512.0.0, TPM 2.0 (spec 1.59)`.
- `EK certificate`, `Ready for attestation`, `Capable of attestation`, and `Needed by this deployment`.
- `Last attestation`: the newest cycle in the Autopilot log. Event 177 is the attempt (n of m), the newest event 157 at or after it is the duration, and an event 169 within 5 seconds of that 157 counts as "identity confirmed". A 169 on its own is never shown. When the cycle is older than the current attempt (the technician flow start, else the last start of Windows), the row says so and that nothing was logged since then. `AIK events` shows when events 253 or 191 were last seen; it only says that the AIK certificate was handled.
- `Attestation error 1` to `5`: the newest errors and warnings about the TPM, attestation, AIK or EK in the Autopilot and management service logs. The management service error 1005 with HRESULT 0x8007029c from `tpmoperations.cpp` is written whenever Windows loads its device key and is left out before the newest five are taken.
- `Known issue` (only when the step failed): the TPM manufacturer is ST Micro (`STM`) or Nuvoton (`NTC`). Microsoft lists attestation failures for recent models of these with RSA 3072-bit support (Autopilot known issues), so the maker is named in that issue; the model is not checked. The manufacturer ids are in `$script:TpmKnownIssueVendors`.
- `Attestation test` and `Attestation test output` (only when the step failed): either the result and the account it ran as, or why it did not run. See below.

When the step "Securing your hardware" has failed on a device that is not enrolled, the finding `Tpm.AttestationFailed` is raised. A failed step on a profile that looked user-driven is itself taken as the sign of pre-provisioning (`Derived.TechnicianFlowSource` is then `Setup step`). The verdict says that the step is TPM attestation, which the mode needs, and builds the text from the logs: "did not finish before the setup page gave up" when the step carries 0x800705b4; that the last logged attestation succeeded on attempt n of m after s seconds (so the TPM is slow, not broken); and that nothing was logged for the current attempt when the setup page is showing a failure saved from an earlier one. It then names the TPM and, for the known issue above, the maker. The steps start with a reset (a restart is not enough, the saved failure comes back). For pre-provisioning on a user-driven profile the next step is to let the user sign in on the normal sign-in page, which needs no TPM attestation, or to update the BIOS and TPM firmware and try again. For self-deploying the next step is the firmware update.

**Attestation test.** DiagVice only reads from the device unless `-TestAttestation` is given. With it, and only when the step "Securing your hardware" has failed, the device is not enrolled and the tool runs elevated, it runs `certreq.exe -enrollaik -config ""` once, with a limit of 5 minutes. That asks Microsoft's attestation service for an attestation identity certificate, so it creates or renews that certificate, it needs internet access, and it can take up to 5 minutes. It runs in the background check (the second runspace) or in console mode, never on the thread of the window, and "Run again" repeats it. The result is `Passed` (exit code 0), `Failed` with the error code and one line of text, or `Did not finish` after the limit, plus the last six lines of output and the account it ran as. Without the switch the row says how to start it.

"Waiting for sign-in" is not reported during pre-provisioning or self-deploying, nor once the setup page has started or failed.

## Output

An HTML report, a JSON report and a plain-text summary for tickets are written to the output folder. The HTML report starts with the verdict, the setup progress and the steps, and the Deployment table comes right after the findings. All details lists the table TPM attestation after TPM, and the tables MSI install attempts, Agent installer log (failure) and Blocked files (Code Integrity and AppLocker) after MSI (LOB) apps. When no Autopilot profile is assigned, the Deployment list shows "None assigned" and leaves out the values from an earlier registration; the Autopilot profile table keeps all raw values. In the JSON report each finding has `Id`, `Severity`, `Area`, `Priority`, `Message`, `Steps` and `Values`; the tables `MsiInstallAttempts` (Time, Name, ProductCode, ExitCode, Log), `InstallerLog` (Line) and `BlockedFiles` (Time, Source, Id, Kind, Message); `Verdict` (with `Tone`), `SetupProgress` (stage, three groups with their steps) and `Deployment` (name and value pairs) are included. The endpoint test connects directly and does not use a proxy.

The window title is set with `$BrandTitle` in the main section of the script.

## License

DiagVice is free to use, also at work and for customers, under the [Vice Tools License](LICENSE). The source code is public so you can see what the script does, but it may not be copied, changed or shared without permission.

For other uses or questions, write to [dbal.itx@gmail.com](mailto:dbal.itx@gmail.com).
