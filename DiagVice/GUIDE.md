# DiagVice guide for supporters

DiagVice checks a Windows device that is stuck or failing in Autopilot or Intune enrollment and tells you in plain words what is wrong and what to do next. It only reads from the device, unless you start it with `-TestAttestation` (see "When setup stops at Securing your hardware" below).

## Start it

On the device, at any screen during setup, press **Shift+F10** to open a command window. On some laptops it is **Shift+Fn+F10**. In a normal Windows session, open PowerShell as administrator instead.

Type these three lines, one at a time:

```
powershell
irm https://raw.githubusercontent.com/Baldissera88/Intune-PowerShell/main/DiagVice/DiagVice.ps1 -OutFile C:\DiagVice.ps1
powershell -STA -ExecutionPolicy Bypass -File C:\DiagVice.ps1
```

The device needs internet access for the second line. The window opens at once and the checks run in the background. They take about half a minute.

## Read the result

The main window is all you normally need.

| Part | What it tells you |
|---|---|
| Left column | The three groups of the Enrollment Status Page, as the user sees them: Device preparation, Device setup and Account setup. A hollow circle is waiting, a triangle is running, a check mark is done and a cross is failed. The group that has failed, or else the one that is running, opens and shows its steps. |
| Verdict card | The headline and the sentence under it tell you what is going on. See the list below. |
| Do this now | The steps to take, in order. Follow them from the top. |

The verdict is one of these:

- **Setup failed** (red). A step of the Enrollment Status Page failed. The sentence names the group and the failed parts (or the step and the error code with its meaning) and says what the apps were doing when the page stopped: the failed app, or how many apps were installed, which one was installing and how many had not started. It also tells when the event logs hold many network errors, and when a platform script failed. Follow the steps.
- **A problem was found** (red). Something is wrong that is not a failed setup step, for example no Intune enrollment or an expired certificate. Follow the steps.
- **Setup is running** (accent colour). Nothing is wrong so far. The sentence says which step is running, and the profile name when it is known. Wait, and press **Run again** to follow it. A device that is not enrolled or joined yet is normal at this point and is not reported as a problem. If nothing has moved after 30 minutes, hand the case over.
- **Device setup is complete** (green). The device phase finished. Account setup runs when the user signs in, unless the Enrollment Status Page profile turns it off. Nothing to do yet.
- **Things to check** (amber). Setup is not failing, but there are warnings. The sentence is the most likely one. They are all listed under **Show details**.
- **Setup is complete** or **No problems found** (green). Nothing was found.

Grey cards are not problems: **Waiting for sign-in** means the profile is downloaded and the user has not signed in yet, **No Autopilot profile** means the device is not registered in Autopilot (or its registration was removed), so Windows shows its standard sign-in page, and **This device is not managed** means there is nothing to diagnose. Error codes found in the event logs are only notes in the list and never decide the verdict by themselves. When setup failed on a device provisioned in the last 48 hours, the sentence also mentions network errors found there.

When setup stops at "Preparing your device for mobile management", DiagVice now says whether the Intune Management Extension failed to install, and how often and with which error. The log package then contains the installer log of the extension and the Code Integrity, AppLocker and installer events, so second-line support can see why. The package can contain file paths from blocked-file events.

## When setup stops at "Securing your hardware"

"Securing your hardware" is the first step of Device preparation. In this step the device proves to Intune that its TPM, the security chip, is genuine. This is called TPM attestation. Only two kinds of setup need it: self-deploying mode, and pre-provisioning (the technician flow that starts when you press the Windows key five times). A normal user-driven setup does not use it.

The Deployment list shows which one the device uses: "User-driven", "Self-deploying" or "User-driven with pre-provisioning (technician flow)", and whether TPM attestation is needed. When this step fails, the verdict says that the step is TPM attestation, names the TPM (maker, model and firmware) and shows what the logs say. When the last logged attestation succeeded but was slow (for example attempt 5 of 10 after 520 seconds), the verdict says the TPM is slow rather than broken. When nothing was logged for the current attempt, the setup page is showing a failure saved from the earlier attempt, so a restart is not enough: reset the device. The table "TPM attestation" under All details has the details. Some recent ST Micro and Nuvoton TPMs are named in Microsoft's known issue about attestation failures; the verdict says so when the maker matches, and then asks you to ask the manufacturer for a firmware update.

DiagVice only reads from the device unless you start it with `-TestAttestation`. With that switch, when this step has failed, the device is not enrolled and the tool runs as administrator, it also tests the attestation once. The test asks Microsoft's attestation service for an attestation identity certificate, so it creates or renews that certificate, it needs internet access and it takes up to 5 minutes. "Run again" repeats the test. The verdict says whether the test passed or failed. Without the switch, the table says "Not run" and how to start it.

What to do: follow "Do this now". Reset the device (a restart is not enough, because the saved failure comes back). With pre-provisioning on a user-driven profile, the fastest way is then to let the user sign in on the normal sign-in page, because that path needs no TPM attestation. To keep using pre-provisioning or self-deploying, install the newest BIOS and TPM firmware from the manufacturer, reset and try again. Send the logs to second-line support if it fails again.

During pre-provisioning and self-deploying nobody signs in, so "Waiting for sign-in" is not shown there, and not once the setup page has started either.

**Show details** unfolds the part for second-line support below the buttons:

- **Deployment**: which Autopilot profile and mode the device got, join type, tenant, device name template, the Enrollment Status Page settings in words, the apps the page tracks, Windows version and model. The name of the ESP profile is not stored on the device; look it up in Intune.
- The list of everything that was found. Select a line to see its message and steps.
- The log of what the tool did.
- **Open report** opens the HTML report, and **All details** opens every table the tool collected: pick a table in the list on the left. Select a row to read it in full in the box under the grid, and hold the mouse over a clipped cell to see all of it. **Esc** closes it.

**Run again** repeats all checks in the same window, for example after you have followed the steps or waited for an installation. Each run writes a new report.

## Hand the case over

If the steps do not solve it, send the result to second-line support in one of these ways.

1. **Copy to ticket** copies a short summary to the clipboard: device, profile, mode, join type, tenant, ESP settings, verdict, setup progress, steps and all errors and warnings. Paste it into the ticket. This is enough for most cases.
2. **Send logs** collects the full log package and sends it where you choose. A small window asks "Send logs to":
   - **Network share** copies the package to a folder on a file server. The path is often filled in already; if not, type it, for example `\\server\share\DiagVice`. If the share refuses the device, a small "Sign in" window asks for a user name and password (for example `DOMAIN\user`). Use your own account or the one your organisation tells you to use. The name and password are only used for this one copy. Nothing is stored or written to the log.
   - **USB drive** copies the package to a `DiagVice` folder on a USB drive. Insert the drive first.
   - **Support upload** uploads the package. It is only in the list when your organisation has set up an upload address.
   - **Keep on this PC** only builds the package and leaves it in `C:\ProgramData\DiagVice`, so you can copy it yourself.

   Press **Send** (or **Enter**), or **Cancel** (or **Esc**). If the path is wrong the window tells you and stays open. If you cancel the Windows sign-in, the log says where the package is.

Collecting the log package takes a minute or two. The window keeps responding, **Send logs** and **Run again** are greyed out until it is done, and the status line shows what it is doing and for how many seconds. Do not close the window meanwhile, because that stops the collection. The log shows when it is done.

## Where the files are

Every run writes three files to `C:\ProgramData\DiagVice`, named after the device and the time:

- `.txt` is the ticket summary.
- `.html` is the full report.
- `.json` is the same data for second-line support.

The log package is a `.zip` in the same folder. All of these contain user names, the tenant ID and device IDs. Only send them to your own organisation's support.

## Updates

The top of the window shows the version and whether a newer DiagVice is out. If it says that a newer version is out, click the text to open the page on GitHub, and get the new script from there. DiagVice does not update itself. "Could not check" is normal on a device without internet. On a device in setup (Autopilot, task sequence) the check is off, or run with `-NoUpdateCheck`.

## Good to know

- Run it while the device still shows the problem. Do not reset the device first.
- You can run it again at any time. Each run makes new files and does not touch the old ones.
- Closing the window stops the checks.
- **Esc** closes the window.
- If the window cannot open, the result is written in the command window instead.
- If a button has no text or the log shows a line starting with `Drawing error`, include that line when you hand the case over.
