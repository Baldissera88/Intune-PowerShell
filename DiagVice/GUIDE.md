# DiagVice guide for supporters

DiagVice checks a Windows device that is stuck or failing in Autopilot or Intune enrollment and tells you in plain words what is wrong and what to do next. It only reads from the device. It changes nothing.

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
| Left column | The checks, one row each. A check mark is done, an amber check mark means warnings, a red cross means errors, a triangle is the check that is running. |
| Verdict card | Red: a problem was found. Amber: things to check. Green: no problems found. The sentence under the headline is the most likely cause. |
| Phase row | How far setup got: Profile, Join, Enrollment, Device setup, User setup. A red phase is where it stopped. |
| Do this now | The steps to take, in order. Follow them from the top. |

**Show details** unfolds the part for second-line support below the buttons:

- The list of everything that was found. Select a line to see its message and steps.
- The log of what the tool did.
- **Open report** opens the HTML report, and **All details** opens every table the tool collected.

**Run again** repeats all checks in the same window, for example after you have followed the steps or waited for an installation. Each run writes a new report.

## Hand the case over

If the steps do not solve it, send the result to second-line support in one of these ways.

1. **Copy to ticket** copies a short summary to the clipboard: device, verdict, phases, steps and all errors and warnings. Paste it into the ticket. This is enough for most cases.
2. **Save to USB** collects the full log package and copies it to a `DiagVice` folder on a USB drive. Insert the drive first.
3. **Send to support** uploads the same log package. The button is only there when your organisation has set up an upload address.

Collecting the log package takes a minute or two. The window keeps responding, the three buttons are greyed out until it is done, and the status line shows what it is doing and for how many seconds. Do not close the window meanwhile, because that stops the collection. The log shows when it is done.

## Where the files are

Every run writes three files to `C:\ProgramData\DiagVice`, named after the device and the time:

- `.txt` is the ticket summary.
- `.html` is the full report.
- `.json` is the same data for second-line support.

The log package is a `.zip` in the same folder. All of these contain user names, the tenant ID and device IDs. Only send them to your own organisation's support.

## Good to know

- Run it while the device still shows the problem. Do not reset the device first.
- You can run it again at any time. Each run makes new files and does not touch the old ones.
- Closing the window stops the checks.
- **Esc** closes the window.
- If the window cannot open, the result is written in the command window instead.
- If a button has no text or the log shows a line starting with `Drawing error`, include that line when you hand the case over.
