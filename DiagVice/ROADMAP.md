# DiagVice roadmap

## Next release

Nothing planned.

## Done

### 1.8.0: version on the start page, and a check for updates at every start

- **The version at the top.** The window title, the top of the window, the first lines of the console and the reports show the version and the update state: "Up to date", "DiagVice X.Y.Z is out" with the link to the script on GitHub, "Could not check" or "Update check turned off".
- **A check at every start.** The script reads the version line of DiagVice.ps1 on GitHub in the background with a 3 second timeout, so an offline device is not slowed down. `-NoUpdateCheck` turns it off. It is also off as SYSTEM, in WinPE, in OOBE and ESP, when the output is a network share, and with the policy value `DisableUpdateCheck` = 1 under `HKLM\SOFTWARE\Policies\Vice\DiagVice`.
- **Nothing is replaced on its own.** A script run on a device does not update itself; it only says that a newer one is out.
