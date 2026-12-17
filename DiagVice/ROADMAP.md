# DiagVice roadmap

## Next release: version on the start page, and a check for updates at every start

The same as in the other Vice apps, for a PowerShell script:

- **The version at the top.** The window title and the first line show the version (today 1.7.3) and the update state: "Up to date", "DiagVice X.Y.Z is out" with the download link, or "Could not check".
- **A check at every start.** The script asks GitHub for the latest DiagVice release in the background with a short timeout, so an offline device is not slowed down. `-NoUpdateCheck` turns it off for runs in Autopilot or a task sequence.
- **Nothing is replaced on its own.** A script run on a device does not update itself; it only says that a newer one is out.
