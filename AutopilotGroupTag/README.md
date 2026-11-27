# Autopilot Group Tag

A small Windows Forms tool for supporters. It registers a device in Windows Autopilot, sets the group tag picked from a dropdown, and waits until Intune has assigned a deployment profile before Windows continues.

It can run by hand in OOBE (Shift+F10) or start automatically from an unattended USB install.

## Files

| File | Purpose |
|---|---|
| `Set-AutopilotGroupTag.ps1` | The tool. Configuration is at the top of the script. |
| `Run.cmd` | Starts the tool by hand. Restarts the device when done. |
| `Start-GroupTag.ps1` | Launcher used from the unattend file. Finds the `GroupTag` folder on the USB stick, copies it to `C:\Windows\Setup\Scripts\GroupTag`, runs the tool with `-NoRestart` and deletes the copy afterwards. |
| `autounattend.example.xml` | Example answer file with the launcher added to the specialize pass. |

## What the tool does

1. Waits for network and corrects the clock against Microsoft server time.
2. Gets a Microsoft Graph token with an app registration (client secret).
3. Imports the hardware hash if the device is not registered in Autopilot.
4. Sets the group tag if it differs.
5. Waits until Intune assigns a deployment profile after the change.
6. Restarts, or with `-NoRestart` lets Windows setup continue to OOBE.

Graph calls are retried on throttling (429, 503, 504). The Autopilot sync is optional, because Intune allows about one sync every 10 minutes per tenant.

## Requirements

- App registration with the application permission `DeviceManagementServiceConfig.ReadWrite.All` and admin consent.
- Windows 10 1703 or later, run as administrator or SYSTEM. The hardware hash cannot be read in WinPE.
- Wired network when started from the unattend file. Wi-Fi is not configured at that stage.
- Dynamic device groups based on the group tag, for example `(device.devicePhysicalIds -any (_ -eq "[OrderID]:NMLAP"))`, each assigned a deployment profile.

## Configuration

Edit the top of `Set-AutopilotGroupTag.ps1`:

- `$TenantId`, `$ClientId`, `$ClientSecret`
- `$GroupTags`: ordered list shown in the dropdown
- `$TimeZoneId`: set before the window opens, empty to leave as is
- `$BrandTitle`, `$BrandSubtitle`, `$BrandColor`, `$BannerPath`, `$BannerFullWidth`
- Timeouts: `$NetworkTimeoutMinutes`, `$ImportTimeoutMinutes`, `$AssignTimeoutMinutes`

Do not commit a real client secret. Keep the configured copy on the USB stick only, and use a dedicated app registration with a short secret lifetime.

## Use by hand

In OOBE press Shift+F10, go to the USB stick and run:

```
GroupTag\Run.cmd
```

## Use from an unattended USB install

USB stick layout:

```
E:\autounattend.xml
E:\GroupTag\Set-AutopilotGroupTag.ps1
E:\GroupTag\Run.cmd
E:\GroupTag\banner.png        (optional)
```

Add to the specialize pass of the answer file, after the command that extracts the embedded files:

```xml
<RunSynchronousCommand wcm:action="add">
    <Order>3</Order>
    <Path>powershell.exe -WindowStyle "Hidden" -ExecutionPolicy "Bypass" -NoProfile -File "C:\Windows\Setup\Scripts\Start-GroupTag.ps1"</Path>
</RunSynchronousCommand>
```

and embed `Start-GroupTag.ps1` as a file written to `C:\Windows\Setup\Scripts\Start-GroupTag.ps1`. See `autounattend.example.xml`. The example is based on an answer file from schneegans.de that applies the image with DISM from WinPE, so `sources\$OEM$` is not used.

The launcher writes one line per run to `C:\Windows\Setup\Scripts\GroupTag.log`.

## Version

See the release notes in the script header. Current version: 1.8.0.
