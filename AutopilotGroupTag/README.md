# Autopilot Group Tag

A Windows Forms tool for supporters. It registers a device in Windows Autopilot, sets the group tag picked from a list, and waits until Intune has assigned a deployment profile before Windows continues.

It can run by hand in OOBE (Shift+F10) or start automatically from an unattended USB install.

Current version: 2.7.0. See the release notes in the script header.

## Files

| File | Purpose |
|---|---|
| `Set-AutopilotGroupTag.ps1` | The tool. Settings are at the top of the script. |
| `GroupTags.example.txt` | Example list of group tags. Copy it to `GroupTags.txt` next to the script. |
| `Run.cmd` | Starts the newest `Set-AutopilotGroupTag*.ps1` in its folder. Restarts the device when done. |
| `Start-GroupTag.ps1` | Launcher used from the answer file. Finds the `GroupTag` folder on the USB stick, copies it to `C:\Windows\Setup\Scripts\GroupTag`, runs the newest script with `-NoRestart` and deletes the copy afterwards. |
| `autounattend.example.xml` | Example answer file with the launcher in the specialize pass. |

## What the tool does

1. Waits for network. Without a cable it tries Wi-Fi profiles from the USB stick, and the supporter can pick a Wi-Fi network and type its password.
2. Corrects the clock against Microsoft server time.
3. Gets a Microsoft Graph token with an app registration (client secret).
4. Shows the current Autopilot record and group tag, and warns when several records exist for the serial number.
5. Imports the hardware hash if the device is not registered. Import errors are explained, for example a device that is registered in another tenant.
6. Sets the group tag if it differs, and shows the change from old to new tag.
7. Waits until Intune has assigned the deployment profile. A profile that is still being assigned does not count.
8. Restarts, continues Windows setup (`-NoRestart`), or finishes without restart on a device that is already enrolled.

Graph calls are retried on throttling (429, 503, 504). The Autopilot sync is optional, because Intune allows about one sync every 10 minutes per tenant.

## Re-register

The Re-register tick box is for devices whose Autopilot record does not match their hardware, for example records created by a reseller, or duplicates. After a confirmation it deletes the Intune device, the Entra device and every Autopilot record with the device's serial number, then imports the device's own hardware hash with the chosen tag. An enrolled device must be reset or reinstalled afterwards.

## Requirements

- App registration with these application permissions and admin consent:
  - `DeviceManagementServiceConfig.ReadWrite.All`: registration and group tag.
  - `DeviceManagementManagedDevices.ReadWrite.All`: needed for Re-register.
  - `Device.ReadWrite.All`: optional, deletes the Entra device on Re-register.
- Windows 10 1703 or later, run as administrator or SYSTEM. The hardware hash cannot be read in WinPE.
- Network: a cable, or Wi-Fi with a driver that Windows includes. Enterprise (802.1X) Wi-Fi is not supported.
- Dynamic device groups based on the group tag, for example `(device.devicePhysicalIds -any (_ -eq "[OrderID]:DK-Shared-OFFICE"))`, each assigned a deployment profile.

## Configuration

Group tags live only in `GroupTags.txt` next to the script, one per line:

```
TALAP
TAWRK
```

or with a site name shown next to the tag:

```
Denmark (Office) = DK-Shared-OFFICE
```

Lines starting with `#` are ignored. Save the file as UTF-8.

At the top of `Set-AutopilotGroupTag.ps1`:

- `$TenantId`, `$ClientId`, `$ClientSecret`
- `$TimeZoneId`: set before the window opens, empty to leave as is
- Branding: `$BrandTitle`, `$BrandSubtitle`, `$BrandColor`, and `banner.png` and `icon.ico` next to the script
- Wi-Fi: `$WifiProfilePattern` (default `WiFi*.xml`), `$WifiConnectSeconds`
- Re-register: `$ReRegisterDefault`, `$DeleteEntraDevice`
- Timeouts: `$NetworkTimeoutMinutes`, `$ImportTimeoutMinutes`, `$AssignTimeoutMinutes`, `$DeleteTimeoutMinutes`

Do not commit a real client secret. Keep the configured copy on the USB stick only, and use a dedicated app registration with a short secret lifetime.

## Wi-Fi profile on the USB stick

Export a profile on a PC that is connected to the network:

```
netsh wlan export profile name="YourSSID" key=clear folder=E:\GroupTag
```

`key=clear` stores the Wi-Fi password in plain text in the file, so protect the USB stick.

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
E:\GroupTag\GroupTags.txt
E:\GroupTag\Run.cmd
E:\GroupTag\WiFi-YourSSID.xml   (optional)
E:\GroupTag\banner.png          (optional)
E:\GroupTag\icon.ico            (optional)
```

Add to the specialize pass of the answer file, after the command that extracts the embedded files:

```xml
<RunSynchronousCommand wcm:action="add">
    <Order>3</Order>
    <Path>powershell.exe -WindowStyle "Hidden" -ExecutionPolicy "Bypass" -NoProfile -File "C:\Windows\Setup\Scripts\Start-GroupTag.ps1"</Path>
</RunSynchronousCommand>
```

and embed `Start-GroupTag.ps1` as a file written to `C:\Windows\Setup\Scripts\Start-GroupTag.ps1`. See `autounattend.example.xml`. The example is based on an answer file from schneegans.de that applies the image with DISM from WinPE, so `sources\$OEM$` is not used. Note that it wipes disk 0.

The launcher writes one line per run to `C:\Windows\Setup\Scripts\GroupTag.log`.
