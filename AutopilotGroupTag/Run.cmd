@echo off
rem Starts the newest Set-AutopilotGroupTag*.ps1 in this folder
for /f "delims=" %%f in ('dir /b /o:-d "%~dp0Set-AutopilotGroupTag*.ps1"') do (
    powershell.exe -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0%%f"
    goto :eof
)
