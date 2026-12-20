@echo off
rem SCCM to Agent Port Checker: enter (or import) a list of SCCM servers and a list of agents
rem (names or IPs), click "Check ports": every agent is checked from every SCCM server over the
rem ports SCCM needs (445, 135, RPC, 2701, 3389, 5985, ping). Closed ports are red, with a report
rem and ticket text for the security team. Same check as the Port check page of the main tool.
title SCCM to Agent Port Checker
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath '%~dp0.' -File | Unblock-File -ErrorAction SilentlyContinue" >nul 2>&1
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File "%~dp0ClientHealth-GUI.ps1" -PortsOnly
if errorlevel 1 (
    echo.
    echo The window could not start. The reason is shown above and saved in:
    echo   "%ProgramData%\CustomizedPatchingTool\startup-error.log"
    echo.
    pause
)
