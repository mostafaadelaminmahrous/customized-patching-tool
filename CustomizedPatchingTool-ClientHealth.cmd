@echo off
rem Opens the Customized Patching Tool "SCCM client health" window (agent health + port check).
rem The console stays open only if the window cannot start, and then shows why.
title Customized Patching Tool - SCCM client health
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath '%~dp0.' -File | Unblock-File -ErrorAction SilentlyContinue" >nul 2>&1
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File "%~dp0ClientHealth-GUI.ps1"
if errorlevel 1 (
    echo.
    echo The window could not start. The reason is shown above and saved in:
    echo   "%ProgramData%\CustomizedPatchingTool\startup-error.log"
    echo.
    pause
)
