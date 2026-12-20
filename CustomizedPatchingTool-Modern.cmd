@echo off
rem Opens the Customized Patching Tool in the modern window (the classic one is CustomizedPatchingTool.cmd).
rem The console stays open only if the window cannot start, and then shows why.
title Customized Patching Tool (modern)
rem Unblock files copied from another computer (a command, so the execution policy does not apply).
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath '%~dp0.' -File | Unblock-File -ErrorAction SilentlyContinue" >nul 2>&1
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File "%~dp0ModernUI.ps1"
if errorlevel 1 (
    echo.
    echo The window could not start. The reason is shown above and saved in:
    echo   "%ProgramData%\CustomizedPatchingTool\startup-error.log"
    echo.
    powershell.exe -NoProfile -Command "Get-ExecutionPolicy -List | Format-Table -AutoSize"
    pause
)
