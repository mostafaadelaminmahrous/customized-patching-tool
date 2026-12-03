@echo off
rem SCCM Port Checker (client side): run it on a client, enter the SCCM servers, and it checks
rem every port the client needs to reach them. No install and no admin rights needed.
rem Command line:  SccmPortChecker.cmd -Servers CM01,10.10.1.21 -NoGui
title SCCM Port Checker
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Unblock-File -LiteralPath '%~dp0SccmPortChecker.ps1' -ErrorAction SilentlyContinue" >nul 2>&1
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File "%~dp0SccmPortChecker.ps1" %*
set RC=%errorlevel%
if "%~1"=="" if %RC% GEQ 2 pause
exit /b %RC%
