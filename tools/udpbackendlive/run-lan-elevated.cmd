@echo off
for %%I in ("%~dp0..\..") do set "ROOT=%%~fI"
set "LOG=%ROOT%\docs\windows-udp\live\udp_lan_elevated_stdout_v2.log"
if not exist "%ROOT%\docs\windows-udp\live" mkdir "%ROOT%\docs\windows-udp\live"
echo START %DATE% %TIME% > "%LOG%"
rem Usage: run-lan-elevated.cmd -Lan <ipv4> -Wan <ipv4>
pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\udpbackendlive\run-lan.ps1" -Seconds 600 %* >> "%LOG%" 2>&1
echo EXIT=%ERRORLEVEL% >> "%LOG%"
