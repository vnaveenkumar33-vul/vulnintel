@echo off
title VulnIntel
cd /d "%~dp0"
if not exist node_modules (
  echo Installing libraries - first time only...
  call npm install --no-fund
)
rem open the browser 2 seconds after the server starts
start "" /b cmd /c "timeout /t 2 /nobreak >nul & start "" http://localhost:4000"
node --env-file-if-exists=.env server\index.js
echo.
echo VulnIntel stopped.
pause
