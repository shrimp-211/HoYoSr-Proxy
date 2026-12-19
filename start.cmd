@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>&1
if errorlevel 1 (
  echo Install Node.js 22.12 or later first.
  pause
  exit /b 1
)
node src\cli.mjs %*
if errorlevel 1 pause
