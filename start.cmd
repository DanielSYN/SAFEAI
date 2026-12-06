@echo off
setlocal
pushd "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo safeAI needs Node.js 18 or newer. Install it from https://nodejs.org and run this file again.
  pause
  popd
  exit /b 1
)

if not exist "node_modules" (
  echo Installing safeAI once. This takes a minute.
  call npm install --no-audit --no-fund
  if errorlevel 1 (
    echo The install failed. Read the messages above, then run this file again.
    pause
    popd
    exit /b 1
  )
)

call npm start
if errorlevel 1 pause
popd
