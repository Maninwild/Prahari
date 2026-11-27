@echo off
title Prahari v2.1
setlocal EnableDelayedExpansion
cd /d "%~dp0"
echo ==========================================
echo   Prahari v2.1 - automatic start
echo ==========================================

rem --- Find Python (3.12 preferred, then any Python 3) ---
set "PY="
py -3.12 --version >nul 2>&1 && set "PY=py -3.12"
if not defined PY py -3 --version >nul 2>&1 && set "PY=py -3"
if not defined PY python --version >nul 2>&1 && set "PY=python"
if not defined PY (
  echo [ERROR] Python not found. Install Python 3.12 from python.org and tick "Add Python to PATH".
  goto end
)
echo [OK] Python: !PY!

rem --- Check Node.js (needed for the demo board) ---
node --version >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Node.js not found. Install Node.js 22 or newer from nodejs.org.
  goto end
)
echo [OK] Node.js found

rem --- Create virtual environment on first run ---
if not exist .venv\Scripts\python.exe (
  echo Creating virtual environment...
  !PY! -m venv .venv
  if errorlevel 1 ( echo [ERROR] Could not create .venv & goto end )
)

rem --- Install packages only when requirements.txt changed ---
fc /b requirements.txt .venv\installed.txt >nul 2>&1
if errorlevel 1 (
  echo Installing packages, first run takes a few minutes...
  .venv\Scripts\python.exe -m pip install --upgrade pip >nul
  .venv\Scripts\python.exe -m pip install -r requirements.txt
  if errorlevel 1 ( echo [ERROR] Package install failed. Check your internet connection. & goto end )
  copy /y requirements.txt .venv\installed.txt >nul
) else (
  echo [OK] Packages already installed
)

rem --- Open both pages in the browser after the services start ---
start "" /b cmd /c "timeout /t 6 /nobreak >nul & start http://127.0.0.1:3000/ & start http://127.0.0.1:8000/"

echo.
echo Starting Prahari...
echo   Demo board : http://127.0.0.1:3000/
echo   Workspace  : http://127.0.0.1:8000/
echo   API docs   : http://127.0.0.1:8000/docs
echo Keep this window open. Press Ctrl+C to stop.
echo.
.venv\Scripts\python.exe run_demo.py

:end
echo.
pause
