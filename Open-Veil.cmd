@echo off
setlocal
set "VEIL_BIN=%~dp0target\release\veil.exe"
if not exist "%VEIL_BIN%" (
    echo Build Veil first with cargo build --release --locked in this folder.
    pause
    exit /b 1
)
pushd "%~dp0" || exit /b 1
"%VEIL_BIN%" dashboard --tray
if errorlevel 1 (
    echo Could not start with the tray icon. Trying browser-only mode.
    "%VEIL_BIN%" dashboard
    if errorlevel 1 pause
)
popd
