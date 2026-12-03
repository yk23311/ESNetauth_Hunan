@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0netdiag.ps1" %*
pause
