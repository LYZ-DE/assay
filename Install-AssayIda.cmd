@echo off
setlocal
powershell.exe -NoProfile -File "%~dp0Install-AssayIda.ps1" %*
set "ASSAY_INSTALL_RESULT=%ERRORLEVEL%"
if "%~1"=="" pause
exit /b %ASSAY_INSTALL_RESULT%
