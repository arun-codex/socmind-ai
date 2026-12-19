@echo off
setlocal
set "ROOT=%~dp0"
echo Starting SOCMind AI Phase 3.7 Preview Check...
powershell.exe -NoProfile -File "%ROOT%scripts\p37_preview.ps1" -Action open
if errorlevel 1 (
  echo.
  echo Startup stopped safely. Inspect status with:
  echo   powershell.exe -NoProfile -File "%ROOT%scripts\p37_preview.ps1" -Action status
  pause
  exit /b 1
)
endlocal
