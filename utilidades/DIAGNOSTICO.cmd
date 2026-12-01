@echo off
setlocal
set "RTICS_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "RTICS_PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
"%RTICS_PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\app\RTICS.ps1" -Mode Diagnostic
if errorlevel 1 (
  echo.
  echo Windows impidio ejecutar el script o hubo un error de inicio.
  echo Fotografia el mensaje. Las directivas impuestas por Windows pueden impedir la ejecucion.
  pause
)
endlocal
