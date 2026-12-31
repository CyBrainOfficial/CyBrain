@echo off
title CyBrain - CLI Lab Recon Runner
cd /d "%~dp0windows_brain"
if exist "venv\Scripts\activate.bat" (
    call "venv\Scripts\activate.bat"
) else if exist "%USERPROFILE%\venv\Scripts\activate.bat" (
    call "%USERPROFILE%\venv\Scripts\activate.bat"
)
echo [CyBrain] Running Full Level 1 + Level 2A Recon against local lab...
python recon_manager.py --lab
pause
