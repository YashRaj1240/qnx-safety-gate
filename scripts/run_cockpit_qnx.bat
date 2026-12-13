@echo off
cd /d "%~dp0\.."
set PY=python
if exist "C:\Users\91736\AppData\Local\Programs\Python\Python310\python.exe" set PY=C:\Users\91736\AppData\Local\Programs\Python\Python310\python.exe

if exist "qnx_vm\id_qnx" (
    %PY% scripts\qnx_vm_bootstrap.py
    if errorlevel 1 exit /b 1
    if "%QNX_SSH_TARGET%"=="" set QNX_SSH_TARGET=root@127.0.0.1
    if "%QNX_SSH_PORT%"=="" set QNX_SSH_PORT=2222
    if "%QNX_SSH_KEY%"=="" set QNX_SSH_KEY=%~dp0..\qnx_vm\id_qnx
) else (
    if "%QNX_SSH_TARGET%"=="" (
        echo NOTE: QNX_SSH_TARGET not set. Running local simulation mode, or set QNX_SSH_TARGET=qnxuser@127.0.0.1
    )
)

echo Starting QNX-SafetyGate Cockpit (QNX_SSH_TARGET=%QNX_SSH_TARGET%)...
echo Open http://127.0.0.1:8080 in your browser.
%PY% -m uvicorn dashboard.server:app --host 127.0.0.1 --port 8080
