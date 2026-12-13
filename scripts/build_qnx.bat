@echo off
setlocal

set TARGET=%1
if "%TARGET%"=="" set TARGET=x86_64

if "%QNX_HOST%"=="" (
    echo ERROR: QNX SDP 8.0 environment not initialized.
    echo Run C:\qnx800\qnxsdp-env.bat first ^(adjust path to your QNX install directory^).
    exit /b 1
)

if not exist "build\%TARGET%" mkdir "build\%TARGET%"

echo Compiling QNX-SafetyGate for %TARGET%...
qcc -Vgcc_nto%TARGET% -Wall -Wextra -O2 src\safety_gate_resmgr.c src\safety_policy.c -o build\%TARGET%\safety_gate_resmgr -lslog2
if errorlevel 1 exit /b 1

qcc -Vgcc_nto%TARGET% -Wall -Wextra -O2 src\safety_supervisor.c -o build\%TARGET%\safety_supervisor
if errorlevel 1 exit /b 1

qcc -Vgcc_nto%TARGET% -Wall -Wextra -O2 src\ai_agent_bridge.c -o build\%TARGET%\ai_agent_bridge
if errorlevel 1 exit /b 1

echo [ok] Built QNX-SafetyGate binaries in build\%TARGET%\
dir "build\%TARGET%"
