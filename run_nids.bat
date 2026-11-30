@echo off
title ML-Based NIDS - Host Operations Console
color 0A

echo ======================================================================
echo         ML-BASED NETWORK INTRUSION DETECTION SYSTEM (NIDS)
echo              Local Operations ^& Server Controller
echo ======================================================================
echo.

rem Detect Python
set "PYTHON_CMD="
for %%P in (python.exe) do set "PYTHON_CMD=%%~$PATH:P"

if not defined PYTHON_CMD (
    if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
        set "PYTHON_CMD=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    ) else if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" (
        set "PYTHON_CMD=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    ) else if exist "%LOCALAPPDATA%\Programs\Python\Python310\python.exe" (
        set "PYTHON_CMD=%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
    ) else (
        set "PYTHON_CMD=python"
    )
)

echo [i] Application Root : %~dp0
echo [i] Python Runtime   : %PYTHON_CMD%
echo ----------------------------------------------------------------------
echo.

:PROMPT_LOOP
set /p "USER_INPUT=Do you want to start the local server on app.py? (yes/exit): "

if /i "%USER_INPUT%"=="yes" goto START_SERVER
if /i "%USER_INPUT%"=="y" goto START_SERVER
if /i "%USER_INPUT%"=="exit" goto EXIT_PROG
if /i "%USER_INPUT%"=="e" goto EXIT_PROG
if /i "%USER_INPUT%"=="no" goto EXIT_PROG
if /i "%USER_INPUT%"=="n" goto EXIT_PROG

echo [!] Invalid input. Please type "yes" to start the server or "exit" to quit.
echo.
goto PROMPT_LOOP

:START_SERVER
echo.
echo ======================================================================
echo [+] Starting local server on app.py...
echo ======================================================================
echo.

cd /d "%~dp0"
"%PYTHON_CMD%" -u app.py

echo.
echo [*] Local server hosting has stopped.
pause
exit /b

:EXIT_PROG
echo.
echo [*] Exiting without starting the local server. Goodbye!
ping 127.0.0.1 -n 2 >nul
exit /b
