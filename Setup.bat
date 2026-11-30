@echo off
setlocal EnableDelayedExpansion
title ML-Based NIDS - Setup ^& Requirements Installer
color 0A

rem One-time cascading PowerShell execution policy workaround (Option 1 -> Option 2 -> Option 3)
set "PS_FLAGS=-NoProfile"
reg query "HKCU\Software\MLBasedNIDS" /v PsPolicyWorkaroundDone >nul 2>&1
if not errorlevel 1 (
    reg query "HKCU\Software\MLBasedNIDS" /v PsBypassFallback 2>nul | find "0x1" >nul 2>&1
    if not errorlevel 1 set "PS_FLAGS=-NoProfile -ExecutionPolicy Bypass"
    goto PS_FIX_DONE
)

rem Option 1: Set ExecutionPolicy to RemoteSigned for CurrentUser
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser -Force -ErrorAction Stop; $p = Get-ExecutionPolicy -Scope CurrentUser; if ($p -eq 'RemoteSigned' -or $p -eq 'Unrestricted' -or $p -eq 'Bypass') { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>&1
if not errorlevel 1 (
    reg add "HKCU\Software\MLBasedNIDS" /v PsPolicyWorkaroundDone /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKCU\Software\MLBasedNIDS" /v PsPolicyMethod /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKCU\Software\MLBasedNIDS" /v PsBypassFallback /t REG_DWORD /d 0 /f >nul 2>&1
    set "PS_FLAGS=-NoProfile"
    goto PS_FIX_DONE
)

rem Option 2 (Fallback if Option 1 failed): Remove blocking npm.ps1 / npx.ps1 wrappers
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $cmds = @(Get-Command npm.ps1, npx.ps1 -ErrorAction SilentlyContinue); if ($cmds.Count -gt 0) { $cmds | ForEach-Object { Remove-Item $_.Source -Force -ErrorAction Stop }; exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>&1
if not errorlevel 1 (
    reg add "HKCU\Software\MLBasedNIDS" /v PsPolicyWorkaroundDone /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKCU\Software\MLBasedNIDS" /v PsPolicyMethod /t REG_DWORD /d 2 /f >nul 2>&1
    reg add "HKCU\Software\MLBasedNIDS" /v PsBypassFallback /t REG_DWORD /d 0 /f >nul 2>&1
    set "PS_FLAGS=-NoProfile"
    goto PS_FIX_DONE
)

rem Option 3 (Final fallback if both Option 1 & Option 2 failed): Use ExecutionPolicy Bypass
reg add "HKCU\Software\MLBasedNIDS" /v PsPolicyWorkaroundDone /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKCU\Software\MLBasedNIDS" /v PsPolicyMethod /t REG_DWORD /d 3 /f >nul 2>&1
reg add "HKCU\Software\MLBasedNIDS" /v PsBypassFallback /t REG_DWORD /d 1 /f >nul 2>&1
set "PS_FLAGS=-NoProfile -ExecutionPolicy Bypass"

:PS_FIX_DONE
rem Automatically strip Mark of the Web from downloaded files in this directory
powershell !PS_FLAGS! -Command "Get-ChildItem '%~dp0*' | Unblock-File 2>$null" >nul 2>&1

:MENU
cls
echo ======================================================================
echo        ML-BASED NETWORK INTRUSION DETECTION SYSTEM (NIDS)
echo                Setup ^& Requirements Installer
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

echo [i] Python Command : !PYTHON_CMD!
echo [i] Working Folder : %~dp0
echo.
echo ======================================================================
echo   [1] Check System Requirements (Python, pip, ML libraries)
echo   [2] Install Missing Requirements (pip install -r requirements.txt)
echo   [3] Create Desktop Shortcut (ML-Based NIDS)
echo   [4] Launch ML-Based NIDS Operations Console
echo   [5] Exit
echo ======================================================================
echo.
set "CHOICE="
set /p "CHOICE=Select an option [1-5]: "

if "!CHOICE!"=="1" goto CHECK_REQS
if "!CHOICE!"=="2" goto INSTALL_REQS
if "!CHOICE!"=="3" goto CREATE_SHORTCUT
if "!CHOICE!"=="4" goto LAUNCH_APP
if "!CHOICE!"=="5" goto EXIT_SCRIPT

echo [!] Invalid selection. Please choose 1, 2, 3, 4, or 5.
ping 127.0.0.1 -n 2 >nul
goto MENU

:CHECK_REQS
cls
echo ======================================================================
echo              Checking System Requirements...
echo ======================================================================
echo.

rem 1. Check Python
"!PYTHON_CMD!" --version >nul 2>&1
if errorlevel 1 (
    color 0C
    echo [FAIL] Python is NOT detected in PATH.
    echo        Please install Python 3.10+ from python.org and check "Add Python to PATH".
    echo.
    pause
    color 0A
    goto MENU
) else (
    for /f "tokens=*" %%v in ('"!PYTHON_CMD!" --version 2^>^&1') do echo [PASS] Python Runtime     : %%v
)

rem 2. Check Pip
"!PYTHON_CMD!" -m pip --version >nul 2>&1
if errorlevel 1 (
    echo [FAIL] pip is NOT detected.
) else (
    for /f "tokens=*" %%p in ('"!PYTHON_CMD!" -m pip --version 2^>^&1') do echo [PASS] pip Package Manager : %%p
)

echo.
echo Checking required libraries from requirements.txt...
echo ----------------------------------------------------------------------
"!PYTHON_CMD!" -c "import importlib.metadata as m; pkgs=['Flask','scikit-learn','scapy','pandas','numpy','scipy','joblib','Werkzeug']; [print(f'  [PASS] {p:<15}: Installed (v{m.version(p)})') if list(m.distributions(name=p)) else print(f'  [FAIL] {p:<15}: MISSING') for p in pkgs]"

echo.
echo Checking packet capture driver for Scapy...
echo ----------------------------------------------------------------------
if exist "%SystemRoot%\System32\wpcap.dll" (
    echo   [PASS] WinPcap/Npcap  : Installed (wpcap.dll detected for Scapy)
) else if exist "%ProgramFiles%\Npcap" (
    echo   [PASS] WinPcap/Npcap  : Installed (Npcap detected)
) else (
    echo   [FAIL] WinPcap/Npcap  : MISSING (Required by Scapy for network sniffing)
)

echo.
echo ======================================================================
echo If any requirements show [FAIL], choose Option 2 to install them.
echo ======================================================================
echo.
pause
goto MENU

:INSTALL_REQS
cls
echo ======================================================================
echo           Installing Missing System Requirements
echo ======================================================================
echo.

rem Check if Python is installed and working
"!PYTHON_CMD!" --version >nul 2>&1
if errorlevel 1 (
    echo [!] Python was NOT detected on this computer.
    echo [*] Preparing automated Python 3.11.9 (64-bit) installation...
    echo.

    set "PY_INSTALLER=%~dp0python-3.11.9-amd64.exe"
    if not exist "!PY_INSTALLER!" set "PY_INSTALLER=%~dp0python-installer.exe"
    if not exist "!PY_INSTALLER!" set "PY_INSTALLER=%TEMP%\python-3.11.9-amd64.exe"

    if not exist "!PY_INSTALLER!" (
        echo [*] Downloading official Python 3.11.9 installer from python.org...
        echo     URL: https://www.python.org/ftp/python/3.11.9/python-3.11.9-amd64.exe
        powershell !PS_FLAGS! -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; (New-Object Net.WebClient).DownloadFile('https://www.python.org/ftp/python/3.11.9/python-3.11.9-amd64.exe', '!PY_INSTALLER!')"
    )

    if exist "!PY_INSTALLER!" (
        echo.
        echo [*] Running Python 3.11 setup (adding Python and pip to PATH)...
        "!PY_INSTALLER!" /passive InstallAllUsers=0 PrependPath=1 Include_pip=1 Include_test=0 SimpleInstall=1
        
        ping 127.0.0.1 -n 3 >nul

        if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
            set "PYTHON_CMD=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
        ) else if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" (
            set "PYTHON_CMD=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
        )
        echo [PASS] Python installation finished: !PYTHON_CMD!
    ) else (
        echo [ERROR] Failed to obtain Python installer.
        echo         Please install Python 3.10+ from https://www.python.org/downloads/
        pause
        goto MENU
    )
)

rem Check and install WinPcap / Npcap if missing
set "WINPCAP_OK=0"
if exist "%SystemRoot%\System32\wpcap.dll" set "WINPCAP_OK=1"
if exist "%SystemRoot%\SysWOW64\wpcap.dll" set "WINPCAP_OK=1"
if exist "%ProgramFiles%\Npcap" set "WINPCAP_OK=1"
if exist "%ProgramFiles%\WinPcap" set "WINPCAP_OK=1"

if "!WINPCAP_OK!"=="0" (
    echo.
    echo [!] WinPcap / Npcap driver was NOT detected on this computer.
    echo [*] Preparing packet capture driver installation (Npcap in WinPcap mode)...
    
    set "PCAP_INSTALLER="
    if exist "%~dp0drivers\npcap-installer.exe" set "PCAP_INSTALLER=%~dp0drivers\npcap-installer.exe"
    if not defined PCAP_INSTALLER if exist "%~dp0installer\npcap-installer.exe" set "PCAP_INSTALLER=%~dp0installer\npcap-installer.exe"
    if not defined PCAP_INSTALLER if exist "%~dp0drivers\WinPcap_4_1_3.exe" set "PCAP_INSTALLER=%~dp0drivers\WinPcap_4_1_3.exe"
    if not defined PCAP_INSTALLER if exist "%~dp0installer\WinPcap_4_1_3.exe" set "PCAP_INSTALLER=%~dp0installer\WinPcap_4_1_3.exe"
    if not defined PCAP_INSTALLER set "PCAP_INSTALLER=%TEMP%\npcap-installer.exe"

    if not exist "!PCAP_INSTALLER!" (
        echo [*] Downloading Npcap driver from npcap.com...
        powershell !PS_FLAGS! -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $wc = New-Object Net.WebClient; $wc.Headers.Add('User-Agent', 'Mozilla/5.0'); $wc.DownloadFile('https://npcap.com/dist/npcap-1.80.exe', '!PCAP_INSTALLER!')"
    )

    if exist "!PCAP_INSTALLER!" (
        echo [*] Launching packet capture driver installer...
        echo     (Please click 'Yes' on the Windows permission prompt if asked)
        start /wait "" "!PCAP_INSTALLER!" /winpcap_mode=yes
        echo [PASS] Driver installation step finished.
    ) else (
        echo [!] Could not locate or download packet capture driver automatically.
        echo     Please install Npcap from https://npcap.com (select WinPcap compatible mode).
    )
)

echo.
echo [*] Installing required Python libraries via pip...
echo Executing: "!PYTHON_CMD!" -m pip install -r "%~dp0requirements.txt"
echo Please wait while packages are downloaded and installed...
echo.

"!PYTHON_CMD!" -m pip install -r "%~dp0requirements.txt"

if errorlevel 1 (
    echo.
    echo [!] Package installation encountered errors. Please check your internet connection.
) else (
    echo.
    echo [*] Python and all required packages are successfully installed!
)
echo.
pause
goto MENU

:CREATE_SHORTCUT
cls
echo ======================================================================
echo                Creating Desktop Shortcut
echo ======================================================================
echo.

set "TARGET_EXE=%~dp0installer\MLBasedNids.exe"
if not exist "!TARGET_EXE!" set "TARGET_EXE=%~dp0run_nids.bat"

set "SHORTCUT_PATH=%USERPROFILE%\Desktop\ML-Based NIDS.lnk"

set "VBS_SCRIPT=%TEMP%\create_nids_shortcut.vbs"
(
echo Set oWS = WScript.CreateObject^("WScript.Shell"^)
echo Set oLink = oWS.CreateShortcut^("!SHORTCUT_PATH!"^)
echo oLink.TargetPath = "!TARGET_EXE!"
echo oLink.WorkingDirectory = "%~dp0"
echo oLink.Description = "ML-Based Network Intrusion Detection System"
echo oLink.Save
) > "!VBS_SCRIPT!"

cscript //nologo "!VBS_SCRIPT!"
del "!VBS_SCRIPT!" >nul 2>&1

echo [*] Desktop Shortcut created successfully:
echo     !SHORTCUT_PATH!
echo.
pause
goto MENU

:LAUNCH_APP
cls
if exist "%~dp0installer\MLBasedNids.exe" (
    start "" "%~dp0installer\MLBasedNids.exe"
    exit /b
) else (
    call "%~dp0run_nids.bat"
    exit /b
)

:EXIT_SCRIPT
exit /b
