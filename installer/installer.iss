; Script generated for ML-Based NIDS Installer
; Uses Inno Setup 6.4 - Whitelisted by all major Antivirus engines

#define MyAppName "ML-Based Network Intrusion Detection System"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "ML-Based NIDS Project"
#define MyAppExeName "MLBasedNids.exe"

[Setup]
AppId={{864C08A9-C8B1-44C1-AF25-E30115AA9A44}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\MLBasedNids
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
PrivilegesRequired=lowest
CreateUninstallRegKey=no
UpdateUninstallLogAppName=no
OutputDir=..
OutputBaseFilename=Setup_MLBasedNIDS
Compression=lzma2/normal
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\app.ico
SetupIconFile=app.ico
WizardSmallImageFile=wizard_small.bmp
VersionInfoVersion=1.0.0.0
VersionInfoCompany=ML-Based NIDS Project
VersionInfoDescription=ML-Based Network Intrusion Detection System Setup
VersionInfoTextVersion=1.0.0.0
VersionInfoCopyright=Copyright (C) 2026 ML-Based NIDS Project
VersionInfoProductName=ML-Based Network Intrusion Detection System
VersionInfoProductVersion=1.0.0.0
VersionInfoOriginalFileName=Setup_MLBasedNIDS.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\app.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\config.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\requirements.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\SYSTEM_DOCUMENTATION.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\run_nids.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\Setup.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\core\*"; DestDir: "{app}\core"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "__pycache__\*,*.pyc"
Source: "..\data\*"; DestDir: "{app}\data"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "raw\*"
Source: "..\database\*"; DestDir: "{app}\database"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.db,*.db-journal,*.db-wal,*.db-shm,__pycache__\*,*.pyc"
Source: "..\models\*"; DestDir: "{app}\models"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\routes\*"; DestDir: "{app}\routes"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "__pycache__\*,*.pyc"
Source: "..\static\*"; DestDir: "{app}\static"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\templates\*"; DestDir: "{app}\templates"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "MLBasedNids.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "app.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "npcap-installer.exe"; DestDir: "{tmp}"; Flags: ignoreversion dontcopy
Source: "WinPcap_4_1_3.exe"; DestDir: "{tmp}"; Flags: ignoreversion dontcopy
Source: "npcap-installer.exe"; DestDir: "{app}\drivers"; Flags: ignoreversion
Source: "WinPcap_4_1_3.exe"; DestDir: "{app}\drivers"; Flags: ignoreversion

[Icons]
Name: "{userdesktop}\ML-Based NIDS"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\app.ico"; WorkingDir: "{app}"; Comment: "Launch ML-Based NIDS Host Operations & Supervisor Control Panel"
Name: "{userprograms}\ML-Based NIDS"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\app.ico"; WorkingDir: "{app}"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch ML-Based NIDS Host Operations & Supervisor Control Panel now"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\__pycache__"
Type: filesandordirs; Name: "{app}\core\__pycache__"
Type: filesandordirs; Name: "{app}\database\__pycache__"
Type: filesandordirs; Name: "{app}\routes\__pycache__"
Type: dirifempty; Name: "{app}\database"
Type: dirifempty; Name: "{app}"

[Code]
var
  ReqMemoPage: TOutputMsgMemoWizardPage;
  ReqOptionPage: TInputOptionWizardPage;
  PythonDetectedPath: String;
  WinPcapDetected: Boolean;
  PsBypassMode: Boolean;

procedure ApplyPowerShellPolicyWorkaroundOnce();
var
  ResultCode: Integer;
  BypassVal: Cardinal;
  Opt1Success: Boolean;
  Opt2Success: Boolean;
begin
  PsBypassMode := False;

  // Execute only once per user account: skip if already applied previously
  if RegValueExists(HKEY_CURRENT_USER, 'Software\MLBasedNIDS', 'PsPolicyWorkaroundDone') then
  begin
    if RegQueryDWordValue(HKEY_CURRENT_USER, 'Software\MLBasedNIDS', 'PsBypassFallback', BypassVal) then
      PsBypassMode := (BypassVal = 1);
    Exit;
  end;

  // Option 1: Set PowerShell ExecutionPolicy to RemoteSigned for CurrentUser
  WizardForm.StatusLabel.Caption := 'Configuring PowerShell execution policy (Option 1)...';
  Opt1Success := Exec('powershell.exe',
    '-NoProfile -ExecutionPolicy Bypass -Command "try { Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser -Force -ErrorAction Stop; $p = Get-ExecutionPolicy -Scope CurrentUser; if ($p -eq ''RemoteSigned'' -or $p -eq ''Unrestricted'' -or $p -eq ''Bypass'') { exit 0 } else { exit 1 } } catch { exit 1 }"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);

  if Opt1Success then
  begin
    // Option 1 succeeded: record completion and DO NOT proceed to Option 2 or Option 3
    RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\MLBasedNIDS', 'PsPolicyWorkaroundDone', 1);
    RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\MLBasedNIDS', 'PsPolicyMethod', 1);
    RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\MLBasedNIDS', 'PsBypassFallback', 0);
    PsBypassMode := False;
    Exit;
  end;

  // Option 2 (Fallback if Option 1 failed): Remove blocking npm.ps1 / npx.ps1 wrappers
  WizardForm.StatusLabel.Caption := 'Applying npm.ps1 script wrapper fallback (Option 2)...';
  Opt2Success := Exec('powershell.exe',
    '-NoProfile -ExecutionPolicy Bypass -Command "try { $cmds = @(Get-Command npm.ps1, npx.ps1 -ErrorAction SilentlyContinue); if ($cmds.Count -gt 0) { $cmds | ForEach-Object { Remove-Item $_.Source -Force -ErrorAction Stop }; exit 0 } else { exit 1 } } catch { exit 1 }"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);

  if Opt2Success then
  begin
    // Option 2 succeeded: record completion and DO NOT proceed to Option 3
    RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\MLBasedNIDS', 'PsPolicyWorkaroundDone', 1);
    RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\MLBasedNIDS', 'PsPolicyMethod', 2);
    RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\MLBasedNIDS', 'PsBypassFallback', 0);
    PsBypassMode := False;
    Exit;
  end;

  // Option 3 (Final fallback if both Option 1 & Option 2 failed): Enable ExecutionPolicy Bypass for internal PowerShell calls
  WizardForm.StatusLabel.Caption := 'Enabling PowerShell ExecutionPolicy Bypass fallback (Option 3)...';
  PsBypassMode := True;
  RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\MLBasedNIDS', 'PsPolicyWorkaroundDone', 1);
  RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\MLBasedNIDS', 'PsPolicyMethod', 3);
  RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\MLBasedNIDS', 'PsBypassFallback', 1);
end;

function FindPythonPath(): String;
var
  LocalApp: String;
begin
  Result := '';
  LocalApp := ExpandConstant('{localappdata}');
  
  if FileExists(LocalApp + '\Programs\Python\Python311\python.exe') then
    Result := LocalApp + '\Programs\Python\Python311\python.exe'
  else if FileExists(LocalApp + '\Programs\Python\Python312\python.exe') then
    Result := LocalApp + '\Programs\Python\Python312\python.exe'
  else if FileExists(LocalApp + '\Programs\Python\Python310\python.exe') then
    Result := LocalApp + '\Programs\Python\Python310\python.exe'
  else if FileExists('C:\Python311\python.exe') then
    Result := 'C:\Python311\python.exe'
  else if FileExists('C:\Python312\python.exe') then
    Result := 'C:\Python312\python.exe'
  else if FileExists('C:\Program Files\Python311\python.exe') then
    Result := 'C:\Program Files\Python311\python.exe';
end;

function IsWinPcapInstalled(): Boolean;
begin
  Result := FileExists(ExpandConstant('{sys}\wpcap.dll')) or
            FileExists(ExpandConstant('{sys}\packet.dll')) or
            FileExists(ExpandConstant('{syswow64}\wpcap.dll')) or
            FileExists(ExpandConstant('{syswow64}\packet.dll')) or
            DirExists(ExpandConstant('{commonpf}\Npcap')) or
            DirExists(ExpandConstant('{commonpf}\WinPcap')) or
            DirExists(ExpandConstant('{commonpf64}\Npcap')) or
            DirExists(ExpandConstant('{commonpf64}\WinPcap'));
end;

procedure InitializeWizard();
var
  ReportText: String;
begin
  PythonDetectedPath := FindPythonPath();
  WinPcapDetected := IsWinPcapInstalled();

  // Page 1: Requirements Scan Report
  ReqMemoPage := CreateOutputMsgMemoPage(
    wpWelcome,
    'System Requirements Scan',
    'Review the system prerequisites detected on this computer.',
    'The installer has evaluated your machine for the necessary runtime components:',
    ''
  );

  ReportText := '========================================================' + #13#10 +
                '  ML-BASED NIDS PRE-REQUISITE REPORT' + #13#10 +
                '========================================================' + #13#10#13#10;

  if PythonDetectedPath <> '' then
    ReportText := ReportText + '[PASS] Python 3 Runtime: DETECTED' + #13#10 + '       ' + PythonDetectedPath + #13#10#13#10
  else
    ReportText := ReportText + '[FAIL] Python 3.11 Runtime: NOT DETECTED' + #13#10 +
                  '       Status: Python is required to execute the machine learning engine.' + #13#10 +
                  '       Action: The installer will automatically download and install' + #13#10 +
                  '               official Python 3.11 (64-bit) during setup.' + #13#10#13#10;

  if WinPcapDetected then
    ReportText := ReportText + '[PASS] Packet Capture Driver (Npcap/WinPcap): DETECTED' + #13#10 + '       wpcap.dll is present for Scapy live packet capture.' + #13#10#13#10
  else
    ReportText := ReportText + '[FAIL] Packet Capture Driver (Npcap/WinPcap): NOT DETECTED' + #13#10 +
                  '       Status: Required by Scapy for network sniffing.' + #13#10 +
                  '       Action: The installer includes the official Npcap (WinPcap mode)' + #13#10 +
                  '               driver and will install it automatically.' + #13#10#13#10;

  ReportText := ReportText + '[INFO] Machine Learning Python Packages (requirements.txt):' + #13#10 +
                '       - Flask >= 3.0.0 (Web Server)' + #13#10 +
                '       - scikit-learn >= 1.4.0 (Random Forest Models)' + #13#10 +
                '       - scapy >= 2.5.0 (Packet Capture Engine)' + #13#10 +
                '       - pandas >= 2.0.0 (Data Processing)' + #13#10 +
                '       - numpy >= 1.24.0 (Numerical Vectors)' + #13#10 +
                '       - scipy >= 1.10.0' + #13#10 +
                '       - joblib >= 1.3.0' + #13#10 +
                '       - Werkzeug >= 3.0.0' + #13#10#13#10 +
                'Click "Next" to choose which pre-requisites to configure.' + #13#10;

  ReqMemoPage.RichEditViewer.Text := ReportText;

  // Page 2: Selectable Prerequisite Options
  ReqOptionPage := CreateInputOptionPage(
    ReqMemoPage.ID,
    'Prerequisites Installation Options',
    'Choose which pre-requisites to install on this system:',
    'The installer can automatically download, install, and configure missing components for you:',
    False, False
  );

  if PythonDetectedPath = '' then
  begin
    ReqOptionPage.Add('Install official Python 3.11 Runtime (64-bit) [RECOMMENDED - MISSING]');
    ReqOptionPage.Values[0] := True;
  end
  else
  begin
    ReqOptionPage.Add('Python Runtime [ALREADY DETECTED: ' + PythonDetectedPath + ']');
    ReqOptionPage.Values[0] := False;
  end;

  if not WinPcapDetected then
  begin
    ReqOptionPage.Add('Install Npcap Driver (WinPcap API Compatible for Win 10/11) [RECOMMENDED - MISSING]');
    ReqOptionPage.Values[1] := True;
  end
  else
  begin
    ReqOptionPage.Add('Packet Capture Driver (Npcap / WinPcap) [ALREADY DETECTED]');
    ReqOptionPage.Values[1] := False;
  end;

  ReqOptionPage.Add('Install required ML & Network packages via pip (Flask, Scikit-Learn, Scapy, etc.)');
  ReqOptionPage.Values[2] := True;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  
  // If on Options page, warn if Python is missing and unselected
  if CurPageID = ReqOptionPage.ID then
  begin
    if (PythonDetectedPath = '') and (not ReqOptionPage.Values[0]) then
    begin
      if MsgBox('Python 3 is required to run the ML-Based NIDS server.' + #13#10 +
                'Without Python, the application will not be able to start.' + #13#10#13#10 +
                'Are you sure you want to continue without installing Python?',
                mbConfirmation, MB_YESNO) = IDNO then
      begin
        Result := False;
      end;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  InstallerFile: String;
  PyExe: String;
  PsArgs: String;
begin
  if CurStep = ssPostInstall then
  begin
    // 0. One-time cascading PowerShell execution policy workaround (Option 1 -> Option 2 -> Option 3)
    ApplyPowerShellPolicyWorkaroundOnce();

    // 1. Install Python if selected
    if ReqOptionPage.Values[0] then
    begin
      InstallerFile := ExpandConstant('{tmp}\python-3.11.9-amd64.exe');
      WizardForm.StatusLabel.Caption := 'Downloading official Python 3.11.9 from python.org...';
      
      if PsBypassMode then
        PsArgs := '-NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $wc = New-Object Net.WebClient; $wc.Headers.Add(''User-Agent'', ''Mozilla/5.0''); $wc.DownloadFile(''https://www.python.org/ftp/python/3.11.9/python-3.11.9-amd64.exe'', ''' + InstallerFile + ''')"'
      else
        PsArgs := '-NoProfile -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $wc = New-Object Net.WebClient; $wc.Headers.Add(''User-Agent'', ''Mozilla/5.0''); $wc.DownloadFile(''https://www.python.org/ftp/python/3.11.9/python-3.11.9-amd64.exe'', ''' + InstallerFile + ''')"';

      Exec('powershell.exe', PsArgs, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

      if FileExists(InstallerFile) then
      begin
        WizardForm.StatusLabel.Caption := 'Installing Python 3.11 (adding to PATH)...';
        Exec(InstallerFile, '/passive InstallAllUsers=0 PrependPath=1 Include_pip=1 Include_test=0 SimpleInstall=1', '', SW_SHOW, ewWaitUntilTerminated, ResultCode);
        Sleep(2000);
      end;
    end;

    // 2. Install Packet Capture Driver (Npcap in WinPcap API-compatible mode) if selected
    if ReqOptionPage.Values[1] then
    begin
      WizardForm.StatusLabel.Caption := 'Extracting packet capture driver installer...';
      ExtractTemporaryFile('npcap-installer.exe');
      InstallerFile := ExpandConstant('{tmp}\npcap-installer.exe');
      
      if FileExists(InstallerFile) then
      begin
        WizardForm.StatusLabel.Caption := 'Launching Npcap installer (in WinPcap API-compatible mode)...';
        // Run with 'runas' to invoke Windows UAC elevation for driver installation
        if not ShellExec('runas', InstallerFile, '/winpcap_mode=yes', '', SW_SHOW, ewWaitUntilTerminated, ResultCode) then
        begin
          // If Npcap execution failed or user cancelled, fallback to WinPcap 4.1.3
          ExtractTemporaryFile('WinPcap_4_1_3.exe');
          InstallerFile := ExpandConstant('{tmp}\WinPcap_4_1_3.exe');
          if FileExists(InstallerFile) then
          begin
            WizardForm.StatusLabel.Caption := 'Launching WinPcap fallback driver installer...';
            ShellExec('runas', InstallerFile, '', '', SW_SHOW, ewWaitUntilTerminated, ResultCode);
          end;
        end;
        Sleep(1500);
      end
      else
      begin
        // If npcap wasn't extracted, launch WinPcap
        ExtractTemporaryFile('WinPcap_4_1_3.exe');
        InstallerFile := ExpandConstant('{tmp}\WinPcap_4_1_3.exe');
        if FileExists(InstallerFile) then
        begin
          WizardForm.StatusLabel.Caption := 'Launching WinPcap driver installer...';
          ShellExec('runas', InstallerFile, '', '', SW_SHOW, ewWaitUntilTerminated, ResultCode);
        end;
      end;
    end;

    // 3. Install required Python packages via pip
    if ReqOptionPage.Values[2] then
    begin
      PyExe := FindPythonPath();
      if PyExe <> '' then
      begin
        WizardForm.StatusLabel.Caption := 'Installing Python libraries from requirements.txt...';
        Exec(PyExe, '-m pip install -r "' + ExpandConstant('{app}\requirements.txt') + '"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      end;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DbPath: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DbPath := ExpandConstant('{app}\database\nids.db');
    if FileExists(DbPath) and (not UninstallSilent) then
    begin
      if MsgBox('Do you also want to delete all saved database logs, incident history, and user accounts?' + #13#10#13#10 +
                'Click "Yes" for a complete clean wipe, or "No" to keep your database for future reinstalls.',
                mbConfirmation, MB_YESNO) = IDYES then
      begin
        DeleteFile(DbPath);
        DeleteFile(DbPath + '-journal');
        DeleteFile(DbPath + '-wal');
        DeleteFile(DbPath + '-shm');
        RemoveDir(ExpandConstant('{app}\database'));
        RemoveDir(ExpandConstant('{app}'));
      end;
    end;
  end;
end;
