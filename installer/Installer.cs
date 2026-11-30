using System;
using System.IO;
using System.IO.Compression;
using System.Diagnostics;
using System.Drawing;
using System.Threading;
using System.Windows.Forms;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace MLBasedNidsInstaller
{
    static class Program
    {
        [DllImport("kernel32.dll")]
        static extern bool AttachConsole(int dwProcessId);
        [DllImport("kernel32.dll")]
        static extern bool AllocConsole();
        private const int ATTACH_PARENT_PROCESS = -1;

        [STAThread]
        static void Main(string[] args)
        {
            bool cliMode = false;
            foreach (string arg in args)
            {
                if (arg.Equals("--cli", StringComparison.OrdinalIgnoreCase) ||
                    arg.Equals("-c", StringComparison.OrdinalIgnoreCase))
                {
                    cliMode = true;
                    break;
                }
            }

            if (cliMode)
            {
                if (!AttachConsole(ATTACH_PARENT_PROCESS))
                    AllocConsole();
                CliInstaller.Run();
            }
            else
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new InstallerForm());
            }
        }
    }

    // =========================================================================
    // Core Engine: Requirement Checker & Extractor
    // =========================================================================
    public class SystemChecker
    {
        public class RequirementItem
        {
            public string Name { get; set; }
            public string RequiredVersion { get; set; }
            public string DetectedVersion { get; set; }
            public bool IsSatisfied { get; set; }
            public string StatusMessage { get; set; }
        }

        public static string DetectPythonPath()
        {
            // 1. Check AppData local python installs
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string pyDir = Path.Combine(localAppData, "Programs", "Python");
            if (Directory.Exists(pyDir))
            {
                string[] subDirs = Directory.GetDirectories(pyDir, "Python3*");
                foreach (string dir in subDirs)
                {
                    string cand = Path.Combine(dir, "python.exe");
                    if (File.Exists(cand)) return cand;
                }
            }

            // 2. Check PATH via "where python"
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo("where", "python")
                {
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using (Process p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadLine();
                    p.WaitForExit();
                    if (!string.IsNullOrEmpty(output) && File.Exists(output.Trim()))
                    {
                        return output.Trim();
                    }
                }
            }
            catch { }

            // 3. Check common system paths
            string[] sysRoots = new string[] { @"C:\Python311", @"C:\Python312", @"C:\Python310", @"C:\Program Files\Python311", @"C:\Program Files\Python312" };
            foreach (string r in sysRoots)
            {
                string cand = Path.Combine(r, "python.exe");
                if (File.Exists(cand)) return cand;
            }

            return null;
        }

        public static bool InstallPython(Action<string> log, out string resolvedPath)
        {
            resolvedPath = null;
            log("======================================================================");
            log("[*] Initializing automated Python 3.11.9 (64-bit) installation...");
            log("======================================================================");

            string tempInstaller = Path.Combine(Path.GetTempPath(), "python-3.11.9-amd64.exe");
            string localInstaller = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "python-3.11.9-amd64.exe");
            if (!File.Exists(localInstaller))
                localInstaller = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "python-installer.exe");

            string targetInstaller = null;
            if (File.Exists(localInstaller))
            {
                log("[i] Found local Python installer: " + localInstaller);
                targetInstaller = localInstaller;
            }
            else if (File.Exists(tempInstaller) && new FileInfo(tempInstaller).Length > 20000000)
            {
                log("[i] Found cached Python installer in temp directory.");
                targetInstaller = tempInstaller;
            }
            else
            {
                log("[*] Downloading official Python 3.11.9 from python.org...");
                log("    URL: https://www.python.org/ftp/python/3.11.9/python-3.11.9-amd64.exe");
                try
                {
                    System.Net.ServicePointManager.SecurityProtocol = (System.Net.SecurityProtocolType)3072 | System.Net.SecurityProtocolType.Tls;
                    using (System.Net.WebClient client = new System.Net.WebClient())
                    {
                        client.Headers.Add("User-Agent", "MLBasedNids-Installer");
                        client.DownloadFile("https://www.python.org/ftp/python/3.11.9/python-3.11.9-amd64.exe", tempInstaller);
                    }
                    if (File.Exists(tempInstaller) && new FileInfo(tempInstaller).Length > 20000000)
                    {
                        log("[✔] Python installer downloaded successfully.");
                        targetInstaller = tempInstaller;
                    }
                }
                catch (Exception ex)
                {
                    log("[!] WebClient download failed: " + ex.Message + ". Trying curl...");
                    try
                    {
                        ProcessStartInfo curlPsi = new ProcessStartInfo("curl.exe", "-L -o \"" + tempInstaller + "\" https://www.python.org/ftp/python/3.11.9/python-3.11.9-amd64.exe")
                        {
                            CreateNoWindow = true,
                            UseShellExecute = false
                        };
                        using (Process cp = Process.Start(curlPsi))
                        {
                            cp.WaitForExit(120000);
                        }
                        if (File.Exists(tempInstaller) && new FileInfo(tempInstaller).Length > 20000000)
                        {
                            targetInstaller = tempInstaller;
                        }
                    }
                    catch { }
                }
            }

            if (string.IsNullOrEmpty(targetInstaller) || !File.Exists(targetInstaller))
            {
                log("[ERROR] Could not obtain Python installer. Please connect to the internet or manually install Python from https://www.python.org/downloads/");
                return false;
            }

            log("[*] Running official Python setup in passive mode (adding Python and pip to PATH)...");
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(targetInstaller, "/passive InstallAllUsers=0 PrependPath=1 Include_pip=1 Include_test=0 SimpleInstall=1")
                {
                    UseShellExecute = false
                };
                using (Process p = Process.Start(psi))
                {
                    p.WaitForExit();
                }
                log("[✔] Python installer process finished.");
            }
            catch (Exception ex)
            {
                log("[ERROR] Error running Python installer: " + ex.Message);
                return false;
            }

            Thread.Sleep(2000);

            // Re-detect newly installed Python
            string newPy = DetectPythonPath();
            if (!string.IsNullOrEmpty(newPy))
            {
                resolvedPath = newPy;
                log("[✔] Python detected at: " + resolvedPath);
                return true;
            }

            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string standardPy = Path.Combine(localApp, "Programs", "Python", "Python311", "python.exe");
            if (File.Exists(standardPy))
            {
                resolvedPath = standardPy;
                log("[✔] Python located at: " + resolvedPath);
                return true;
            }

            log("[!] Python was installed, but executable path could not be resolved automatically.");
            return false;
        }

        public static bool IsWinPcapInstalled()
        {
            string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string sysWow64 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64");
            string progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string progFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

            return File.Exists(Path.Combine(sys32, "wpcap.dll")) ||
                   File.Exists(Path.Combine(sys32, "packet.dll")) ||
                   File.Exists(Path.Combine(sysWow64, "wpcap.dll")) ||
                   Directory.Exists(Path.Combine(progFiles, "Npcap")) ||
                   Directory.Exists(Path.Combine(progFilesX86, "WinPcap"));
        }

        public static bool InstallWinPcap(Action<string> log)
        {
            log("======================================================================");
            log("[*] Installing WinPcap / Npcap Packet Capture Driver for Windows...");
            log("======================================================================");

            string tempInstaller = Path.Combine(Path.GetTempPath(), "WinPcap_4_1_3.exe");
            string localInstaller = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "WinPcap_4_1_3.exe");
            if (!File.Exists(localInstaller))
                localInstaller = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "winpcap-installer.exe");
            if (!File.Exists(localInstaller))
                localInstaller = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "npcap-installer.exe");

            string targetInstaller = null;
            if (File.Exists(localInstaller))
            {
                log("[i] Found local WinPcap/Npcap installer: " + localInstaller);
                targetInstaller = localInstaller;
            }
            else if (File.Exists(tempInstaller) && new FileInfo(tempInstaller).Length > 800000)
            {
                log("[i] Found cached WinPcap installer in temp directory.");
                targetInstaller = tempInstaller;
            }
            else
            {
                log("[*] Downloading official WinPcap installer from winpcap.org...");
                log("    URL: https://www.winpcap.org/install/bin/WinPcap_4_1_3.exe");
                try
                {
                    System.Net.ServicePointManager.SecurityProtocol = (System.Net.SecurityProtocolType)3072 | System.Net.SecurityProtocolType.Tls;
                    using (System.Net.WebClient client = new System.Net.WebClient())
                    {
                        client.Headers.Add("User-Agent", "MLBasedNids-Installer");
                        client.DownloadFile("https://www.winpcap.org/install/bin/WinPcap_4_1_3.exe", tempInstaller);
                    }
                    if (File.Exists(tempInstaller) && new FileInfo(tempInstaller).Length > 800000)
                    {
                        log("[✔] WinPcap installer downloaded successfully.");
                        targetInstaller = tempInstaller;
                    }
                }
                catch (Exception ex)
                {
                    log("[!] WebClient download failed: " + ex.Message + ". Trying curl...");
                    try
                    {
                        ProcessStartInfo curlPsi = new ProcessStartInfo("curl.exe", "-L -o \"" + tempInstaller + "\" https://www.winpcap.org/install/bin/WinPcap_4_1_3.exe")
                        {
                            CreateNoWindow = true,
                            UseShellExecute = false
                        };
                        using (Process cp = Process.Start(curlPsi))
                        {
                            cp.WaitForExit(60000);
                        }
                        if (File.Exists(tempInstaller) && new FileInfo(tempInstaller).Length > 800000)
                        {
                            targetInstaller = tempInstaller;
                        }
                    }
                    catch { }
                }
            }

            if (string.IsNullOrEmpty(targetInstaller) || !File.Exists(targetInstaller))
            {
                log("[ERROR] Could not download WinPcap installer automatically.");
                log("        Please install Npcap from https://npcap.com or WinPcap from https://www.winpcap.org");
                return false;
            }

            log("[*] Running WinPcap driver installer...");
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(targetInstaller)
                {
                    UseShellExecute = true
                };
                using (Process p = Process.Start(psi))
                {
                    p.WaitForExit();
                }
                log("[✔] WinPcap driver setup process finished.");
            }
            catch (Exception ex)
            {
                log("[ERROR] Error running WinPcap setup: " + ex.Message);
                return false;
            }

            Thread.Sleep(1500);
            return IsWinPcapInstalled();
        }

        public static List<RequirementItem> CheckAllRequirements(string pythonPath)
        {
            List<RequirementItem> items = new List<RequirementItem>();

            // WinPcap / Npcap Driver Check
            RequirementItem pcapReq = new RequirementItem { Name = "WinPcap / Npcap Driver", RequiredVersion = "Installed" };
            if (IsWinPcapInstalled())
            {
                pcapReq.DetectedVersion = "Installed";
                pcapReq.IsSatisfied = true;
                pcapReq.StatusMessage = "Driver ready (wpcap.dll detected for Scapy).";
            }
            else
            {
                pcapReq.DetectedVersion = "Missing";
                pcapReq.IsSatisfied = false;
                pcapReq.StatusMessage = "Required for Scapy packet sniffing. Automated install ready.";
            }

            // If python is not installed, return immediate failure items
            if (string.IsNullOrEmpty(pythonPath) || !File.Exists(pythonPath))
            {
                items.Add(new RequirementItem
                {
                    Name = "Python 3 Runtime",
                    RequiredVersion = ">= 3.8",
                    DetectedVersion = "Not Installed",
                    IsSatisfied = false,
                    StatusMessage = "Python is missing. Click 'Install Missing Requirements'."
                });
                items.Add(new RequirementItem
                {
                    Name = "pip Package Installer",
                    RequiredVersion = "Installed",
                    DetectedVersion = "Missing",
                    IsSatisfied = false,
                    StatusMessage = "Requires Python runtime installation."
                });
                string[] reqPkgs = new string[] { "Flask", "scikit-learn", "scapy", "pandas", "numpy", "scipy", "joblib", "Werkzeug" };
                foreach (string p in reqPkgs)
                {
                    items.Add(new RequirementItem
                    {
                        Name = p,
                        RequiredVersion = "Installed",
                        DetectedVersion = "Missing",
                        IsSatisfied = false,
                        StatusMessage = "Requires Python runtime installation."
                    });
                }
                items.Add(pcapReq);
                return items;
            }

            // 1. Python Environment Check
            RequirementItem pyReq = new RequirementItem { Name = "Python 3 Runtime", RequiredVersion = ">= 3.8" };
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(pythonPath, "--version")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using (Process p = Process.Start(psi))
                {
                    string stdout = p.StandardOutput.ReadToEnd();
                    string stderr = p.StandardError.ReadToEnd();
                    p.WaitForExit();
                    string outStr = (stdout + " " + stderr).Trim();
                    if (outStr.ToLower().Contains("python"))
                    {
                        pyReq.DetectedVersion = outStr;
                        pyReq.IsSatisfied = true;
                        pyReq.StatusMessage = "Detected: " + outStr;
                    }
                    else
                    {
                        pyReq.DetectedVersion = "Not Found";
                        pyReq.IsSatisfied = false;
                        pyReq.StatusMessage = "Python is not installed or not in PATH.";
                    }
                }
            }
            catch (Exception ex)
            {
                pyReq.DetectedVersion = "Error";
                pyReq.IsSatisfied = false;
                pyReq.StatusMessage = ex.Message;
            }
            items.Add(pyReq);

            // 2. Pip Package Manager Check
            RequirementItem pipReq = new RequirementItem { Name = "pip Package Installer", RequiredVersion = "Installed" };
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(pythonPath, "-m pip --version")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using (Process p = Process.Start(psi))
                {
                    string outStr = p.StandardOutput.ReadToEnd().Trim();
                    p.WaitForExit();
                    if (p.ExitCode == 0 && outStr.ToLower().Contains("pip"))
                    {
                        pipReq.DetectedVersion = outStr.Split('(')[0].Trim();
                        pipReq.IsSatisfied = true;
                        pipReq.StatusMessage = "Installed (" + pipReq.DetectedVersion + ")";
                    }
                    else
                    {
                        pipReq.DetectedVersion = "Missing";
                        pipReq.IsSatisfied = false;
                        pipReq.StatusMessage = "pip is missing from Python environment.";
                    }
                }
            }
            catch
            {
                pipReq.DetectedVersion = "Missing";
                pipReq.IsSatisfied = false;
                pipReq.StatusMessage = "pip could not be invoked.";
            }
            items.Add(pipReq);

            // 3. System Packages from requirements.txt
            string[] packages = new string[] {
                "Flask>=3.0.0",
                "scikit-learn>=1.4.0",
                "scapy>=2.5.0",
                "pandas>=2.0.0",
                "numpy>=1.24.0",
                "scipy>=1.10.0",
                "joblib>=1.3.0",
                "Werkzeug>=3.0.0"
            };

            Dictionary<string, string> detectedVersions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                string pyScript = "import importlib.metadata as m; pkgs=['Flask','scikit-learn','scapy','pandas','numpy','scipy','joblib','Werkzeug']; " +
                                  "[print(p + '=' + m.version(p)) if list(m.distributions(name=p)) else print(p + '=MISSING') for p in pkgs]";
                ProcessStartInfo psi = new ProcessStartInfo(pythonPath, "-c \"" + pyScript + "\"")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using (Process p = Process.Start(psi))
                {
                    while (!p.StandardOutput.EndOfStream)
                    {
                        string line = p.StandardOutput.ReadLine();
                        if (!string.IsNullOrEmpty(line) && line.Contains("="))
                        {
                            string[] parts = line.Split(new char[] { '=' }, 2);
                            detectedVersions[parts[0].Trim()] = parts[1].Trim();
                        }
                    }
                    p.WaitForExit();
                }
            }
            catch { }

            foreach (string pkg in packages)
            {
                string pkgName = pkg.Split(new string[] { ">=" }, StringSplitOptions.None)[0].Trim();
                string reqVer = pkg.Split(new string[] { ">=" }, StringSplitOptions.None)[1].Trim();
                RequirementItem req = new RequirementItem { Name = pkgName, RequiredVersion = ">= " + reqVer };

                string detected;
                if (detectedVersions.TryGetValue(pkgName, out detected) && !string.IsNullOrEmpty(detected) && detected != "MISSING")
                {
                    req.DetectedVersion = detected;
                    req.IsSatisfied = true;
                    req.StatusMessage = "Installed (v" + detected + ")";
                }
                else
                {
                    req.DetectedVersion = "Not Installed";
                    req.IsSatisfied = false;
                    req.StatusMessage = "Package not found in Python environment.";
                }

                items.Add(req);
            }

            items.Add(pcapReq);

            return items;
        }

        public static bool AreAllRequirementsMet(List<RequirementItem> items)
        {
            foreach (RequirementItem item in items)
            {
                if (!item.IsSatisfied) return false;
            }
            return true;
        }

        public static void CreateShortcut(string shortcutPath, string targetPath, string workingDir, string description)
        {
            try
            {
                string vbsFile = Path.Combine(Path.GetTempPath(), "mk_sc_" + Guid.NewGuid().ToString("N") + ".vbs");
                string vbsCode = string.Format(
                    "Set oWS = WScript.CreateObject(\"WScript.Shell\")\r\n" +
                    "Set oLink = oWS.CreateShortcut(\"{0}\")\r\n" +
                    "oLink.TargetPath = \"{1}\"\r\n" +
                    "oLink.WorkingDirectory = \"{2}\"\r\n" +
                    "oLink.Description = \"{3}\"\r\n" +
                    "oLink.Save\r\n",
                    shortcutPath.Replace("\\", "\\\\"),
                    targetPath.Replace("\\", "\\\\"),
                    workingDir.Replace("\\", "\\\\"),
                    description.Replace("\"", "\"\"")
                );
                File.WriteAllText(vbsFile, vbsCode);

                ProcessStartInfo psi = new ProcessStartInfo("wscript.exe", "\"" + vbsFile + "\"")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                using (Process p = Process.Start(psi))
                {
                    p.WaitForExit(3000);
                }
                try { File.Delete(vbsFile); } catch { }
            }
            catch { }
        }
    }

    // =========================================================================
    // GUI Installer Form (Modern Dark Theme - PLMun Colors)
    // =========================================================================
    public class InstallerForm : Form
    {
        private Panel headerPanel;
        private Label titleLabel;
        private Label subtitleLabel;
        
        private Panel contentPanel;
        private ListView reqListView;
        private Button btnCheckReqs;
        private Button btnInstallReqs;
        private Label lblReqStatus;
        
        private TextBox txtInstallPath;
        private Button btnBrowse;
        private Button btnInstallApp;
        private CheckBox chkDesktopShortcut;
        private CheckBox chkLaunchNow;

        private ProgressBar progressBar;
        private TextBox txtLogs;

        private string pythonPath;
        private List<SystemChecker.RequirementItem> currentReqs;
        private bool isInstalling = false;

        public InstallerForm()
        {
            InitializeComponent();
            pythonPath = SystemChecker.DetectPythonPath();
            CheckRequirementsAsync();
        }

        private void InitializeComponent()
        {
            this.Text = "ML-Based NIDS - Setup & Requirements Installer";
            this.Size = new Size(720, 680);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.BackColor = Color.FromArgb(24, 27, 31);
            this.ForeColor = Color.FromArgb(241, 243, 245);
            this.Font = new Font("Segoe UI", 9F, FontStyle.Regular, GraphicsUnit.Point);

            // Header Panel
            headerPanel = new Panel();
            headerPanel.Dock = DockStyle.Top;
            headerPanel.Height = 80;
            headerPanel.BackColor = Color.FromArgb(30, 34, 39);
            headerPanel.Padding = new Padding(20, 15, 20, 10);

            titleLabel = new Label();
            titleLabel.Text = "ML-Based NIDS Installation Setup";
            titleLabel.Font = new Font("Segoe UI", 14F, FontStyle.Bold);
            titleLabel.ForeColor = Color.FromArgb(72, 148, 82); // PLMun Green
            titleLabel.AutoSize = true;
            titleLabel.Location = new Point(20, 15);

            subtitleLabel = new Label();
            subtitleLabel.Text = "Requirement verification and local operational hosting deployment";
            subtitleLabel.Font = new Font("Segoe UI", 8.5F);
            subtitleLabel.ForeColor = Color.FromArgb(157, 167, 177);
            subtitleLabel.AutoSize = true;
            subtitleLabel.Location = new Point(22, 45);

            headerPanel.Controls.Add(titleLabel);
            headerPanel.Controls.Add(subtitleLabel);

            // Content Panel
            contentPanel = new Panel();
            contentPanel.Dock = DockStyle.Fill;
            contentPanel.Padding = new Padding(20);

            // Group: System Requirements
            Label lblReqTitle = new Label();
            lblReqTitle.Text = "1. System Requirements & Dependency Verification";
            lblReqTitle.Font = new Font("Segoe UI", 10F, FontStyle.Bold);
            lblReqTitle.ForeColor = Color.White;
            lblReqTitle.Location = new Point(20, 95);
            lblReqTitle.AutoSize = true;

            reqListView = new ListView();
            reqListView.Location = new Point(20, 125);
            reqListView.Size = new Size(660, 150);
            reqListView.View = View.Details;
            reqListView.FullRowSelect = true;
            reqListView.GridLines = true;
            reqListView.BackColor = Color.FromArgb(39, 43, 48);
            reqListView.ForeColor = Color.FromArgb(241, 243, 245);
            reqListView.Columns.Add("Requirement", 170);
            reqListView.Columns.Add("Required", 85);
            reqListView.Columns.Add("Detected", 130);
            reqListView.Columns.Add("Status", 250);

            btnCheckReqs = new Button();
            btnCheckReqs.Text = "Re-check Requirements";
            btnCheckReqs.Location = new Point(20, 285);
            btnCheckReqs.Size = new Size(160, 32);
            btnCheckReqs.BackColor = Color.FromArgb(49, 54, 60);
            btnCheckReqs.FlatStyle = FlatStyle.Flat;
            btnCheckReqs.FlatAppearance.BorderColor = Color.FromArgb(72, 80, 88);
            btnCheckReqs.Click += delegate { CheckRequirementsAsync(); };

            btnInstallReqs = new Button();
            btnInstallReqs.Text = "Install Missing Requirements First";
            btnInstallReqs.Location = new Point(190, 285);
            btnInstallReqs.Size = new Size(220, 32);
            btnInstallReqs.BackColor = Color.FromArgb(53, 98, 104); // PLMun Teal
            btnInstallReqs.ForeColor = Color.White;
            btnInstallReqs.FlatStyle = FlatStyle.Flat;
            btnInstallReqs.FlatAppearance.BorderColor = Color.FromArgb(64, 117, 125);
            btnInstallReqs.Click += delegate { InstallMissingRequirements(); };

            lblReqStatus = new Label();
            lblReqStatus.Text = "Checking requirements...";
            lblReqStatus.Location = new Point(420, 292);
            lblReqStatus.Size = new Size(260, 25);
            lblReqStatus.ForeColor = Color.FromArgb(224, 159, 62);

            // Group: Destination
            Label lblDestTitle = new Label();
            lblDestTitle.Text = "2. Destination Folder & Options";
            lblDestTitle.Font = new Font("Segoe UI", 10F, FontStyle.Bold);
            lblDestTitle.ForeColor = Color.White;
            lblDestTitle.Location = new Point(20, 335);
            lblDestTitle.AutoSize = true;

            txtInstallPath = new TextBox();
            string defaultPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "MLBasedNids");
            txtInstallPath.Text = defaultPath;
            txtInstallPath.Location = new Point(20, 365);
            txtInstallPath.Size = new Size(540, 27);
            txtInstallPath.BackColor = Color.FromArgb(39, 43, 48);
            txtInstallPath.ForeColor = Color.White;

            btnBrowse = new Button();
            btnBrowse.Text = "Browse...";
            btnBrowse.Location = new Point(570, 363);
            btnBrowse.Size = new Size(110, 30);
            btnBrowse.BackColor = Color.FromArgb(49, 54, 60);
            btnBrowse.FlatStyle = FlatStyle.Flat;
            btnBrowse.FlatAppearance.BorderColor = Color.FromArgb(72, 80, 88);
            btnBrowse.Click += delegate {
                FolderBrowserDialog dlg = new FolderBrowserDialog();
                dlg.SelectedPath = txtInstallPath.Text;
                if (dlg.ShowDialog() == DialogResult.OK)
                {
                    txtInstallPath.Text = dlg.SelectedPath;
                }
            };

            chkDesktopShortcut = new CheckBox();
            chkDesktopShortcut.Text = "Create Desktop Shortcut (ML-Based NIDS)";
            chkDesktopShortcut.Checked = true;
            chkDesktopShortcut.Location = new Point(22, 402);
            chkDesktopShortcut.AutoSize = true;

            chkLaunchNow = new CheckBox();
            chkLaunchNow.Text = "Launch ML-Based NIDS operations console upon finish";
            chkLaunchNow.Checked = true;
            chkLaunchNow.Location = new Point(300, 402);
            chkLaunchNow.AutoSize = true;

            // Group: Execution & Progress
            btnInstallApp = new Button();
            btnInstallApp.Text = "Install System Now";
            btnInstallApp.Location = new Point(20, 435);
            btnInstallApp.Size = new Size(660, 38);
            btnInstallApp.BackColor = Color.FromArgb(72, 148, 82); // PLMun Green
            btnInstallApp.ForeColor = Color.White;
            btnInstallApp.Font = new Font("Segoe UI", 10F, FontStyle.Bold);
            btnInstallApp.FlatStyle = FlatStyle.Flat;
            btnInstallApp.FlatAppearance.BorderColor = Color.FromArgb(90, 175, 102);
            btnInstallApp.Enabled = false;
            btnInstallApp.Click += delegate { StartSystemInstallation(); };

            progressBar = new ProgressBar();
            progressBar.Location = new Point(20, 482);
            progressBar.Size = new Size(660, 16);
            progressBar.Style = ProgressBarStyle.Continuous;

            txtLogs = new TextBox();
            txtLogs.Location = new Point(20, 508);
            txtLogs.Size = new Size(660, 115);
            txtLogs.Multiline = true;
            txtLogs.ScrollBars = ScrollBars.Vertical;
            txtLogs.ReadOnly = true;
            txtLogs.BackColor = Color.FromArgb(18, 20, 23);
            txtLogs.ForeColor = Color.FromArgb(180, 190, 200);
            txtLogs.Font = new Font("Consolas", 8.5F);

            this.Controls.Add(txtLogs);
            this.Controls.Add(progressBar);
            this.Controls.Add(btnInstallApp);
            this.Controls.Add(chkLaunchNow);
            this.Controls.Add(chkDesktopShortcut);
            this.Controls.Add(btnBrowse);
            this.Controls.Add(txtInstallPath);
            this.Controls.Add(lblDestTitle);
            this.Controls.Add(lblReqStatus);
            this.Controls.Add(btnInstallReqs);
            this.Controls.Add(btnCheckReqs);
            this.Controls.Add(reqListView);
            this.Controls.Add(lblReqTitle);
            this.Controls.Add(headerPanel);
        }

        private void AppendLog(string message)
        {
            if (this.InvokeRequired)
            {
                this.Invoke(new Action<string>(AppendLog), message);
                return;
            }
            txtLogs.AppendText("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + message + Environment.NewLine);
        }

        private void CheckRequirementsAsync()
        {
            reqListView.Items.Clear();
            lblReqStatus.Text = "Checking requirements...";
            lblReqStatus.ForeColor = Color.FromArgb(224, 159, 62);
            btnInstallApp.Enabled = false;

            Thread t = new Thread(delegate()
            {
                currentReqs = SystemChecker.CheckAllRequirements(pythonPath);
                bool allMet = SystemChecker.AreAllRequirementsMet(currentReqs);

                this.Invoke(new Action(delegate()
                {
                    reqListView.Items.Clear();
                    foreach (var item in currentReqs)
                    {
                        ListViewItem lvi = new ListViewItem(item.Name);
                        lvi.SubItems.Add(item.RequiredVersion);
                        lvi.SubItems.Add(item.DetectedVersion);
                        lvi.SubItems.Add(item.StatusMessage);

                        if (item.IsSatisfied)
                        {
                            lvi.ForeColor = Color.FromArgb(144, 238, 144);
                        }
                        else
                        {
                            lvi.ForeColor = Color.FromArgb(255, 120, 120);
                        }
                        reqListView.Items.Add(lvi);
                    }

                    bool pythonMissing = string.IsNullOrEmpty(pythonPath) || !File.Exists(pythonPath);
                    if (allMet)
                    {
                        lblReqStatus.Text = "[✔] All system requirements are met!";
                        lblReqStatus.ForeColor = Color.FromArgb(72, 148, 82);
                        btnInstallApp.Enabled = true;
                        btnInstallReqs.Text = "All Requirements Satisfied";
                        btnInstallReqs.Enabled = false;
                        btnInstallReqs.BackColor = Color.FromArgb(49, 54, 60);
                        AppendLog("All system requirements satisfied. Ready to install.");
                    }
                    else
                    {
                        btnInstallApp.Enabled = false;
                        btnInstallReqs.Enabled = true;
                        if (pythonMissing)
                        {
                            lblReqStatus.Text = "[!] Python is not installed. Click 'Install Python 3.11 & Requirements'.";
                            lblReqStatus.ForeColor = Color.FromArgb(239, 68, 68);
                            btnInstallReqs.Text = "Install Python 3.11 & Requirements";
                            btnInstallReqs.BackColor = Color.FromArgb(190, 75, 45);
                            AppendLog("Python runtime not detected. Automated installer ready.");
                        }
                        else
                        {
                            lblReqStatus.Text = "[!] Missing requirements. Click 'Install Missing Requirements First'.";
                            lblReqStatus.ForeColor = Color.FromArgb(224, 159, 62);
                            btnInstallReqs.Text = "Install Missing Requirements First";
                            btnInstallReqs.BackColor = Color.FromArgb(53, 98, 104);
                            AppendLog("Some libraries are missing. Ready to install via pip.");
                        }
                    }
                }));
            });
            t.IsBackground = true;
            t.Start();
        }

        private void InstallMissingRequirements()
        {
            if (isInstalling) return;
            isInstalling = true;
            btnInstallReqs.Enabled = false;
            btnCheckReqs.Enabled = false;
            progressBar.Style = ProgressBarStyle.Marquee;

            AppendLog("Starting requirements setup process...");

            Thread t = new Thread(delegate()
            {
                try
                {
                    // 1. If Python is missing, install Python 3.11 first!
                    if (string.IsNullOrEmpty(pythonPath) || !File.Exists(pythonPath))
                    {
                        AppendLog("[i] Python was not detected on this machine. Installing official Python 3.11...");
                        string newPy;
                        bool pyOk = SystemChecker.InstallPython(AppendLog, out newPy);
                        if (!pyOk || string.IsNullOrEmpty(newPy))
                        {
                            AppendLog("[ERROR] Failed to install Python. Cannot proceed with package setup.");
                            return;
                        }
                        pythonPath = newPy;
                        AppendLog("[✔] Python 3.11 ready: " + pythonPath);
                    }

                    // 2. If WinPcap / Npcap is missing, install driver for Scapy
                    if (!SystemChecker.IsWinPcapInstalled())
                    {
                        AppendLog("[i] WinPcap / Npcap packet capture driver is missing. Starting driver installation...");
                        bool pcapOk = SystemChecker.InstallWinPcap(AppendLog);
                        if (pcapOk)
                        {
                            AppendLog("[✔] WinPcap / Npcap driver setup completed.");
                        }
                    }

                    // 3. Install application requirements via pip
                    AppendLog("Installing Python libraries via pip using: " + pythonPath);

                    string reqFile = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "requirements.txt");
                    if (!File.Exists(reqFile))
                        reqFile = Path.Combine(Directory.GetCurrentDirectory(), "requirements.txt");

                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = pythonPath;
                    if (File.Exists(reqFile))
                    {
                        psi.Arguments = "-m pip install -r \"" + reqFile + "\"";
                    }
                    else
                    {
                        psi.Arguments = "-m pip install Flask>=3.0.0 scikit-learn>=1.4.0 scapy>=2.5.0 pandas>=2.0.0 numpy>=1.24.0 scipy>=1.10.0 joblib>=1.3.0 Werkzeug>=3.0.0";
                    }
                    psi.RedirectStandardOutput = true;
                    psi.RedirectStandardError = true;
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;

                    using (Process p = Process.Start(psi))
                    {
                        while (!p.StandardOutput.EndOfStream)
                        {
                            string line = p.StandardOutput.ReadLine();
                            if (!string.IsNullOrEmpty(line))
                            {
                                AppendLog("pip: " + line);
                            }
                        }
                        p.WaitForExit();
                    }
                    AppendLog("pip execution completed.");
                }
                catch (Exception ex)
                {
                    AppendLog("Error during pip install: " + ex.Message);
                }
                finally
                {
                    this.Invoke(new Action(delegate()
                    {
                        progressBar.Style = ProgressBarStyle.Continuous;
                        isInstalling = false;
                        btnInstallReqs.Enabled = true;
                        btnCheckReqs.Enabled = true;
                        CheckRequirementsAsync();
                    }));
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        private void StartSystemInstallation()
        {
            string targetDir = txtInstallPath.Text.Trim();
            if (string.IsNullOrEmpty(targetDir))
            {
                MessageBox.Show("Please choose a valid destination folder.", "Invalid Path", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            btnInstallApp.Enabled = false;
            btnInstallReqs.Enabled = false;
            btnCheckReqs.Enabled = false;
            btnBrowse.Enabled = false;
            progressBar.Value = 10;

            AppendLog("Target Directory: " + targetDir);

            Thread t = new Thread(delegate()
            {
                try
                {
                    if (!Directory.Exists(targetDir))
                    {
                        Directory.CreateDirectory(targetDir);
                    }

                    this.Invoke(new Action(delegate { progressBar.Value = 30; }));
                    AppendLog("Extracting system application files from installer package...");

                    bool extractedFromSelf = false;

                    // 1. Extract from embedded Base64 payload resource
                    using (Stream resStream = typeof(InstallerForm).Assembly.GetManifestResourceStream("payload.b64"))
                    {
                        if (resStream != null)
                        {
                            AppendLog("Decoding and extracting standalone application files...");
                            string tempZip = Path.Combine(Path.GetTempPath(), "mlnids_inst_" + Guid.NewGuid().ToString("N") + ".zip");
                            using (StreamReader reader = new StreamReader(resStream, System.Text.Encoding.ASCII))
                            using (FileStream outFs = new FileStream(tempZip, FileMode.Create, FileAccess.Write))
                            {
                                char[] buffer = new char[65536];
                                int read;
                                while ((read = reader.Read(buffer, 0, buffer.Length)) > 0)
                                {
                                    byte[] bytes = Convert.FromBase64CharArray(buffer, 0, read);
                                    outFs.Write(bytes, 0, bytes.Length);
                                }
                            }

                            this.Invoke(new Action(delegate { progressBar.Value = 60; }));
                            ZipFile.ExtractToDirectory(tempZip, targetDir);
                            try { File.Delete(tempZip); } catch { }
                            AppendLog("[✔] All system files extracted from standalone installer.");
                            extractedFromSelf = true;
                        }
                    }

                    // 2. Extract from embedded raw zip resource if present
                    if (!extractedFromSelf)
                    {
                        using (Stream resStream = typeof(InstallerForm).Assembly.GetManifestResourceStream("payload.zip"))
                        {
                            if (resStream != null)
                            {
                                AppendLog("Extracting embedded zip payload to destination...");
                                string tempZip = Path.Combine(Path.GetTempPath(), "mlnids_inst_" + Guid.NewGuid().ToString("N") + ".zip");
                                using (FileStream fs = new FileStream(tempZip, FileMode.Create, FileAccess.Write))
                                {
                                    resStream.CopyTo(fs);
                                }

                                this.Invoke(new Action(delegate { progressBar.Value = 60; }));
                                ZipFile.ExtractToDirectory(tempZip, targetDir);
                                try { File.Delete(tempZip); } catch { }
                                AppendLog("[✔] All system files extracted from standalone installer.");
                                extractedFromSelf = true;
                            }
                        }
                    }

                    // 3. Fallback: External payload.zip or local directory copy
                    if (!extractedFromSelf)
                    {
                        string localZip = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "payload.zip");
                        if (File.Exists(localZip))
                        {
                            AppendLog("Extracting external payload.zip to destination...");
                            ZipFile.ExtractToDirectory(localZip, targetDir);
                            AppendLog("[✔] Payload successfully unpacked to destination.");
                        }
                        else
                        {
                            string srcDir = AppDomain.CurrentDomain.BaseDirectory;
                            AppendLog("Copying application files from local folder...");
                            CopyDirectory(srcDir, targetDir);
                        }
                    }

                    this.Invoke(new Action(delegate { progressBar.Value = 85; }));

                    // Ensure Launcher executable is in targetDir
                    string launcherPath = Path.Combine(targetDir, "MLBasedNids.exe");
                    if (!File.Exists(launcherPath))
                    {
                        string candLauncher = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "installer", "MLBasedNids.exe");
                        if (!File.Exists(candLauncher))
                            candLauncher = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "MLBasedNids.exe");
                        if (File.Exists(candLauncher))
                        {
                            File.Copy(candLauncher, launcherPath, true);
                        }
                    }

                    // Create Desktop Shortcut
                    if (chkDesktopShortcut.Checked && File.Exists(launcherPath))
                    {
                        string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                        string lnkPath = Path.Combine(desktop, "ML-Based NIDS.lnk");
                        SystemChecker.CreateShortcut(lnkPath, launcherPath, targetDir, "ML-Based Network Intrusion Detection System");
                        AppendLog("Created Desktop Shortcut: " + lnkPath);
                    }

                    // Create Start Menu Shortcut
                    string startMenu = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
                    string startLnk = Path.Combine(startMenu, "ML-Based NIDS.lnk");
                    if (File.Exists(launcherPath))
                    {
                        SystemChecker.CreateShortcut(startLnk, launcherPath, targetDir, "ML-Based Network Intrusion Detection System");
                        AppendLog("Created Start Menu Shortcut: " + startLnk);
                    }

                    this.Invoke(new Action(delegate { progressBar.Value = 100; }));
                    AppendLog("Installation completed successfully!");

                    this.Invoke(new Action(delegate
                    {
                        MessageBox.Show("ML-Based NIDS has been installed successfully!\n\nWhen launching, the program command window will open and prompt you before starting the local server on app.py.", "Installation Complete", MessageBoxButtons.OK, MessageBoxIcon.Information);

                        if (chkLaunchNow.Checked && File.Exists(launcherPath))
                        {
                            try
                            {
                                // Launch in an independent top-level console window via Windows Shell
                                ProcessStartInfo psi = new ProcessStartInfo("cmd.exe", "/c start \"\" \"" + launcherPath + "\"")
                                {
                                    WorkingDirectory = targetDir,
                                    CreateNoWindow = true,
                                    UseShellExecute = false
                                };
                                Process.Start(psi);
                            }
                            catch { }
                        }

                        Thread.Sleep(200);
                        this.Close();
                    }));
                }
                catch (Exception ex)
                {
                    AppendLog("Installation error: " + ex.Message);
                    this.Invoke(new Action(delegate
                    {
                        MessageBox.Show("Error during installation: " + ex.Message, "Installation Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        btnInstallApp.Enabled = true;
                    }));
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        private static void CopyDirectory(string sourceDir, string targetDir)
        {
            if (string.Equals(Path.GetFullPath(sourceDir).TrimEnd('\\'), Path.GetFullPath(targetDir).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                return;

            Directory.CreateDirectory(targetDir);
            foreach (string file in Directory.GetFiles(sourceDir))
            {
                string name = Path.GetFileName(file);
                if (name.EndsWith(".zip") || name.EndsWith(".tmp") || name.StartsWith("Setup")) continue;
                File.Copy(file, Path.Combine(targetDir, name), true);
            }
            foreach (string dir in Directory.GetDirectories(sourceDir))
            {
                string name = Path.GetFileName(dir);
                if (name == ".git" || name == "__pycache__" || name == "tests") continue;
                CopyDirectory(dir, Path.Combine(targetDir, name));
            }
        }
    }

    // =========================================================================
    // CLI Fallback Installer
    // =========================================================================
    public static class CliInstaller
    {
        public static void Run()
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("======================================================================");
            Console.WriteLine("       ML-BASED NETWORK INTRUSION DETECTION SYSTEM INSTALLER          ");
            Console.WriteLine("======================================================================");
            Console.ResetColor();

            string pythonPath = SystemChecker.DetectPythonPath();
            Console.WriteLine("[i] Detected Python: " + pythonPath);

            while (true)
            {
                Console.WriteLine("\n[MENU]");
                Console.WriteLine("1. Check System Requirements");
                Console.WriteLine("2. Install Missing Requirements (pip)");
                Console.WriteLine("3. Proceed with System Installation");
                Console.WriteLine("4. Exit");
                Console.Write("\nChoose an option [1-4]: ");

                string choice = Console.ReadLine();
                if (choice == null || choice == "4") break;

                if (choice == "1")
                {
                    var reqs = SystemChecker.CheckAllRequirements(pythonPath);
                    Console.WriteLine("\nRequirements Status:");
                    foreach (var item in reqs)
                    {
                        Console.ForegroundColor = item.IsSatisfied ? ConsoleColor.Green : ConsoleColor.Red;
                        Console.WriteLine(string.Format("  [{0}] {1,-20} : {2}", item.IsSatisfied ? "PASS" : "FAIL", item.Name, item.StatusMessage));
                    }
                    Console.ResetColor();
                }
                else if (choice == "2")
                {
                    Console.WriteLine("\nInstalling requirements...");
                    ProcessStartInfo psi = new ProcessStartInfo(pythonPath, "-m pip install Flask>=3.0.0 scikit-learn>=1.4.0 scapy>=2.5.0 pandas>=2.0.0 numpy>=1.24.0 scipy>=1.10.0 joblib>=1.3.0 Werkzeug>=3.0.0")
                    {
                        UseShellExecute = false
                    };
                    using (Process p = Process.Start(psi))
                    {
                        p.WaitForExit();
                    }
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine("[*] Requirements installation finished.");
                    Console.ResetColor();
                }
                else if (choice == "3")
                {
                    var reqs = SystemChecker.CheckAllRequirements(pythonPath);
                    if (!SystemChecker.AreAllRequirementsMet(reqs))
                    {
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine("[!] Requirements are NOT met. Please select option 2 to install them first.");
                        Console.ResetColor();
                        continue;
                    }

                    string target = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "MLBasedNids");
                    Console.Write("Install Directory [" + target + "]: ");
                    string inPath = Console.ReadLine();
                    if (!string.IsNullOrEmpty(inPath) && inPath.Trim().Length > 0)
                        target = inPath.Trim();

                    Directory.CreateDirectory(target);
                    bool cliExtracted = false;

                    using (Stream resStream = typeof(Program).Assembly.GetManifestResourceStream("payload.b64"))
                    {
                        if (resStream != null)
                        {
                            string tempZip = Path.Combine(Path.GetTempPath(), "payload_" + Guid.NewGuid().ToString("N") + ".zip");
                            using (StreamReader reader = new StreamReader(resStream, System.Text.Encoding.ASCII))
                            using (FileStream outFs = new FileStream(tempZip, FileMode.Create, FileAccess.Write))
                            {
                                char[] buffer = new char[65536];
                                int read;
                                while ((read = reader.Read(buffer, 0, buffer.Length)) > 0)
                                {
                                    byte[] bytes = Convert.FromBase64CharArray(buffer, 0, read);
                                    outFs.Write(bytes, 0, bytes.Length);
                                }
                            }
                            ZipFile.ExtractToDirectory(tempZip, target);
                            try { File.Delete(tempZip); } catch { }
                            cliExtracted = true;
                        }
                    }

                    if (!cliExtracted)
                    {
                        using (Stream resStream = typeof(Program).Assembly.GetManifestResourceStream("payload.zip"))
                        {
                            if (resStream != null)
                            {
                                string tempZip = Path.Combine(Path.GetTempPath(), "payload_" + Guid.NewGuid().ToString("N") + ".zip");
                                using (FileStream fs = new FileStream(tempZip, FileMode.Create, FileAccess.Write))
                                {
                                    resStream.CopyTo(fs);
                                }
                                ZipFile.ExtractToDirectory(tempZip, target);
                                try { File.Delete(tempZip); } catch { }
                                cliExtracted = true;
                            }
                        }
                    }

                    string launcherPath = Path.Combine(target, "MLBasedNids.exe");
                    string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                    SystemChecker.CreateShortcut(Path.Combine(desktop, "ML-Based NIDS.lnk"), launcherPath, target, "ML-Based NIDS");

                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine("[*] Installation successful! Launcher located at: " + launcherPath);
                    Console.ResetColor();
                    break;
                }
            }
        }
    }
}
