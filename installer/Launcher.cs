using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace MLBasedNids
{
    static class Program
    {
        [DllImport("uxtheme.dll", EntryPoint = "#135", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern int SetPreferredAppMode(int preferredAppMode);

        [STAThread]
        static void Main()
        {
            // Force system-wide native dark mode for scrollbars and common controls
            try { SetPreferredAppMode(2); } catch { }

            // Enforce single-instance application using a system named mutex
            bool createdNew;
            using (Mutex mutex = new Mutex(true, "Global\\MLBasedNIDS_Operations_SingleInstance_Mutex", out createdNew))
            {
                if (!createdNew)
                {
                    MessageBox.Show(
                        "ML-Based NIDS Operations Control Panel is already running.",
                        "Application Already Running",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information
                    );
                    return;
                }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new ControlPanelForm());
            }
        }
    }

    public class ControlPanelForm : Form
    {
        // P/Invoke for draggable frameless window & dark mode themes
        [DllImport("user32.dll")]
        public static extern int SendMessage(IntPtr hWnd, int Msg, int wParam, int lParam);
        [DllImport("user32.dll")]
        public static extern bool ReleaseCapture();

        [DllImport("uxtheme.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        public static extern int SetWindowTheme(IntPtr hWnd, string pszSubAppName, string pszSubIdList);

        [DllImport("uxtheme.dll", EntryPoint = "#133", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool AllowDarkModeForWindow(IntPtr hWnd, bool allow);

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        private const int WM_NCLBUTTONDOWN = 0xA1;
        private const int HT_CAPTION = 0x2;

        // System Theme Color Palette (Matching ML-NIDS Web Interface & Reference UI)
        private static readonly Color ColorBgPrimary   = Color.FromArgb(16, 19, 25);    // Deep dark background
        private static readonly Color ColorBgSecondary = Color.FromArgb(22, 26, 34);    // Sidebar & header background
        private static readonly Color ColorBgCard      = Color.FromArgb(26, 31, 41);    // Card container background
        private static readonly Color ColorBgCardAlt   = Color.FromArgb(22, 27, 36);    // Alternate row background
        private static readonly Color ColorBgInput     = Color.FromArgb(18, 22, 29);    // Inputs & tables
        private static readonly Color ColorBorder      = Color.FromArgb(43, 50, 64);    // Card & container borders
        private static readonly Color ColorBorderLight = Color.FromArgb(55, 65, 82);    // Subtle borders
        private static readonly Color ColorTextMain    = Color.FromArgb(241, 243, 245); // #f1f3f5
        private static readonly Color ColorTextMuted   = Color.FromArgb(148, 163, 184); // #94a3b8
        private static readonly Color ColorTextDim     = Color.FromArgb(100, 116, 139); // #64748b
        private static readonly Color ColorAccentGreen = Color.FromArgb(34, 197, 94);   // #22c55e Emerald green (STOPPED)
        private static readonly Color ColorCyberGreen  = Color.FromArgb(52, 211, 153);  // #34d399 Cyber green highlight
        private static readonly Color ColorAccentTeal  = Color.FromArgb(20, 184, 166);  // #14b8a6
        private static readonly Color ColorAccentBlue  = Color.FromArgb(59, 130, 246);  // #3b82f6
        private static readonly Color ColorAccentAmber = Color.FromArgb(245, 158, 11);  // #f59e0b
        private static readonly Color ColorAccentRed   = Color.FromArgb(220, 38, 38);   // #dc2626 Danger red (STARTED)
        private static readonly Color ColorRowSelectBg = Color.FromArgb(19, 44, 33);    // Row selection tint

        // Server Process & Environment State
        private Process serverProcess = null;
        private string appDirectory = null;
        private string pythonPath = null;
        private string currentServerIp = "127.0.0.1";
        private System.Windows.Forms.Timer pollTimer;
        private JavaScriptSerializer jsonSerializer = new JavaScriptSerializer();

        // UI - Integrated Title Bar Controls
        private Panel pnlTitleBar;
        private PictureBox pbTopLogo;
        private Label lblAppTitle;
        private Label lblAppSubtitle;
        private Button btnMinimize;
        private Button btnClose;

        // UI - Stat Cards (Row below title)
        private Panel pnlStatsBar;
        private Label lblStatServerVal;
        private Label lblStatSessionsVal;
        private Label lblStatAnalystsVal;
        private Label lblStatLogsVal;
        private Panel pnlHostStatusBadge;
        private Label lblHostDot;
        private Label lblHostStatusTitle;
        private Label lblHostStatusSub;
        private Button btnToggleServer;
        private Button btnOpenPortal;

        // UI - Left Sidebar
        private Panel pnlSidebar;
        private List<Button> sidebarButtons = new List<Button>();
        private PictureBox pbSidebarShield;
        private Label lblSidebarStatusTitle;
        private Label lblSidebarStatusValue;
        private Label lblVersion;

        // UI - Main Content Panels
        private Panel pnlContentContainer;
        private Panel pnlTabConsole;
        private Panel pnlTabSessions;
        private Panel pnlTabAnalysts;
        private Panel pnlTabLogs;

        // Content - Console Tab
        private RichTextBox txtConsole;
        private CheckBox chkAutoScroll;
        private Button btnClearConsole;

        // Content - Sessions Tab (DataGridView with custom badges)
        private DataGridView dgvSessions;
        private DarkScrollBar sbSessions;
        private Button btnRefreshSessions;
        private Button btnTerminateSelected;
        private Button btnTerminateAll;

        // Content - Analysts Tab
        private DataGridView dgvAnalysts;
        private DarkScrollBar sbAnalysts;
        private Label lblAnalystSlotCount;
        private FlowLayoutPanel pnlSlotBadges;
        private TextBox txtNewAnalystUser;
        private TextBox txtNewAnalystPass;
        private CheckBox chkShowPassword;
        private Button btnAddAnalyst;
        private Button btnDeleteAnalyst;

        // Content - System Audit Logs Tab
        private DataGridView dgvLogs;
        private DarkScrollBar sbLogs;
        private ComboBox cmbLogFilter;
        private Button btnRefreshLogs;
        private Button btnExportLogs;

        public ControlPanelForm()
        {
            this.SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);

            currentServerIp = GetLocalServerIP();
            InitializeCustomUI();
            LocateEnvironment();
            UpdateServerUIState(false);

            // Fast periodic heartbeat poll (every 1 second for instant session counter updates)
            pollTimer = new System.Windows.Forms.Timer();
            pollTimer.Interval = 1000;
            pollTimer.Tick += (s, e) => OnPollTick();
            pollTimer.Start();

            // Initial load of analyst accounts and audit logs
            RefreshAnalysts();
            RefreshLogs();
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            try
            {
                int darkMode = 1;
                DwmSetWindowAttribute(this.Handle, 20, ref darkMode, sizeof(int));
                DwmSetWindowAttribute(this.Handle, 19, ref darkMode, sizeof(int));
                AllowDarkModeForWindow(this.Handle, true);
            }
            catch { }
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            ApplyDarkScrollbars();
        }

        private void ApplyDarkScrollbars()
        {
            try
            {
                AllowDarkModeForWindow(this.Handle, true);
                if (txtConsole != null && txtConsole.IsHandleCreated)
                {
                    AllowDarkModeForWindow(txtConsole.Handle, true);
                    SetWindowTheme(txtConsole.Handle, "DarkMode_Explorer", null);
                }
                if (sbSessions != null) sbSessions.SyncWithGrid();
                if (sbAnalysts != null) sbAnalysts.SyncWithGrid();
                if (sbLogs != null) sbLogs.SyncWithGrid();
            }
            catch { }
        }

        private void LocateEnvironment()
        {
            appDirectory = LocateAppDirectory();
            pythonPath = LocatePython();

            AppendConsoleLine("[*] ML-Based NIDS Operations Control Panel Initialized.");
            if (!string.IsNullOrEmpty(appDirectory))
                AppendConsoleLine("[i] Application Root : " + appDirectory);
            else
                AppendConsoleLine("[!] Warning: Could not locate app.py directory.");

            if (!string.IsNullOrEmpty(pythonPath))
                AppendConsoleLine("[i] Python Runtime   : " + pythonPath);
            else
                AppendConsoleLine("[!] Warning: Python runtime executable not detected.");

            AppendConsoleLine("[i] Server Host IP   : " + currentServerIp + " (Port: 5000)");
            AppendConsoleLine("[*] Ready. Click 'Start Server' to launch backend hosting.\n");
        }

        private void InitializeCustomUI()
        {
            // Fixed frameless window
            this.FormBorderStyle = FormBorderStyle.None;
            this.Size = new Size(1240, 800);
            this.MaximumSize = new Size(1240, 800);
            this.MinimumSize = new Size(1240, 800);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.BackColor = ColorBgPrimary;
            this.ForeColor = ColorTextMain;
            this.Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);

            // Load window icon
            try
            {
                string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                string[] iconCandidates = new string[] {
                    Path.Combine(baseDir, "app.ico"),
                    Path.Combine(baseDir, "installer", "app.ico"),
                    Path.Combine(Directory.GetCurrentDirectory(), "installer", "app.ico")
                };
                foreach (string ic in iconCandidates)
                {
                    if (File.Exists(ic)) { this.Icon = new Icon(ic); break; }
                }
            }
            catch { }

            // -------------------------------------------------------------
            // 1. TOP TITLE BAR (Frameless Header with Integrated Window Controls)
            // -------------------------------------------------------------
            pnlTitleBar = new Panel
            {
                Dock = DockStyle.Top,
                Height = 60,
                BackColor = ColorBgSecondary,
                Padding = new Padding(16, 8, 0, 8)
            };
            pnlTitleBar.MouseDown += OnTitleBarMouseDown;

            // Brand Logo PictureBox
            pbTopLogo = new PictureBox
            {
                Size = new Size(40, 40),
                Location = new Point(16, 10),
                SizeMode = PictureBoxSizeMode.Zoom,
                BackColor = Color.Transparent
            };
            pbTopLogo.MouseDown += OnTitleBarMouseDown;
            Image logoImg = LoadBrandLogo();
            if (logoImg != null) pbTopLogo.Image = logoImg;

            // App Titles
            lblAppTitle = new Label
            {
                Text = "ML-BASED NIDS",
                Font = new Font("Segoe UI", 13.5f, FontStyle.Bold),
                ForeColor = ColorTextMain,
                Location = new Point(66, 9),
                AutoSize = true
            };
            lblAppTitle.MouseDown += OnTitleBarMouseDown;

            lblAppSubtitle = new Label
            {
                Text = "Lightweight Real-Time Operations Controller",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Regular),
                ForeColor = ColorTextMuted,
                Location = new Point(68, 33),
                AutoSize = true
            };
            lblAppSubtitle.MouseDown += OnTitleBarMouseDown;

            // Integrated Window Controls (Only Minimize and Close!)
            btnClose = new Button
            {
                Text = "✕",
                Size = new Size(46, 34),
                Location = new Point(pnlTitleBar.Width - 46, 0),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.Transparent,
                ForeColor = ColorTextMuted,
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            btnClose.FlatAppearance.BorderSize = 0;
            btnClose.MouseEnter += (s, e) => { btnClose.BackColor = ColorAccentRed; btnClose.ForeColor = Color.White; };
            btnClose.MouseLeave += (s, e) => { btnClose.BackColor = Color.Transparent; btnClose.ForeColor = ColorTextMuted; };
            btnClose.Click += (s, e) => this.Close();

            btnMinimize = new Button
            {
                Text = "—",
                Size = new Size(46, 34),
                Location = new Point(pnlTitleBar.Width - 92, 0),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.Transparent,
                ForeColor = ColorTextMuted,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            btnMinimize.FlatAppearance.BorderSize = 0;
            btnMinimize.MouseEnter += (s, e) => { btnMinimize.BackColor = ColorBgCard; btnMinimize.ForeColor = ColorTextMain; };
            btnMinimize.MouseLeave += (s, e) => { btnMinimize.BackColor = Color.Transparent; btnMinimize.ForeColor = ColorTextMuted; };
            btnMinimize.Click += (s, e) => this.WindowState = FormWindowState.Minimized;

            pnlTitleBar.Controls.AddRange(new Control[] { pbTopLogo, lblAppTitle, lblAppSubtitle, btnMinimize, btnClose });
            pnlTitleBar.Resize += (s, e) =>
            {
                btnClose.Left = pnlTitleBar.Width - btnClose.Width;
                btnMinimize.Left = btnClose.Left - btnMinimize.Width;
            };

            // -------------------------------------------------------------
            // 2. STAT CARDS BAR (4 Stat Cards + Host Status Badge + Action Buttons)
            // -------------------------------------------------------------
            pnlStatsBar = new Panel
            {
                Dock = DockStyle.Top,
                Height = 64,
                BackColor = ColorBgSecondary,
                Padding = new Padding(18, 0, 18, 10)
            };
            pnlStatsBar.Paint += (s, e) =>
            {
                using (Pen borderPen = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawLine(borderPen, 0, pnlStatsBar.Height - 1, pnlStatsBar.Width, pnlStatsBar.Height - 1);
                }
            };

            // 4 Stat Cards: Displays the actual web server IP
            Panel card1 = CreateTopStatCard("Server Host", currentServerIp + "  ○", ColorTextMuted, out lblStatServerVal);
            card1.Location = new Point(16, 0);

            Panel card2 = CreateTopStatCard("Active Sessions", "0", ColorAccentBlue, out lblStatSessionsVal);
            card2.Location = new Point(190, 0);

            Panel card3 = CreateTopStatCard("Analyst Accounts", "1 / 5", ColorCyberGreen, out lblStatAnalystsVal);
            card3.Location = new Point(364, 0);

            Panel card4 = CreateTopStatCard("System Audit Logs", "0", ColorAccentAmber, out lblStatLogsVal);
            card4.Location = new Point(538, 0);

            // Host Status Pill Badge (Top Right)
            pnlHostStatusBadge = new Panel
            {
                Size = new Size(160, 48),
                Location = new Point(720, 2),
                BackColor = Color.FromArgb(32, 22, 24)
            };
            pnlHostStatusBadge.Paint += (s, e) =>
            {
                Color borderClr = IsServerRunning() ? ColorAccentGreen : ColorAccentRed;
                using (Pen p = new Pen(borderClr, 1.2f))
                {
                    e.Graphics.DrawRectangle(p, 0, 0, pnlHostStatusBadge.Width - 1, pnlHostStatusBadge.Height - 1);
                }
            };

            lblHostDot = new Label
            {
                Text = "○",
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                ForeColor = ColorAccentRed,
                Location = new Point(10, 6),
                AutoSize = true
            };
            lblHostStatusTitle = new Label
            {
                Text = "HOST STOPPED",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                ForeColor = ColorAccentRed,
                Location = new Point(28, 8),
                AutoSize = true
            };
            lblHostStatusSub = new Label
            {
                Text = "Port: 5000 | Standby",
                Font = new Font("Segoe UI", 7.5f, FontStyle.Regular),
                ForeColor = ColorTextMuted,
                Location = new Point(10, 28),
                AutoSize = true
            };
            pnlHostStatusBadge.Controls.AddRange(new Control[] { lblHostDot, lblHostStatusTitle, lblHostStatusSub });

            // Action Buttons: Start/Stop button is GREEN when stopped, RED when started
            btnToggleServer = CreateButton("► Start Server", ColorAccentGreen, Color.FromArgb(70, 195, 115), Color.White, 150, 48);
            btnToggleServer.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
            btnToggleServer.Location = new Point(895, 2);
            btnToggleServer.Click += (s, e) => ToggleServer();

            btnOpenPortal = CreateButton("🌐 Web Portal", Color.FromArgb(30, 58, 85), Color.FromArgb(37, 73, 107), Color.FromArgb(147, 197, 253), 130, 48);
            btnOpenPortal.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            btnOpenPortal.Location = new Point(1055, 2);
            btnOpenPortal.Enabled = false;
            btnOpenPortal.Click += (s, e) => OpenWebPortal();

            pnlStatsBar.Controls.AddRange(new Control[] {
                card1, card2, card3, card4,
                pnlHostStatusBadge, btnToggleServer, btnOpenPortal
            });

            // -------------------------------------------------------------
            // 3. LEFT SIDEBAR (No Dashboard - Only Terminal, Sessions, Analysts, Audit Logs)
            // -------------------------------------------------------------
            pnlSidebar = new Panel
            {
                Dock = DockStyle.Left,
                Width = 160,
                BackColor = ColorBgSecondary,
                Padding = new Padding(10, 14, 10, 14)
            };
            pnlSidebar.Paint += (s, e) =>
            {
                using (Pen borderPen = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawLine(borderPen, pnlSidebar.Width - 1, 0, pnlSidebar.Width - 1, pnlSidebar.Height);
                }
            };

            // Sidebar Nav Buttons (Dashboard removed per user instruction)
            Button btnNavLogs = CreateSidebarNavButton(">_  Terminal", 0);
            Button btnNavSessions = CreateSidebarNavButton("👥  Sessions", 1);
            Button btnNavAnalysts = CreateSidebarNavButton("🛡  Analysts", 2);
            Button btnNavAudit = CreateSidebarNavButton("📄  Audit Logs", 3);

            sidebarButtons.AddRange(new Button[] { btnNavLogs, btnNavSessions, btnNavAnalysts, btnNavAudit });
            int navY = 16;
            foreach (Button b in sidebarButtons)
            {
                b.Location = new Point(10, navY);
                pnlSidebar.Controls.Add(b);
                navY += 46;
            }

            // Lower Sidebar: Shield Logo & Status
            pbSidebarShield = new PictureBox
            {
                Size = new Size(68, 68),
                Location = new Point(46, 520),
                SizeMode = PictureBoxSizeMode.Zoom,
                BackColor = Color.Transparent
            };
            if (logoImg != null) pbSidebarShield.Image = logoImg;

            lblSidebarStatusTitle = new Label
            {
                Text = "● System Status",
                Font = new Font("Segoe UI", 8.5f),
                ForeColor = ColorTextMuted,
                Location = new Point(34, 600),
                AutoSize = true
            };

            lblSidebarStatusValue = new Label
            {
                Text = "Offline",
                Font = new Font("Segoe UI", 12f, FontStyle.Bold),
                ForeColor = ColorAccentRed,
                Location = new Point(54, 620),
                AutoSize = true
            };

            lblVersion = new Label
            {
                Text = "v1.0.0",
                Font = new Font("Segoe UI", 8f),
                ForeColor = ColorTextDim,
                Location = new Point(62, 650),
                AutoSize = true
            };

            pnlSidebar.Controls.AddRange(new Control[] {
                pbSidebarShield, lblSidebarStatusTitle, lblSidebarStatusValue, lblVersion
            });

            // -------------------------------------------------------------
            // 4. MAIN CONTENT CONTAINER (Directly below Stats Bar, no redundant horizontal tabs!)
            // -------------------------------------------------------------
            pnlContentContainer = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = ColorBgPrimary,
                Padding = new Padding(16, 14, 16, 16)
            };

            BuildTabConsole();
            BuildTabSessions();
            BuildTabAnalysts();
            BuildTabLogs();

            pnlContentContainer.Controls.AddRange(new Control[] {
                pnlTabConsole, pnlTabSessions, pnlTabAnalysts, pnlTabLogs
            });

            // Add all layout components to form
            this.Controls.Add(pnlContentContainer);
            this.Controls.Add(pnlSidebar);
            this.Controls.Add(pnlStatsBar);
            this.Controls.Add(pnlTitleBar);

            // Set initial active tab (Terminal = 0)
            SelectTab(0);

            this.FormClosing += OnFormClosing;
        }

        // =================================================================
        // TITLEBAR DRAGGING & WINDOW PAINT
        // =================================================================
        private void OnTitleBarMouseDown(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left)
            {
                ReleaseCapture();
                SendMessage(Handle, WM_NCLBUTTONDOWN, HT_CAPTION, 0);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (Pen borderPen = new Pen(ColorBorder, 1))
            {
                e.Graphics.DrawRectangle(borderPen, 0, 0, this.Width - 1, this.Height - 1);
            }
        }

        // =================================================================
        // STAT CARDS CREATOR
        // =================================================================
        private Panel CreateTopStatCard(string title, string initialVal, Color valColor, out Label outValLabel)
        {
            Panel card = new Panel
            {
                Size = new Size(164, 48),
                BackColor = ColorBgCard,
                Padding = new Padding(12, 6, 12, 6)
            };
            card.Paint += (s, e) =>
            {
                using (Pen p = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawRectangle(p, 0, 0, card.Width - 1, card.Height - 1);
                }
            };

            Label lblTitle = new Label
            {
                Text = title,
                Font = new Font("Segoe UI", 7.5f, FontStyle.Regular),
                ForeColor = ColorTextMuted,
                Location = new Point(10, 6),
                AutoSize = true
            };

            Label lblVal = new Label
            {
                Text = initialVal,
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                ForeColor = valColor,
                Location = new Point(10, 22),
                AutoSize = true
            };

            outValLabel = lblVal;
            card.Controls.AddRange(new Control[] { lblTitle, lblVal });
            return card;
        }

        // =================================================================
        // TAB SELECTION CONTROLLER
        // =================================================================
        private void SelectTab(int index)
        {
            // Sync Sidebar Buttons
            for (int i = 0; i < sidebarButtons.Count; i++)
            {
                if (i == index)
                {
                    sidebarButtons[i].BackColor = ColorAccentGreen;
                    sidebarButtons[i].ForeColor = Color.White;
                }
                else
                {
                    sidebarButtons[i].BackColor = Color.Transparent;
                    sidebarButtons[i].ForeColor = ColorTextMuted;
                }
            }

            // Display active panel
            pnlTabConsole.Visible  = (index == 0);
            pnlTabSessions.Visible = (index == 1);
            pnlTabAnalysts.Visible = (index == 2);
            pnlTabLogs.Visible     = (index == 3);

            if (index == 1) RefreshSessions();
            else if (index == 2) RefreshAnalysts();
            else if (index == 3) RefreshLogs();

            ApplyDarkScrollbars();
        }

        private Button CreateSidebarNavButton(string text, int navIndex)
        {
            Button btn = new Button
            {
                Text = text,
                Size = new Size(140, 38),
                TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(10, 0, 0, 0),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.Transparent,
                ForeColor = ColorTextMuted,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            btn.FlatAppearance.BorderSize = 0;
            btn.Click += (s, e) => SelectTab(navIndex);
            return btn;
        }

        // =================================================================
        // TAB 1: SERVER CONSOLE LOGS
        // =================================================================
        private void BuildTabConsole()
        {
            pnlTabConsole = new Panel { Dock = DockStyle.Fill, BackColor = ColorBgCard };
            pnlTabConsole.Paint += (s, e) =>
            {
                using (Pen p = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawRectangle(p, 0, 0, pnlTabConsole.Width - 1, pnlTabConsole.Height - 1);
                }
            };

            Panel header = new Panel
            {
                Dock = DockStyle.Top,
                Height = 48,
                BackColor = ColorBgCard,
                Padding = new Padding(14, 8, 14, 8)
            };
            header.Paint += (s, e) =>
            {
                using (Pen borderPen = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawLine(borderPen, 0, header.Height - 1, header.Width, header.Height - 1);
                }
            };

            Label lblTitle = new Label
            {
                Text = ">_  Terminal Output Stream",
                Font = new Font("Consolas", 11f, FontStyle.Bold),
                ForeColor = ColorCyberGreen,
                Location = new Point(14, 14),
                AutoSize = true
            };

            chkAutoScroll = new CheckBox
            {
                Text = "Auto-Scroll",
                Checked = true,
                ForeColor = ColorTextMain,
                Font = new Font("Segoe UI", 9f),
                Location = new Point(780, 13),
                AutoSize = true
            };

            btnClearConsole = CreateButton("🗑 Clear Console", ColorBgInput, ColorBorderLight, ColorTextMain, 125, 30);
            btnClearConsole.Font = new Font("Segoe UI", 8.5f);
            btnClearConsole.Location = new Point(910, 9);
            btnClearConsole.Click += (s, e) => txtConsole.Clear();

            header.Controls.AddRange(new Control[] { lblTitle, chkAutoScroll, btnClearConsole });
            header.Resize += (s, e) =>
            {
                btnClearConsole.Left = header.Width - btnClearConsole.Width - 14;
                chkAutoScroll.Left = btnClearConsole.Left - chkAutoScroll.Width - 20;
            };

            txtConsole = new RichTextBox
            {
                Dock = DockStyle.Fill,
                BackColor = Color.FromArgb(12, 15, 20),
                ForeColor = ColorCyberGreen,
                Font = new Font("Consolas", 9.5f),
                ReadOnly = true,
                BorderStyle = BorderStyle.None,
                WordWrap = true,
                ScrollBars = RichTextBoxScrollBars.Vertical
            };
            txtConsole.HandleCreated += (s, e) => {
                AllowDarkModeForWindow(txtConsole.Handle, true);
                SetWindowTheme(txtConsole.Handle, "DarkMode_Explorer", null);
            };

            pnlTabConsole.Controls.Add(txtConsole);
            pnlTabConsole.Controls.Add(header);
        }

        // =================================================================
        // TAB 2: ACTIVE SESSIONS (Matching Uploaded Reference Design)
        // =================================================================
        private void BuildTabSessions()
        {
            pnlTabSessions = new Panel { Dock = DockStyle.Fill, BackColor = ColorBgCard };
            pnlTabSessions.Paint += (s, e) =>
            {
                using (Pen p = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawRectangle(p, 0, 0, pnlTabSessions.Width - 1, pnlTabSessions.Height - 1);
                }
            };

            Panel header = new Panel
            {
                Dock = DockStyle.Top,
                Height = 68,
                BackColor = ColorBgCard,
                Padding = new Padding(16, 0, 16, 0)
            };
            header.Paint += (s, e) =>
            {
                using (Pen borderPen = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawLine(borderPen, 0, header.Height - 1, header.Width, header.Height - 1);
                }
            };

            // Left Section: Title and Description container
            Panel pnlTitles = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = Color.Transparent
            };

            Label lblTitle = new Label
            {
                Text = "👥  Active Authenticated Sessions (Single-Session Enforcement)",
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                ForeColor = ColorTextMain,
                AutoSize = true
            };

            // Description Label: Removed "Terminate sessions on demand below." as requested
            Label lblDesc = new Label
            {
                Text = "Admin and analyst can login concurrently. Duplicate logins on different devices are blocked.",
                Font = new Font("Segoe UI", 8.5f),
                ForeColor = ColorTextMuted,
                AutoSize = true
            };

            pnlTitles.Controls.AddRange(new Control[] { lblTitle, lblDesc });

            // Right Section: Action Buttons grouped together
            FlowLayoutPanel pnlButtons = new FlowLayoutPanel
            {
                Dock = DockStyle.Right,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                BackColor = Color.Transparent,
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = false,
                Padding = new Padding(0, 0, 0, 0)
            };

            // Styled action buttons matching reference image
            btnRefreshSessions = CreateButton("⟳ Refresh", Color.FromArgb(27, 49, 77), Color.FromArgb(37, 99, 235), Color.FromArgb(147, 197, 253), 100, 34);
            btnRefreshSessions.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            btnRefreshSessions.Click += (s, e) => RefreshSessions();

            btnTerminateSelected = CreateButton("✕ Terminate Selected", Color.FromArgb(168, 35, 35), Color.FromArgb(220, 38, 38), Color.White, 165, 34);
            btnTerminateSelected.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            btnTerminateSelected.Click += (s, e) => TerminateSelectedSession();

            btnTerminateAll = CreateButton("⚠ Terminate All", Color.FromArgb(185, 28, 28), Color.FromArgb(239, 68, 68), Color.White, 135, 34);
            btnTerminateAll.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            btnTerminateAll.Click += (s, e) => TerminateAllSessions();

            pnlButtons.Controls.AddRange(new Control[] { btnRefreshSessions, btnTerminateSelected, btnTerminateAll });

            // Method to calculate vertical centering dynamically based on actual header height
            Action updateHeaderLayout = () =>
            {
                int h = header.ClientSize.Height;

                // Vertically center all buttons on the same horizontal line
                int btnTop = Math.Max(0, (h - btnRefreshSessions.Height) / 2);
                btnRefreshSessions.Margin = new Padding(0, btnTop, 10, 0);
                btnTerminateSelected.Margin = new Padding(0, btnTop, 10, 0);
                btnTerminateAll.Margin = new Padding(0, btnTop, 0, 0);

                // Vertically center the title + desc text block on the left
                int titlesTotalH = lblTitle.PreferredHeight + lblDesc.PreferredHeight + 4;
                int titlesTop = Math.Max(0, (h - titlesTotalH) / 2);
                lblTitle.Location = new Point(0, titlesTop);
                lblDesc.Location = new Point(1, titlesTop + lblTitle.PreferredHeight + 4);

                // Prevent description from overlapping right-side action buttons
                int availW = Math.Max(250, pnlTitles.ClientSize.Width - 20);
                lblDesc.MaximumSize = new Size(availW, 0);
            };

            header.Resize += (s, e) => updateHeaderLayout();
            pnlTitles.Resize += (s, e) => updateHeaderLayout();

            header.Controls.Add(pnlTitles);  // DockStyle.Fill added first
            header.Controls.Add(pnlButtons); // DockStyle.Right added second
            pnlButtons.BringToFront();

            updateHeaderLayout();

            // Custom Styled DataGridView: Standard row height (26px), header (28px), controlled column sizing
            dgvSessions = CreateStyledDataGridView(26, 28);

            var colCheck = new DataGridViewTextBoxColumn { Name = "colCheck", HeaderText = "", Width = 38, MinimumWidth = 38, AutoSizeMode = DataGridViewAutoSizeColumnMode.None, Resizable = DataGridViewTriState.False };
            colCheck.HeaderCell.Style.Alignment = DataGridViewContentAlignment.MiddleCenter;

            var colUsername = new DataGridViewTextBoxColumn { Name = "colUsername", HeaderText = "Username", Width = 110, MinimumWidth = 90, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };
            var colRole = new DataGridViewTextBoxColumn { Name = "colRole", HeaderText = "Role", Width = 85, MinimumWidth = 80, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };
            var colIp = new DataGridViewTextBoxColumn { Name = "colIp", HeaderText = "Client IP", Width = 115, MinimumWidth = 100, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };
            var colUa = new DataGridViewTextBoxColumn { Name = "colUa", HeaderText = "Browser / Device", MinimumWidth = 200, AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill, FillWeight = 100 };
            var colLogin = new DataGridViewTextBoxColumn { Name = "colLoginTime", HeaderText = "Login Timestamp", Width = 145, MinimumWidth = 130, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };
            var colActive = new DataGridViewTextBoxColumn { Name = "colLastActive", HeaderText = "Last Heartbeat", Width = 125, MinimumWidth = 105, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };

            dgvSessions.Columns.AddRange(new DataGridViewColumn[] { colCheck, colUsername, colRole, colIp, colUa, colLogin, colActive });
            dgvSessions.CellPainting += (s, e) => PaintModernGridCell(dgvSessions, e, 2, "colUsername");
            ConfigureGridDeselect(dgvSessions, UpdateSessionsButtonState);
            UpdateSessionsButtonState();

            Panel pnlGridSessions = new Panel { Dock = DockStyle.Fill, BackColor = ColorBgCard };
            sbSessions = DarkScrollBar.BindTo(dgvSessions);
            pnlGridSessions.Controls.Add(dgvSessions);
            pnlGridSessions.Controls.Add(sbSessions);
            sbSessions.BringToFront();

            pnlTabSessions.Controls.Add(pnlGridSessions);
            pnlTabSessions.Controls.Add(header);
        }

        // =================================================================
        // TAB 3: ANALYST ACCOUNTS (Fitted flawlessly to window)
        // =================================================================
        private void BuildTabAnalysts()
        {
            pnlTabAnalysts = new Panel { Dock = DockStyle.Fill, BackColor = ColorBgCard };
            pnlTabAnalysts.Paint += (s, e) =>
            {
                using (Pen p = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawRectangle(p, 0, 0, pnlTabAnalysts.Width - 1, pnlTabAnalysts.Height - 1);
                }
            };

            // Top Header Bar
            Panel header = new Panel
            {
                Dock = DockStyle.Top,
                Height = 68,
                BackColor = ColorBgCard,
                Padding = new Padding(16, 10, 16, 10)
            };
            header.Paint += (s, e) =>
            {
                using (Pen borderPen = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawLine(borderPen, 0, header.Height - 1, header.Width, header.Height - 1);
                }
            };

            Label lblTitle = new Label
            {
                Text = "🛡  Analyst Accounts Management",
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                ForeColor = ColorTextMain,
                Location = new Point(14, 10),
                AutoSize = true
            };

            lblAnalystSlotCount = new Label
            {
                Text = "Current Analyst Accounts: 1 of 5 Slots Used",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                ForeColor = ColorCyberGreen,
                Location = new Point(15, 36),
                AutoSize = true
            };

            pnlSlotBadges = new FlowLayoutPanel
            {
                Location = new Point(320, 32),
                Size = new Size(320, 26),
                BackColor = Color.Transparent,
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = false
            };
            UpdateSlotPills(1);

            btnDeleteAnalyst = CreateButton("🗑 Delete Selected Analyst", Color.FromArgb(168, 35, 35), Color.FromArgb(220, 38, 38), Color.White, 195, 34);
            btnDeleteAnalyst.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            btnDeleteAnalyst.Location = new Point(830, 16);
            btnDeleteAnalyst.Click += (s, e) => DeleteSelectedAnalyst();

            header.Controls.AddRange(new Control[] { lblTitle, lblAnalystSlotCount, pnlSlotBadges, btnDeleteAnalyst });
            header.Resize += (s, e) =>
            {
                btnDeleteAnalyst.Left = header.Width - btnDeleteAnalyst.Width - 16;
            };

            // Bottom Add Analyst Panel
            Panel pnlAdd = new Panel
            {
                Dock = DockStyle.Bottom,
                Height = 84,
                BackColor = ColorBgCard,
                Padding = new Padding(16, 10, 16, 10)
            };
            pnlAdd.Paint += (s, e) =>
            {
                using (Pen borderPen = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawLine(borderPen, 0, 0, pnlAdd.Width, 0);
                }
            };

            Label lblAddHeading = new Label
            {
                Text = "Provision New Analyst Account (Maximum 5 Accounts Permitted):",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                ForeColor = ColorTextMuted,
                Location = new Point(16, 10),
                AutoSize = true
            };

            Label lblUser = new Label { Text = "Username:", Location = new Point(16, 42), AutoSize = true, ForeColor = ColorTextMain };
            txtNewAnalystUser = CreateStyledTextBox(160);
            txtNewAnalystUser.Location = new Point(92, 39);

            Label lblPass = new Label { Text = "Password:", Location = new Point(275, 42), AutoSize = true, ForeColor = ColorTextMain };
            txtNewAnalystPass = CreateStyledTextBox(160);
            txtNewAnalystPass.Location = new Point(348, 39);
            txtNewAnalystPass.UseSystemPasswordChar = true;

            chkShowPassword = new CheckBox
            {
                Text = "Show",
                Location = new Point(518, 41),
                AutoSize = true,
                ForeColor = ColorTextMuted
            };
            chkShowPassword.CheckedChanged += (s, e) => txtNewAnalystPass.UseSystemPasswordChar = !chkShowPassword.Checked;

            btnAddAnalyst = CreateButton("+ Add Analyst Account", ColorAccentGreen, Color.FromArgb(70, 195, 115), Color.White, 190, 32);
            btnAddAnalyst.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            btnAddAnalyst.Location = new Point(595, 36);
            btnAddAnalyst.Click += (s, e) => AddAnalystAccount();

            pnlAdd.Controls.AddRange(new Control[] {
                lblAddHeading, lblUser, txtNewAnalystUser, lblPass, txtNewAnalystPass, chkShowPassword, btnAddAnalyst
            });

            // DataGridView: Standard row height (26px), header (28px), controlled column sizing
            dgvAnalysts = CreateStyledDataGridView(26, 28);

            var colAnCheck = new DataGridViewTextBoxColumn { Name = "colCheck", HeaderText = "", Width = 38, MinimumWidth = 38, AutoSizeMode = DataGridViewAutoSizeColumnMode.None, Resizable = DataGridViewTriState.False };
            colAnCheck.HeaderCell.Style.Alignment = DataGridViewContentAlignment.MiddleCenter;

            var colAnId = new DataGridViewTextBoxColumn { Name = "colId", HeaderText = "ID", Width = 65, MinimumWidth = 50, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };
            var colAnUsername = new DataGridViewTextBoxColumn { Name = "colUsername", HeaderText = "Username", MinimumWidth = 160, AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill, FillWeight = 100 };
            var colAnRole = new DataGridViewTextBoxColumn { Name = "colRole", HeaderText = "Role", Width = 100, MinimumWidth = 85, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };
            var colAnCreated = new DataGridViewTextBoxColumn { Name = "colCreated", HeaderText = "Created Date", Width = 170, MinimumWidth = 140, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };

            dgvAnalysts.Columns.AddRange(new DataGridViewColumn[] { colAnCheck, colAnId, colAnUsername, colAnRole, colAnCreated });
            dgvAnalysts.CellPainting += (s, e) => PaintModernGridCell(dgvAnalysts, e, 3, "colUsername");
            ConfigureGridDeselect(dgvAnalysts, UpdateAnalystsButtonState);
            UpdateAnalystsButtonState();

            Panel pnlGridAnalysts = new Panel { Dock = DockStyle.Fill, BackColor = ColorBgCard };
            sbAnalysts = DarkScrollBar.BindTo(dgvAnalysts);
            pnlGridAnalysts.Controls.Add(dgvAnalysts);
            pnlGridAnalysts.Controls.Add(sbAnalysts);
            sbAnalysts.BringToFront();

            pnlTabAnalysts.Controls.Add(pnlGridAnalysts);
            pnlTabAnalysts.Controls.Add(pnlAdd);
            pnlTabAnalysts.Controls.Add(header);
        }

        private void UpdateSlotPills(int count)
        {
            pnlSlotBadges.Controls.Clear();
            for (int i = 1; i <= 5; i++)
            {
                bool occupied = (i <= count);
                Label pill = new Label
                {
                    Text = "Slot " + i,
                    Size = new Size(52, 20),
                    TextAlign = ContentAlignment.MiddleCenter,
                    Font = new Font("Segoe UI", 7.5f, FontStyle.Bold),
                    ForeColor = occupied ? ColorCyberGreen : ColorTextDim,
                    BackColor = occupied ? Color.FromArgb(20, 56, 36) : ColorBgInput,
                    Margin = new Padding(2, 2, 2, 2)
                };
                pnlSlotBadges.Controls.Add(pill);
            }
        }

        // =================================================================
        // TAB 4: SYSTEM AUDIT LOGS (Fits window flawlessly, NO horizontal scrollbar)
        // =================================================================
        private void BuildTabLogs()
        {
            pnlTabLogs = new Panel { Dock = DockStyle.Fill, BackColor = ColorBgCard };
            pnlTabLogs.Paint += (s, e) =>
            {
                using (Pen p = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawRectangle(p, 0, 0, pnlTabLogs.Width - 1, pnlTabLogs.Height - 1);
                }
            };

            Panel header = new Panel
            {
                Dock = DockStyle.Top,
                Height = 68,
                BackColor = ColorBgCard,
                Padding = new Padding(16, 10, 16, 10)
            };
            header.Paint += (s, e) =>
            {
                using (Pen borderPen = new Pen(ColorBorder, 1))
                {
                    e.Graphics.DrawLine(borderPen, 0, header.Height - 1, header.Width, header.Height - 1);
                }
            };

            Label lblTitle = new Label
            {
                Text = "📄  System Operations & Account Audit Trail",
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                ForeColor = ColorTextMain,
                Location = new Point(14, 10),
                AutoSize = true
            };

            Label lblDesc = new Label
            {
                Text = "Comprehensive audit trail of security containment blocks, traffic simulations, logins, and session terminations.",
                Font = new Font("Segoe UI", 8.5f),
                ForeColor = ColorTextMuted,
                Location = new Point(15, 36),
                AutoSize = true
            };

            Label lblFilter = new Label
            {
                Text = "Filter Action:",
                ForeColor = ColorTextMuted,
                Location = new Point(600, 22),
                AutoSize = true
            };

            cmbLogFilter = new ComboBox
            {
                Location = new Point(685, 19),
                Size = new Size(180, 26),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = ColorBgInput,
                ForeColor = ColorTextMain,
                FlatStyle = FlatStyle.Flat
            };
            cmbLogFilter.Items.AddRange(new object[] {
                "ALL ACTIONS",
                "AUTH_LOGIN",
                "AUTH_LOGOUT",
                "MITIGATION_EXECUTE",
                "SIMULATION_TRIGGER",
                "SESSION_TERMINATE",
                "ANALYST_CREATE",
                "ANALYST_DELETE",
                "CREDENTIAL_UPDATE"
            });
            cmbLogFilter.SelectedIndex = 0;
            cmbLogFilter.SelectedIndexChanged += (s, e) => RefreshLogs();

            btnRefreshLogs = CreateButton("⟳ Refresh", Color.FromArgb(27, 49, 77), Color.FromArgb(37, 99, 235), Color.FromArgb(147, 197, 253), 95, 32);
            btnRefreshLogs.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            btnRefreshLogs.Location = new Point(880, 16);
            btnRefreshLogs.Click += (s, e) => RefreshLogs();

            btnExportLogs = CreateButton("📥 Export CSV ▾", Color.FromArgb(20, 60, 40), Color.FromArgb(34, 197, 94), Color.FromArgb(187, 247, 208), 125, 32);
            btnExportLogs.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            btnExportLogs.Location = new Point(985, 16);
            btnExportLogs.Click += (s, e) => ShowExportLogsMenu();

            header.Controls.AddRange(new Control[] { lblTitle, lblDesc, lblFilter, cmbLogFilter, btnRefreshLogs, btnExportLogs });
            header.Resize += (s, e) =>
            {
                int right = header.Width - 16;
                btnExportLogs.Left = right - btnExportLogs.Width;
                btnRefreshLogs.Left = btnExportLogs.Left - btnRefreshLogs.Width - 8;
                cmbLogFilter.Left = btnRefreshLogs.Left - cmbLogFilter.Width - 12;
                lblFilter.Left = cmbLogFilter.Left - lblFilter.Width - 6;
                lblDesc.MaximumSize = new Size(Math.Max(260, lblFilter.Left - 20), 0);
            };

            // DataGridView: Standard row height (26px), header (28px), controlled column sizing
            dgvLogs = CreateStyledDataGridView(26, 28);

            var colLogId = new DataGridViewTextBoxColumn { Name = "colId", HeaderText = "ID", Width = 55, MinimumWidth = 45, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };
            var colLogTime = new DataGridViewTextBoxColumn { Name = "colTime", HeaderText = "Timestamp", Width = 145, MinimumWidth = 135, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };
            var colLogUser = new DataGridViewTextBoxColumn { Name = "colUser", HeaderText = "Username", Width = 110, MinimumWidth = 90, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };
            var colLogRole = new DataGridViewTextBoxColumn { Name = "colRole", HeaderText = "Role", Width = 85, MinimumWidth = 75, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };
            var colLogAction = new DataGridViewTextBoxColumn { Name = "colAction", HeaderText = "Action Type", Width = 165, MinimumWidth = 140, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };
            var colLogDesc = new DataGridViewTextBoxColumn { Name = "colDesc", HeaderText = "Audit Event Description", MinimumWidth = 220, AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill, FillWeight = 100 };
            var colLogIp = new DataGridViewTextBoxColumn { Name = "colIp", HeaderText = "Client IP", Width = 115, MinimumWidth = 100, AutoSizeMode = DataGridViewAutoSizeColumnMode.None };

            dgvLogs.Columns.AddRange(new DataGridViewColumn[] { colLogId, colLogTime, colLogUser, colLogRole, colLogAction, colLogDesc, colLogIp });
            dgvLogs.CellPainting += (s, e) => PaintAuditLogGridCell(dgvLogs, e);

            Panel pnlGridLogs = new Panel { Dock = DockStyle.Fill, BackColor = ColorBgCard };
            sbLogs = DarkScrollBar.BindTo(dgvLogs);
            pnlGridLogs.Controls.Add(dgvLogs);
            pnlGridLogs.Controls.Add(sbLogs);
            sbLogs.BringToFront();

            pnlTabLogs.Controls.Add(pnlGridLogs);
            pnlTabLogs.Controls.Add(header);
        }

        // =================================================================
        // MODERN TABLE & CELL RENDERING (Matching Uploaded Screenshot)
        // =================================================================
        private DataGridView CreateStyledDataGridView(int rowHeight = 26, int headerHeight = 28)
        {
            DataGridView dgv = new DataGridView
            {
                Dock = DockStyle.Fill,
                AllowUserToAddRows = false,
                AllowUserToDeleteRows = false,
                AllowUserToResizeRows = false,
                AllowUserToOrderColumns = false,
                ReadOnly = true,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = false,
                RowHeadersVisible = false,
                BackgroundColor = ColorBgCard,
                BorderStyle = BorderStyle.None,
                CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal,
                GridColor = Color.FromArgb(38, 45, 58),
                ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None,
                EnableHeadersVisualStyles = false,
                AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
                RowTemplate = { Height = rowHeight },
                ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing,
                ColumnHeadersHeight = headerHeight,
                ScrollBars = ScrollBars.Horizontal, // Horizontal scrollbar enabled when columns exceed available space
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,
                Font = new Font("Segoe UI", 9f)
            };

            dgv.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(19, 23, 31);
            dgv.ColumnHeadersDefaultCellStyle.ForeColor = ColorTextMuted;
            dgv.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            dgv.ColumnHeadersDefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft;
            dgv.ColumnHeadersDefaultCellStyle.Padding = new Padding(6, 0, 6, 0);

            dgv.DefaultCellStyle.BackColor = ColorBgCard;
            dgv.DefaultCellStyle.ForeColor = ColorTextMain;
            dgv.DefaultCellStyle.SelectionBackColor = ColorRowSelectBg;
            dgv.DefaultCellStyle.SelectionForeColor = ColorCyberGreen;
            dgv.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft;
            dgv.DefaultCellStyle.Padding = new Padding(6, 0, 6, 0);

            dgv.AlternatingRowsDefaultCellStyle.BackColor = ColorBgCardAlt;
            dgv.AlternatingRowsDefaultCellStyle.ForeColor = ColorTextMain;
            dgv.AlternatingRowsDefaultCellStyle.SelectionBackColor = ColorRowSelectBg;
            dgv.AlternatingRowsDefaultCellStyle.SelectionForeColor = ColorCyberGreen;
            dgv.AlternatingRowsDefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft;
            dgv.AlternatingRowsDefaultCellStyle.Padding = new Padding(6, 0, 6, 0);

            EnableDoubleBuffering(dgv);

            dgv.HandleCreated += (s, e) => {
                try {
                    AllowDarkModeForWindow(dgv.Handle, true);
                    SetWindowTheme(dgv.Handle, "DarkMode_Explorer", null);
                } catch { }
            };

            return dgv;
        }

        private void PaintModernGridCell(DataGridView dgv, DataGridViewCellPaintingEventArgs e, int roleColIndex, string usernameColName)
        {
            if (e.RowIndex < 0) return;

            bool isSelected = dgv.Rows[e.RowIndex].Selected;

            // 1. Column 0: Checkbox icon indicator matching reference image
            if (e.ColumnIndex == 0)
            {
                e.Handled = true;
                e.PaintBackground(e.CellBounds, true);

                int boxSize = 14;
                int boxX = e.CellBounds.X + (e.CellBounds.Width - boxSize) / 2;
                int boxY = e.CellBounds.Y + (e.CellBounds.Height - boxSize) / 2;
                Rectangle boxRect = new Rectangle(boxX, boxY, boxSize, boxSize);

                if (isSelected)
                {
                    using (SolidBrush b = new SolidBrush(ColorAccentGreen))
                    using (Pen p = new Pen(ColorCyberGreen, 1f))
                    {
                        DrawRoundedRectangle(e.Graphics, p, b, boxRect, 2);
                    }
                    TextRenderer.DrawText(
                        e.Graphics,
                        "✓",
                        new Font("Segoe UI", 7.5f, FontStyle.Bold),
                        boxRect,
                        Color.White,
                        TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine
                    );
                }
                else
                {
                    using (SolidBrush b = new SolidBrush(ColorBgInput))
                    using (Pen p = new Pen(ColorBorderLight, 1f))
                    {
                        DrawRoundedRectangle(e.Graphics, p, b, boxRect, 2);
                    }
                }
            }
            // 2. Role Column: Pill badge matching reference image
            else if (e.ColumnIndex == roleColIndex && e.Value != null)
            {
                e.Handled = true;
                e.PaintBackground(e.CellBounds, true);

                string role = e.Value.ToString().ToUpper();
                bool isAdmin = (role == "ADMIN");

                Color pillBg = isAdmin ? Color.FromArgb(20, 56, 36) : Color.FromArgb(21, 41, 61);
                Color pillBorder = isAdmin ? Color.FromArgb(34, 197, 94) : Color.FromArgb(59, 130, 246);
                Color pillText = isAdmin ? ColorCyberGreen : Color.FromArgb(147, 197, 253);

                int pillW = 66;
                int pillH = 18;
                int pillX = e.CellBounds.X + 6;
                int pillY = e.CellBounds.Y + (e.CellBounds.Height - pillH) / 2;
                Rectangle pillRect = new Rectangle(pillX, pillY, pillW, pillH);

                using (SolidBrush b = new SolidBrush(pillBg))
                using (Pen p = new Pen(pillBorder, 1f))
                {
                    e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                    DrawRoundedRectangle(e.Graphics, p, b, pillRect, 4);
                }

                TextRenderer.DrawText(
                    e.Graphics,
                    role,
                    new Font("Segoe UI", 7.5f, FontStyle.Bold),
                    pillRect,
                    pillText,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine
                );
            }
            // 3. Username Column: Glowing cyber green for selected/admin
            else if (dgv.Columns[e.ColumnIndex].Name == usernameColName && e.Value != null)
            {
                e.Handled = true;
                e.PaintBackground(e.CellBounds, true);
                Color textColor = isSelected ? ColorCyberGreen : ColorTextMain;
                Rectangle textRect = new Rectangle(e.CellBounds.X + 6, e.CellBounds.Y, Math.Max(10, e.CellBounds.Width - 12), e.CellBounds.Height);
                TextRenderer.DrawText(
                    e.Graphics,
                    e.Value.ToString(),
                    new Font("Segoe UI", 9f, isSelected ? FontStyle.Bold : FontStyle.Regular),
                    textRect,
                    textColor,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis
                );
            }

            // Draw selection green border outline across the selected row
            if (isSelected)
            {
                using (Pen linePen = new Pen(ColorCyberGreen, 1f))
                {
                    e.Graphics.DrawLine(linePen, e.CellBounds.Left, e.CellBounds.Top, e.CellBounds.Right, e.CellBounds.Top);
                    e.Graphics.DrawLine(linePen, e.CellBounds.Left, e.CellBounds.Bottom - 1, e.CellBounds.Right, e.CellBounds.Bottom - 1);
                }
            }
        }

        private void PaintAuditLogGridCell(DataGridView dgv, DataGridViewCellPaintingEventArgs e)
        {
            if (e.RowIndex < 0) return;

            bool isSelected = dgv.Rows[e.RowIndex].Selected;

            // Action Type column badge
            if (e.ColumnIndex == 4 && e.Value != null)
            {
                e.Handled = true;
                e.PaintBackground(e.CellBounds, true);

                string act = e.Value.ToString();
                Color actColor = ColorCyberGreen;
                if (act.Contains("DELETE") || act.Contains("TERMINATE")) actColor = ColorAccentRed;
                else if (act.Contains("MITIGATION")) actColor = ColorAccentAmber;
                else if (act.Contains("SIMULATION")) actColor = ColorAccentBlue;

                Rectangle textRect = new Rectangle(e.CellBounds.X + 6, e.CellBounds.Y, Math.Max(10, e.CellBounds.Width - 12), e.CellBounds.Height);
                TextRenderer.DrawText(
                    e.Graphics,
                    act,
                    new Font("Segoe UI", 8f, FontStyle.Bold),
                    textRect,
                    actColor,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis
                );
            }

            if (isSelected)
            {
                using (Pen linePen = new Pen(ColorCyberGreen, 1f))
                {
                    e.Graphics.DrawLine(linePen, e.CellBounds.Left, e.CellBounds.Top, e.CellBounds.Right, e.CellBounds.Top);
                    e.Graphics.DrawLine(linePen, e.CellBounds.Left, e.CellBounds.Bottom - 1, e.CellBounds.Right, e.CellBounds.Bottom - 1);
                }
            }
        }

        private static void DrawRoundedRectangle(Graphics g, Pen pen, Brush brush, Rectangle rect, int radius)
        {
            using (GraphicsPath path = new GraphicsPath())
            {
                int diameter = radius * 2;
                path.AddArc(rect.X, rect.Y, diameter, diameter, 180, 90);
                path.AddArc(rect.Right - diameter, rect.Y, diameter, diameter, 270, 90);
                path.AddArc(rect.Right - diameter, rect.Bottom - diameter, diameter, diameter, 0, 90);
                path.AddArc(rect.X, rect.Bottom - diameter, diameter, diameter, 90, 90);
                path.CloseFigure();

                if (brush != null) g.FillPath(brush, path);
                if (pen != null) g.DrawPath(pen, path);
            }
        }

        private static void EnableDoubleBuffering(Control c)
        {
            try
            {
                typeof(Control).InvokeMember("DoubleBuffered",
                    BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.SetProperty,
                    null, c, new object[] { true });
            }
            catch { }
        }

        private Button CreateButton(string text, Color bg, Color hoverBg, Color textColor, int width, int height)
        {
            Button btn = new Button
            {
                Text = text,
                Size = new Size(width, height),
                BackColor = bg,
                ForeColor = textColor,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                Cursor = Cursors.Hand,
                Tag = new Color[] { bg, hoverBg }
            };
            btn.FlatAppearance.BorderSize = 0;
            btn.MouseEnter += (s, e) => {
                if (!btn.Enabled) return;
                Color[] clrs = btn.Tag as Color[];
                if (clrs != null) btn.BackColor = clrs[1];
            };
            btn.MouseLeave += (s, e) => {
                if (!btn.Enabled) return;
                Color[] clrs = btn.Tag as Color[];
                if (clrs != null) btn.BackColor = clrs[0];
            };
            return btn;
        }

        private void SetActionButtonEnabled(Button btn, bool enabled, Color normalBg, Color hoverBg, Color normalText)
        {
            if (btn == null) return;
            btn.Enabled = enabled;
            if (enabled)
            {
                btn.BackColor = normalBg;
                btn.ForeColor = normalText;
                btn.Cursor = Cursors.Hand;
                btn.Tag = new Color[] { normalBg, hoverBg };
            }
            else
            {
                btn.BackColor = Color.FromArgb(28, 35, 48);
                btn.ForeColor = Color.FromArgb(100, 116, 139);
                btn.Cursor = Cursors.Default;
                btn.Tag = new Color[] { Color.FromArgb(28, 35, 48), Color.FromArgb(28, 35, 48) };
            }
        }

        private void UpdateSessionsButtonState()
        {
            if (btnTerminateSelected == null || dgvSessions == null) return;
            bool hasValidSelection = false;
            if (dgvSessions.SelectedRows.Count > 0)
            {
                var row = dgvSessions.SelectedRows[0];
                if (row.Cells["colUsername"] != null && row.Cells["colUsername"].Value != null)
                {
                    string uname = row.Cells["colUsername"].Value.ToString();
                    if (!string.IsNullOrEmpty(uname) && !uname.StartsWith("(") && uname != "Server Stopped")
                    {
                        hasValidSelection = true;
                    }
                }
            }
            SetActionButtonEnabled(btnTerminateSelected, hasValidSelection, Color.FromArgb(168, 35, 35), Color.FromArgb(220, 38, 38), Color.White);
        }

        private void UpdateAnalystsButtonState()
        {
            if (btnDeleteAnalyst == null || dgvAnalysts == null) return;
            bool hasValidSelection = false;
            if (dgvAnalysts.SelectedRows.Count > 0)
            {
                var row = dgvAnalysts.SelectedRows[0];
                if (row.Cells["colUsername"] != null && row.Cells["colUsername"].Value != null)
                {
                    string uname = row.Cells["colUsername"].Value.ToString();
                    if (!string.IsNullOrEmpty(uname) && !uname.StartsWith("(") && uname.ToLower() != "admin")
                    {
                        hasValidSelection = true;
                    }
                }
            }
            SetActionButtonEnabled(btnDeleteAnalyst, hasValidSelection, Color.FromArgb(168, 35, 35), Color.FromArgb(220, 38, 38), Color.White);
        }

        private void ConfigureGridDeselect(DataGridView dgv, Action onSelectionChanged)
        {
            bool wasSelectedBeforeMouseDown = false;
            int mouseDownRowIndex = -1;

            dgv.CellMouseDown += (s, e) =>
            {
                if (e.Button == MouseButtons.Left && e.RowIndex >= 0)
                {
                    mouseDownRowIndex = e.RowIndex;
                    wasSelectedBeforeMouseDown = dgv.Rows[e.RowIndex].Selected;

                    // If it is a placeholder row, disallow selection immediately
                    var row = dgv.Rows[e.RowIndex];
                    if (row.Cells["colUsername"] != null && row.Cells["colUsername"].Value != null)
                    {
                        string uname = row.Cells["colUsername"].Value.ToString();
                        if (uname.StartsWith("(") || uname == "Server Stopped")
                        {
                            this.BeginInvoke((MethodInvoker)delegate
                            {
                                dgv.ClearSelection();
                                dgv.CurrentCell = null;
                                if (onSelectionChanged != null) onSelectionChanged();
                            });
                            return;
                        }
                    }
                }
                else
                {
                    mouseDownRowIndex = -1;
                    wasSelectedBeforeMouseDown = false;
                }
            };

            dgv.CellMouseUp += (s, e) =>
            {
                if (e.Button == MouseButtons.Left && e.RowIndex >= 0 && e.RowIndex == mouseDownRowIndex)
                {
                    if (wasSelectedBeforeMouseDown)
                    {
                        // Clicking an already selected row toggles it off (deselects)
                        this.BeginInvoke((MethodInvoker)delegate
                        {
                            dgv.ClearSelection();
                            dgv.CurrentCell = null;
                            if (onSelectionChanged != null) onSelectionChanged();
                        });
                    }
                }
                mouseDownRowIndex = -1;
                wasSelectedBeforeMouseDown = false;
            };

            // Clicking empty space below rows also deselects
            dgv.MouseDown += (s, e) =>
            {
                if (e.Button == MouseButtons.Left)
                {
                    var hti = dgv.HitTest(e.X, e.Y);
                    if (hti.Type == DataGridViewHitTestType.None)
                    {
                        this.BeginInvoke((MethodInvoker)delegate
                        {
                            dgv.ClearSelection();
                            dgv.CurrentCell = null;
                            if (onSelectionChanged != null) onSelectionChanged();
                        });
                    }
                }
            };

            dgv.SelectionChanged += (s, e) =>
            {
                if (onSelectionChanged != null) onSelectionChanged();
            };
        }

        private TextBox CreateStyledTextBox(int width)
        {
            return new TextBox
            {
                Size = new Size(width, 26),
                BackColor = ColorBgInput,
                ForeColor = ColorTextMain,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Segoe UI", 9.5f)
            };
        }

        private Image LoadBrandLogo()
        {
            try
            {
                string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                string[] candidates = new string[] {
                    Path.Combine(baseDir, "static", "img", "logo_64.png"),
                    Path.Combine(baseDir, "..", "static", "img", "logo_64.png"),
                    Path.Combine(Directory.GetCurrentDirectory(), "static", "img", "logo_64.png"),
                    Path.Combine(baseDir, "static", "img", "logo.png"),
                    Path.Combine(baseDir, "..", "static", "img", "logo.png")
                };
                foreach (string path in candidates)
                {
                    if (File.Exists(path)) return Image.FromFile(path);
                }
            }
            catch { }
            return null;
        }

        private static string GetLocalServerIP()
        {
            try
            {
                using (var s = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork, System.Net.Sockets.SocketType.Dgram, 0))
                {
                    s.Connect("8.8.8.8", 65530);
                    var ep = s.LocalEndPoint as System.Net.IPEndPoint;
                    if (ep != null) return ep.Address.ToString();
                }
            }
            catch { }

            try
            {
                var host = System.Net.Dns.GetHostEntry(System.Net.Dns.GetHostName());
                foreach (var ip in host.AddressList)
                {
                    if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !System.Net.IPAddress.IsLoopback(ip))
                        return ip.ToString();
                }
            }
            catch { }

            return "127.0.0.1";
        }

        // =================================================================
        // SERVER PROCESS LIFECYCLE
        // =================================================================
        private void ToggleServer()
        {
            if (IsServerRunning()) StopServer();
            else StartServer();
        }

        private bool IsServerRunning()
        {
            return serverProcess != null && !serverProcess.HasExited;
        }

        private void StartServer()
        {
            if (string.IsNullOrEmpty(pythonPath) || string.IsNullOrEmpty(appDirectory))
            {
                MessageBox.Show(
                    "Cannot start server: Python runtime or application directory not found.\nPlease ensure Python 3.10+ is installed.",
                    "Environment Error",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                return;
            }

            try
            {
                AppendConsoleLine("\n[+] Launching local ML-Based NIDS Server on port 5000...");

                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = pythonPath,
                    Arguments = "-u app.py",
                    WorkingDirectory = appDirectory,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };

                psi.EnvironmentVariables["PYTHONUNBUFFERED"] = "1";
                psi.EnvironmentVariables["PYTHONIOENCODING"] = "utf-8";

                serverProcess = new Process();
                serverProcess.StartInfo = psi;
                serverProcess.EnableRaisingEvents = true;

                serverProcess.OutputDataReceived += (s, e) =>
                {
                    if (e.Data != null) AppendConsoleLine(e.Data);
                };
                serverProcess.ErrorDataReceived += (s, e) =>
                {
                    if (e.Data != null) AppendConsoleLine(e.Data);
                };

                serverProcess.Exited += (s, e) =>
                {
                    this.BeginInvoke((MethodInvoker)delegate
                    {
                        UpdateServerUIState(false);
                        AppendConsoleLine("[*] Local server process terminated.");
                    });
                };

                if (serverProcess.Start())
                {
                    serverProcess.BeginOutputReadLine();
                    serverProcess.BeginErrorReadLine();
                    UpdateServerUIState(true);
                    AppendConsoleLine("[✓] Local server process started (PID: " + serverProcess.Id + ").");
                    AppendConsoleLine("[i] Accessible on Network: http://" + currentServerIp + ":5000\n");
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Failed to launch local server: " + ex.Message, "Startup Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                AppendConsoleLine("[!] Error starting server: " + ex.Message);
                UpdateServerUIState(false);
            }
        }

        private void StopServer()
        {
            try
            {
                AppendConsoleLine("\n[*] Shutting down local server process...");
                if (serverProcess != null && !serverProcess.HasExited)
                {
                    serverProcess.Kill();
                    serverProcess.WaitForExit(3000);
                }
            }
            catch (Exception ex)
            {
                AppendConsoleLine("[!] Note on server termination: " + ex.Message);
            }
            finally
            {
                serverProcess = null;
                UpdateServerUIState(false);
                AppendConsoleLine("[✓] Local server successfully stopped.");
            }
        }

        private void UpdateServerUIState(bool running)
        {
            if (running)
            {
                pnlHostStatusBadge.BackColor = Color.FromArgb(20, 36, 26);
                lblHostDot.Text = "●";
                lblHostDot.ForeColor = ColorCyberGreen;
                lblHostStatusTitle.Text = "HOST ONLINE";
                lblHostStatusTitle.ForeColor = ColorCyberGreen;
                lblHostStatusSub.Text = currentServerIp + ":5000";

                // Started state -> Red Stop Server button
                btnToggleServer.Text = "■ Stop Server";
                btnToggleServer.BackColor = ColorAccentRed;
                btnToggleServer.Tag = new Color[] { ColorAccentRed, Color.FromArgb(239, 68, 68) };
                btnToggleServer.ForeColor = Color.White;
                btnOpenPortal.Enabled = true;

                lblSidebarStatusValue.Text = "Online";
                lblSidebarStatusValue.ForeColor = ColorCyberGreen;
                lblStatServerVal.Text = currentServerIp + "  ●";
                lblStatServerVal.ForeColor = ColorCyberGreen;
            }
            else
            {
                pnlHostStatusBadge.BackColor = Color.FromArgb(32, 22, 24);
                lblHostDot.Text = "○";
                lblHostDot.ForeColor = ColorAccentRed;
                lblHostStatusTitle.Text = "HOST STOPPED";
                lblHostStatusTitle.ForeColor = ColorAccentRed;
                lblHostStatusSub.Text = "Port: 5000 | Standby";

                // Stopped state -> Green Start Server button
                btnToggleServer.Text = "► Start Server";
                btnToggleServer.BackColor = ColorAccentGreen;
                btnToggleServer.Tag = new Color[] { ColorAccentGreen, Color.FromArgb(70, 195, 115) };
                btnToggleServer.ForeColor = Color.White;
                btnOpenPortal.Enabled = false;

                lblSidebarStatusValue.Text = "Offline";
                lblSidebarStatusValue.ForeColor = ColorAccentRed;
                lblStatServerVal.Text = currentServerIp + "  ○";
                lblStatServerVal.ForeColor = ColorTextMuted;
            }
            pnlHostStatusBadge.Invalidate();
        }

        private void OpenWebPortal()
        {
            try
            {
                string targetUrl = "http://" + currentServerIp + ":5000";
                Process.Start(new ProcessStartInfo(targetUrl) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show("Could not open browser: " + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void AppendConsoleLine(string text)
        {
            if (this.IsDisposed || !this.IsHandleCreated) return;
            try
            {
                this.BeginInvoke((MethodInvoker)delegate
                {
                    if (txtConsole.TextLength > 80000)
                    {
                        txtConsole.Text = txtConsole.Text.Substring(40000);
                    }
                    txtConsole.AppendText(text + Environment.NewLine);
                    if (chkAutoScroll.Checked)
                    {
                        txtConsole.SelectionStart = txtConsole.TextLength;
                        txtConsole.ScrollToCaret();
                    }
                });
            }
            catch { }
        }

        // =================================================================
        // PERIODIC BACKGROUND POLL (Every 1000ms for Real-Time Accuracy)
        // =================================================================
        private void OnPollTick()
        {
            if (IsServerRunning())
            {
                ThreadPool.QueueUserWorkItem(state =>
                {
                    string json = SendGetRequest("/api/control/status");
                    if (string.IsNullOrEmpty(json)) return;

                    try
                    {
                        Dictionary<string, object> dict = jsonSerializer.Deserialize<Dictionary<string, object>>(json);
                        if (dict != null)
                        {
                            ArrayList sessions = dict.ContainsKey("active_sessions") ? dict["active_sessions"] as ArrayList : null;
                            int sessionCount = (sessions != null) ? sessions.Count : 0;
                            int analystCount = dict.ContainsKey("analyst_count") ? Convert.ToInt32(dict["analyst_count"]) : 0;
                            string reportedIp = dict.ContainsKey("server_ip") ? dict["server_ip"].ToString() : null;

                            long totalLogs = -1;
                            if (dict.ContainsKey("total_logs") && dict["total_logs"] != null)
                            {
                                long.TryParse(dict["total_logs"].ToString(), out totalLogs);
                            }

                            this.BeginInvoke((MethodInvoker)delegate
                            {
                                lblStatSessionsVal.Text = sessionCount.ToString();
                                lblStatAnalystsVal.Text = analystCount + " / 5";
                                if (totalLogs >= 0)
                                    lblStatLogsVal.Text = totalLogs.ToString("N0");

                                if (!string.IsNullOrEmpty(reportedIp) && reportedIp != "127.0.0.1" && reportedIp != currentServerIp)
                                {
                                    currentServerIp = reportedIp;
                                    lblStatServerVal.Text = currentServerIp + "  ●";
                                    lblHostStatusSub.Text = currentServerIp + ":5000";
                                }

                                if (pnlTabSessions.Visible && sessions != null)
                                {
                                    UpdateSessionsGrid(sessions);
                                }
                            });
                        }
                    }
                    catch { }
                });
            }
            else
            {
                if (serverProcess != null)
                {
                    serverProcess = null;
                    UpdateServerUIState(false);
                }
            }
        }

        // =================================================================
        // TAB 2 DATA: SESSIONS (Do not auto-select first entry)
        // =================================================================
        private void RefreshSessions()
        {
            if (!IsServerRunning())
            {
                dgvSessions.Rows.Clear();
                dgvSessions.Rows.Add(false, "Server Stopped", "-", currentServerIp, "Local server is not running. Start server to monitor sessions.", "-", "-");
                dgvSessions.ClearSelection();
                dgvSessions.CurrentCell = null;
                lblStatSessionsVal.Text = "0";
                if (sbSessions != null) sbSessions.SyncWithGrid();
                UpdateSessionsButtonState();
                return;
            }

            ThreadPool.QueueUserWorkItem(state =>
            {
                string json = SendGetRequest("/api/control/status");
                if (string.IsNullOrEmpty(json)) return;

                try
                {
                    Dictionary<string, object> dict = jsonSerializer.Deserialize<Dictionary<string, object>>(json);
                    if (dict != null && dict.ContainsKey("active_sessions"))
                    {
                        ArrayList sessions = dict["active_sessions"] as ArrayList;
                        int count = sessions != null ? sessions.Count : 0;

                        this.BeginInvoke((MethodInvoker)delegate
                        {
                            lblStatSessionsVal.Text = count.ToString();
                            UpdateSessionsGrid(sessions);
                        });
                    }
                }
                catch { }
            });
        }

        private void UpdateSessionsGrid(ArrayList sessions)
        {
            // Remember currently selected username if user manually selected one
            string previouslySelectedUser = null;
            if (dgvSessions.SelectedRows.Count > 0 && dgvSessions.SelectedRows[0].Cells["colUsername"].Value != null)
            {
                previouslySelectedUser = dgvSessions.SelectedRows[0].Cells["colUsername"].Value.ToString();
            }

            dgvSessions.Rows.Clear();
            if (sessions == null || sessions.Count == 0)
            {
                dgvSessions.Rows.Add(false, "(No Active Sessions)", "-", "-", "No user is currently authenticated across devices.", "-", "-");
                dgvSessions.ClearSelection();
                dgvSessions.CurrentCell = null;
                if (sbSessions != null) sbSessions.SyncWithGrid();
                UpdateSessionsButtonState();
                return;
            }

            int selectedRowIdx = -1;
            foreach (object obj in sessions)
            {
                Dictionary<string, object> s = obj as Dictionary<string, object>;
                if (s == null) continue;

                string username = s.ContainsKey("username") ? s["username"].ToString() : "-";
                string role = s.ContainsKey("role") ? s["role"].ToString().ToUpper() : "-";
                string ip = s.ContainsKey("client_ip") ? s["client_ip"].ToString() : "-";
                string ua = s.ContainsKey("user_agent") ? s["user_agent"].ToString() : "-";
                string loginTime = s.ContainsKey("login_time_formatted") ? s["login_time_formatted"].ToString() : "-";
                string activeSec = s.ContainsKey("active_seconds_ago") ? s["active_seconds_ago"].ToString() + "s ago" : "-";

                int rowIdx = dgvSessions.Rows.Add(false, username, role, ip, ua, loginTime, activeSec);
                if (!string.IsNullOrEmpty(previouslySelectedUser) && username == previouslySelectedUser)
                {
                    selectedRowIdx = rowIdx;
                }
            }

            // Do not auto-select first entry unless user had manually selected it!
            if (selectedRowIdx >= 0)
            {
                dgvSessions.Rows[selectedRowIdx].Selected = true;
            }
            else
            {
                dgvSessions.ClearSelection();
                dgvSessions.CurrentCell = null;
            }
            if (sbSessions != null) sbSessions.SyncWithGrid();
            UpdateSessionsButtonState();
        }

        private void TerminateSelectedSession()
        {
            if (dgvSessions.SelectedRows.Count == 0)
            {
                MessageBox.Show("Please select an active session from the list to terminate.", "Select Session", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string username = dgvSessions.SelectedRows[0].Cells["colUsername"].Value != null ? dgvSessions.SelectedRows[0].Cells["colUsername"].Value.ToString() : "";
            if (string.IsNullOrEmpty(username) || username.StartsWith("(") || username == "Server Stopped") return;

            DialogResult dr = MessageBox.Show(
                "Are you sure you want to forcibly terminate the active session for '" + username + "'?\n\nThe user will be immediately logged out on their device.",
                "Confirm Session Termination",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning
            );

            if (dr != DialogResult.Yes) return;

            string payload = jsonSerializer.Serialize(new Dictionary<string, object> { { "username", username } });
            SendPostRequest("/api/control/terminate-session", payload);

            RefreshSessions();
            RefreshLogs();
        }

        private void TerminateAllSessions()
        {
            DialogResult dr = MessageBox.Show(
                "Are you sure you want to terminate ALL active login sessions across all devices?",
                "Terminate All Sessions",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning
            );
            if (dr != DialogResult.Yes) return;

            string payload = jsonSerializer.Serialize(new Dictionary<string, object> { { "all", true } });
            SendPostRequest("/api/control/terminate-session", payload);

            RefreshSessions();
            RefreshLogs();
        }

        // =================================================================
        // TAB 3 DATA: ANALYST ACCOUNTS (Do not auto-select first entry)
        // =================================================================
        private void RefreshAnalysts()
        {
            ThreadPool.QueueUserWorkItem(state =>
            {
                string json = null;
                if (IsServerRunning()) json = SendGetRequest("/api/control/analysts");
                else json = RunCliCommand("list-analysts");

                if (string.IsNullOrEmpty(json)) return;

                try
                {
                    Dictionary<string, object> dict = jsonSerializer.Deserialize<Dictionary<string, object>>(json);
                    if (dict != null && dict.ContainsKey("analysts"))
                    {
                        ArrayList analysts = dict["analysts"] as ArrayList;
                        int count = analysts != null ? analysts.Count : 0;

                        this.BeginInvoke((MethodInvoker)delegate
                        {
                            lblStatAnalystsVal.Text = count + " / 5";
                            lblAnalystSlotCount.Text = "Current Analyst Accounts: " + count + " of 5 Slots Used";
                            UpdateSlotPills(count);

                            if (count >= 5)
                            {
                                lblAnalystSlotCount.ForeColor = ColorAccentRed;
                                btnAddAnalyst.Enabled = false;
                                btnAddAnalyst.BackColor = ColorTextDim;
                            }
                            else
                            {
                                lblAnalystSlotCount.ForeColor = ColorCyberGreen;
                                btnAddAnalyst.Enabled = true;
                                btnAddAnalyst.BackColor = ColorAccentGreen;
                            }

                            string previouslySelectedUser = null;
                            if (dgvAnalysts.SelectedRows.Count > 0 && dgvAnalysts.SelectedRows[0].Cells["colUsername"].Value != null)
                            {
                                previouslySelectedUser = dgvAnalysts.SelectedRows[0].Cells["colUsername"].Value.ToString();
                            }

                            dgvAnalysts.Rows.Clear();
                            int selectedRowIdx = -1;
                            if (analysts != null)
                            {
                                foreach (object obj in analysts)
                                {
                                    Dictionary<string, object> a = obj as Dictionary<string, object>;
                                    if (a == null) continue;

                                    string id = a.ContainsKey("id") ? a["id"].ToString() : "-";
                                    string uname = a.ContainsKey("username") ? a["username"].ToString() : "-";
                                    string role = a.ContainsKey("role") ? a["role"].ToString().ToUpper() : "ANALYST";
                                    string created = a.ContainsKey("created_at") ? a["created_at"].ToString() : "-";

                                    int rIdx = dgvAnalysts.Rows.Add(false, id, uname, role, created);
                                    if (!string.IsNullOrEmpty(previouslySelectedUser) && uname == previouslySelectedUser)
                                    {
                                        selectedRowIdx = rIdx;
                                    }
                                }
                            }

                            // Do not auto-select first entry
                            if (selectedRowIdx >= 0)
                            {
                                dgvAnalysts.Rows[selectedRowIdx].Selected = true;
                            }
                            else
                            {
                                dgvAnalysts.ClearSelection();
                                dgvAnalysts.CurrentCell = null;
                            }
                            if (sbAnalysts != null) sbAnalysts.SyncWithGrid();
                            UpdateAnalystsButtonState();
                        });
                    }
                }
                catch { }
            });
        }

        private void AddAnalystAccount()
        {
            string username = txtNewAnalystUser.Text.Trim();
            string password = txtNewAnalystPass.Text.Trim();

            if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password))
            {
                MessageBox.Show("Username and password cannot be empty.", "Validation Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (username.Length < 3)
            {
                MessageBox.Show("Username must be at least 3 characters.", "Validation Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (password.Length < 6)
            {
                MessageBox.Show("Password must be at least 6 characters.", "Validation Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string json = null;
            if (IsServerRunning())
            {
                string payload = jsonSerializer.Serialize(new Dictionary<string, object> {
                    { "username", username },
                    { "password", password }
                });
                json = SendPostRequest("/api/control/analysts/add", payload);
            }
            else
            {
                json = RunCliCommand("add-analyst \"" + username + "\" \"" + password + "\"");
            }

            if (!string.IsNullOrEmpty(json))
            {
                try
                {
                    Dictionary<string, object> res = jsonSerializer.Deserialize<Dictionary<string, object>>(json);
                    if (res.ContainsKey("error"))
                    {
                        MessageBox.Show(res["error"].ToString(), "Error Adding Analyst", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                    else
                    {
                        MessageBox.Show("Analyst account '" + username + "' created successfully!", "Account Created", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        txtNewAnalystUser.Clear();
                        txtNewAnalystPass.Clear();
                        RefreshAnalysts();
                        RefreshLogs();
                    }
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Failed to process response: " + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void DeleteSelectedAnalyst()
        {
            if (dgvAnalysts.SelectedRows.Count == 0)
            {
                MessageBox.Show("Please select an analyst account from the list to remove.", "Selection Required", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string username = dgvAnalysts.SelectedRows[0].Cells["colUsername"].Value != null ? dgvAnalysts.SelectedRows[0].Cells["colUsername"].Value.ToString() : "";
            if (username.ToLower() == "admin")
            {
                MessageBox.Show("Administrator account cannot be deleted.", "Protected Account", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            DialogResult dr = MessageBox.Show(
                "Are you sure you want to permanently delete analyst account '" + username + "'?\n\nTheir active sessions will also be terminated.",
                "Confirm Analyst Deletion",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning
            );

            if (dr != DialogResult.Yes) return;

            string json = null;
            if (IsServerRunning())
            {
                string payload = jsonSerializer.Serialize(new Dictionary<string, object> { { "username", username } });
                json = SendPostRequest("/api/control/analysts/remove", payload);
            }
            else
            {
                json = RunCliCommand("remove-analyst \"" + username + "\"");
            }

            RefreshAnalysts();
            RefreshSessions();
            RefreshLogs();
        }

        // =================================================================
        // TAB 4 DATA: SYSTEM AUDIT LOGS (Do not auto-select first entry)
        // =================================================================
        private void RefreshLogs()
        {
            string selectedFilter = cmbLogFilter != null && cmbLogFilter.SelectedItem != null ? cmbLogFilter.SelectedItem.ToString() : "ALL ACTIONS";
            string actionType = selectedFilter == "ALL ACTIONS" ? null : selectedFilter;

            ThreadPool.QueueUserWorkItem(state =>
            {
                string json = null;
                if (IsServerRunning())
                {
                    string endpoint = "/api/control/logs?limit=150";
                    if (!string.IsNullOrEmpty(actionType))
                        endpoint += "&action_type=" + Uri.EscapeDataString(actionType);
                    json = SendGetRequest(endpoint);
                }
                else
                {
                    json = RunCliCommand(string.IsNullOrEmpty(actionType) ? "get-logs 150" : "get-logs 150 \"" + actionType + "\"");
                }

                if (string.IsNullOrEmpty(json)) return;

                try
                {
                    Dictionary<string, object> dict = jsonSerializer.Deserialize<Dictionary<string, object>>(json);
                    if (dict != null && dict.ContainsKey("logs"))
                    {
                        ArrayList logs = dict["logs"] as ArrayList;
                        long totalCount = 0;
                        if (dict.ContainsKey("total_count") && dict["total_count"] != null)
                        {
                            long.TryParse(dict["total_count"].ToString(), out totalCount);
                        }
                        else
                        {
                            totalCount = logs != null ? logs.Count : 0;
                        }

                        this.BeginInvoke((MethodInvoker)delegate
                        {
                            // Option A: KPI Card displays total lifetime count from database
                            lblStatLogsVal.Text = totalCount.ToString("N0");
                            dgvLogs.Rows.Clear();
                            if (logs != null)
                            {
                                foreach (object obj in logs)
                                {
                                    Dictionary<string, object> l = obj as Dictionary<string, object>;
                                    if (l == null) continue;

                                    string act = l.ContainsKey("action_type") ? l["action_type"].ToString() : "-";
                                    if (!string.IsNullOrEmpty(actionType) && act != actionType) continue;

                                    string id = l.ContainsKey("id") ? l["id"].ToString() : "-";
                                    string ts = l.ContainsKey("timestamp") ? l["timestamp"].ToString() : "-";
                                    string user = l.ContainsKey("username") ? l["username"].ToString() : "-";
                                    string role = l.ContainsKey("role") ? l["role"].ToString() : "-";
                                    string desc = l.ContainsKey("description") ? l["description"].ToString() : "-";
                                    string ip = l.ContainsKey("client_ip") ? l["client_ip"].ToString() : "-";

                                    dgvLogs.Rows.Add(id, ts, user, role, act, desc, ip);
                                }
                            }

                            // Do not auto-select first entry
                            dgvLogs.ClearSelection();
                            dgvLogs.CurrentCell = null;
                            if (sbLogs != null) sbLogs.SyncWithGrid();
                        });
                    }
                }
                catch { }
            });
        }

        private class DarkMenuColorTable : ProfessionalColorTable
        {
            public override Color MenuItemSelected { get { return Color.FromArgb(30, 41, 59); } }
            public override Color MenuItemBorder { get { return Color.FromArgb(72, 148, 82); } }
            public override Color MenuBorder { get { return Color.FromArgb(45, 55, 72); } }
            public override Color ToolStripDropDownBackground { get { return Color.FromArgb(16, 24, 38); } }
            public override Color ImageMarginGradientBegin { get { return Color.FromArgb(16, 24, 38); } }
            public override Color ImageMarginGradientMiddle { get { return Color.FromArgb(16, 24, 38); } }
            public override Color ImageMarginGradientEnd { get { return Color.FromArgb(16, 24, 38); } }
        }

        private void ShowExportLogsMenu()
        {
            if (btnExportLogs == null) return;
            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Renderer = new ToolStripProfessionalRenderer(new DarkMenuColorTable());
            menu.BackColor = ColorBgCard;
            menu.ForeColor = ColorTextMain;
            menu.Font = new Font("Segoe UI", 9.5f);
            menu.ShowImageMargin = false;

            ToolStripMenuItem item24h = new ToolStripMenuItem("🕒   Last 24 Hours (.csv)");
            item24h.ForeColor = ColorTextMain;
            item24h.Click += (s, e) => ExportLogsCsv("24h", "Last 24 Hours");

            ToolStripMenuItem item7d = new ToolStripMenuItem("📅   Last Week / 7 Days (.csv)");
            item7d.ForeColor = ColorTextMain;
            item7d.Click += (s, e) => ExportLogsCsv("7d", "Last Week");

            ToolStripMenuItem itemAll = new ToolStripMenuItem("📁   Whole Time Logs (.csv)");
            itemAll.ForeColor = ColorTextMain;
            itemAll.Click += (s, e) => ExportLogsCsv("all", "Whole Time Logs");

            menu.Items.AddRange(new ToolStripItem[] { item24h, item7d, itemAll });
            menu.Show(btnExportLogs, new Point(0, btnExportLogs.Height + 2));
        }

        private void ExportLogsCsv(string timeframe, string label)
        {
            try
            {
                string timestampStr = DateTime.Now.ToString("yyyyMMdd_HHmmss");
                string defaultFileName = string.Format("audit_logs_{0}_{1}.csv", timeframe, timestampStr);

                using (SaveFileDialog sfd = new SaveFileDialog())
                {
                    sfd.Title = "Save Audit Logs - " + label;
                    sfd.Filter = "CSV Files (*.csv)|*.csv|All Files (*.*)|*.*";
                    sfd.FileName = defaultFileName;
                    sfd.RestoreDirectory = true;

                    if (sfd.ShowDialog(this) == DialogResult.OK)
                    {
                        string targetPath = sfd.FileName;
                        string actionType = cmbLogFilter != null && cmbLogFilter.SelectedItem != null && cmbLogFilter.SelectedItem.ToString() != "ALL ACTIONS"
                            ? cmbLogFilter.SelectedItem.ToString()
                            : null;

                        ThreadPool.QueueUserWorkItem(state =>
                        {
                            string csvContent = null;
                            int recordCount = 0;

                            if (IsServerRunning())
                            {
                                string endpoint = "/api/control/logs/export?timeframe=" + timeframe + "&format=json";
                                if (!string.IsNullOrEmpty(actionType))
                                    endpoint += "&action_type=" + Uri.EscapeDataString(actionType);

                                string res = SendGetRequest(endpoint);
                                if (!string.IsNullOrEmpty(res))
                                {
                                    try
                                    {
                                        Dictionary<string, object> d = jsonSerializer.Deserialize<Dictionary<string, object>>(res);
                                        if (d != null && d.ContainsKey("csv"))
                                        {
                                            csvContent = d["csv"] != null ? d["csv"].ToString() : "";
                                            if (d.ContainsKey("count"))
                                                int.TryParse(d["count"].ToString(), out recordCount);
                                        }
                                    }
                                    catch { }
                                }
                            }
                            else
                            {
                                string cliArg = "export-logs " + timeframe;
                                if (!string.IsNullOrEmpty(actionType))
                                    cliArg += " \"" + actionType + "\"";

                                string res = RunCliCommand(cliArg);
                                if (!string.IsNullOrEmpty(res))
                                {
                                    try
                                    {
                                        Dictionary<string, object> d = jsonSerializer.Deserialize<Dictionary<string, object>>(res);
                                        if (d != null && d.ContainsKey("csv"))
                                        {
                                            csvContent = d["csv"] != null ? d["csv"].ToString() : "";
                                            if (d.ContainsKey("count"))
                                                int.TryParse(d["count"].ToString(), out recordCount);
                                        }
                                    }
                                    catch { }
                                }
                            }

                            if (csvContent != null)
                            {
                                File.WriteAllText(targetPath, csvContent, System.Text.Encoding.UTF8);
                                this.BeginInvoke((MethodInvoker)delegate
                                {
                                    MessageBox.Show(
                                        this,
                                        string.Format("Successfully exported {0} audit log record(s) ({1}) to:\n\n{2}", recordCount, label, targetPath),
                                        "Audit Logs Exported",
                                        MessageBoxButtons.OK,
                                        MessageBoxIcon.Information
                                    );
                                });
                            }
                            else
                            {
                                this.BeginInvoke((MethodInvoker)delegate
                                {
                                    MessageBox.Show(
                                        this,
                                        "Failed to retrieve audit log data for export. Please verify the server or database is accessible.",
                                        "Export Failed",
                                        MessageBoxButtons.OK,
                                        MessageBoxIcon.Warning
                                    );
                                });
                            }
                        });
                    }
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Export operation error: " + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // =================================================================
        // HTTP & CLI COMMUNICATION
        // =================================================================
        private string SendGetRequest(string endpoint)
        {
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:5000" + endpoint);
                req.Method = "GET";
                req.Timeout = 2000;
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    return sr.ReadToEnd();
                }
            }
            catch { return null; }
        }

        private string SendPostRequest(string endpoint, string jsonPayload)
        {
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:5000" + endpoint);
                req.Method = "POST";
                req.Timeout = 3000;
                req.ContentType = "application/json";

                byte[] data = Encoding.UTF8.GetBytes(jsonPayload);
                req.ContentLength = data.Length;
                using (Stream os = req.GetRequestStream())
                {
                    os.Write(data, 0, data.Length);
                }

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    return sr.ReadToEnd();
                }
            }
            catch (WebException wex)
            {
                if (wex.Response != null)
                {
                    using (StreamReader sr = new StreamReader(wex.Response.GetResponseStream(), Encoding.UTF8))
                    {
                        return sr.ReadToEnd();
                    }
                }
                return null;
            }
            catch { return null; }
        }

        private string RunCliCommand(string arguments)
        {
            try
            {
                string py = LocatePython();
                string appDir = LocateAppDirectory();
                string script = Path.Combine(appDir, "core", "admin_cli.py");
                if (!File.Exists(script)) return null;

                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = py,
                    Arguments = "\"" + script + "\" " + arguments,
                    WorkingDirectory = appDir,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };

                using (Process p = Process.Start(psi))
                {
                    string outStr = p.StandardOutput.ReadToEnd();
                    p.WaitForExit(3500);
                    return outStr;
                }
            }
            catch { return null; }
        }

        // =================================================================
        // ENVIRONMENT LOCATORS
        // =================================================================
        private static string LocateAppDirectory()
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            if (File.Exists(Path.Combine(baseDir, "app.py")))
                return Path.GetFullPath(baseDir);

            string currentDir = Directory.GetCurrentDirectory();
            if (File.Exists(Path.Combine(currentDir, "app.py")))
                return Path.GetFullPath(currentDir);

            DirectoryInfo parent = Directory.GetParent(baseDir);
            string parentDir = parent != null ? parent.FullName : null;
            if (!string.IsNullOrEmpty(parentDir) && File.Exists(Path.Combine(parentDir, "app.py")))
                return Path.GetFullPath(parentDir);

            return null;
        }

        private static string LocatePython()
        {
            string appDir = LocateAppDirectory();
            if (!string.IsNullOrEmpty(appDir))
            {
                string venvPy = Path.Combine(appDir, "venv", "Scripts", "python.exe");
                if (File.Exists(venvPy)) return venvPy;
                venvPy = Path.Combine(appDir, ".venv", "Scripts", "python.exe");
                if (File.Exists(venvPy)) return venvPy;
            }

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

            return "python";
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            // Do NOT let the user close the application while the server is still running!
            // Ask them to stop it first using the 'Stop Server' button.
            if (IsServerRunning())
            {
                MessageBox.Show(
                    "The ML-Based NIDS server is currently running.\n\nPlease stop the local server using the 'Stop Server' button before closing the application.",
                    "Server Running",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning
                );
                e.Cancel = true;
                return;
            }
        }
    }

    // =================================================================
    // CUSTOM 100% BLACK SCROLLBAR FOR MODERN DARK DATAGRIDVIEWS
    // =================================================================
    public class DarkScrollBar : Control
    {
        private int _minimum = 0;
        private int _maximum = 100;
        private int _value = 0;
        private int _largeChange = 10;
        private int _smallChange = 1;

        private bool _isDragging = false;
        private int _dragStartY = 0;
        private int _dragStartValue = 0;
        private bool _isHovered = false;

        private DataGridView _dgv;
        public int HeaderHeight { get; set; }

        public event EventHandler ValueChanged;

        public DarkScrollBar()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.UserPaint |
                     ControlStyles.ResizeRedraw, true);

            Width = 10;
            BackColor = Color.FromArgb(11, 17, 32); // Deep dark / black
            HeaderHeight = 24;
            Cursor = Cursors.Default;
        }

        public int Minimum
        {
            get { return _minimum; }
            set { _minimum = value; Invalidate(); }
        }

        public int Maximum
        {
            get { return _maximum; }
            set { _maximum = value; Invalidate(); }
        }

        public int Value
        {
            get { return _value; }
            set
            {
                int clamped = Math.Max(_minimum, Math.Min(_maximum, value));
                if (_value != clamped)
                {
                    _value = clamped;
                    Invalidate();
                    if (ValueChanged != null) ValueChanged(this, EventArgs.Empty);
                }
            }
        }

        public int LargeChange
        {
            get { return _largeChange; }
            set { _largeChange = Math.Max(1, value); Invalidate(); }
        }

        public int SmallChange
        {
            get { return _smallChange; }
            set { _smallChange = Math.Max(1, value); Invalidate(); }
        }

        private int GetBottomPadding()
        {
            if (_dgv != null)
            {
                foreach (Control c in _dgv.Controls)
                {
                    if (c is HScrollBar && c.Visible)
                    {
                        return c.Height;
                    }
                }
            }
            return 0;
        }

        private Rectangle GetThumbRectangle()
        {
            int trackY = HeaderHeight;
            int trackHeight = Height - trackY - GetBottomPadding();
            int range = _maximum - _minimum;
            if (range <= 0 || trackHeight <= 0) return Rectangle.Empty;

            int thumbHeight = Math.Max(24, (int)((float)_largeChange / (_maximum + _largeChange) * trackHeight));
            if (thumbHeight >= trackHeight) return Rectangle.Empty;

            int availableTrack = trackHeight - thumbHeight;
            int thumbY = trackY + (int)((float)(_value - _minimum) / range * availableTrack);

            return new Rectangle(2, thumbY, Width - 4, thumbHeight);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            // 1. Header Cap at the top (matching DataGridView column header)
            if (HeaderHeight > 0)
            {
                using (SolidBrush hBrush = new SolidBrush(Color.FromArgb(19, 23, 31)))
                using (Pen bPen = new Pen(Color.FromArgb(38, 45, 58), 1))
                {
                    g.FillRectangle(hBrush, 0, 0, Width, HeaderHeight);
                    g.DrawLine(bPen, 0, HeaderHeight - 1, Width, HeaderHeight - 1);
                }
            }

            // 2. Black Track below header
            int trackY = HeaderHeight;
            int trackHeight = Height - trackY - GetBottomPadding();
            if (trackHeight > 0)
            {
                using (SolidBrush trackBrush = new SolidBrush(Color.FromArgb(9, 14, 26))) // Deep black track
                {
                    g.FillRectangle(trackBrush, 0, trackY, Width, trackHeight);
                }
            }

            // 3. Modern Dark Thumb
            Rectangle thumb = GetThumbRectangle();
            if (thumb.Width > 0 && thumb.Height > 0)
            {
                Color thumbColor;
                if (_isDragging) thumbColor = Color.FromArgb(100, 116, 139); // Slate-500
                else if (_isHovered) thumbColor = Color.FromArgb(71, 85, 105); // Slate-600
                else thumbColor = Color.FromArgb(38, 48, 66); // Dark slate thumb

                using (SolidBrush b = new SolidBrush(thumbColor))
                using (GraphicsPath path = GetRoundedPath(thumb, 3))
                {
                    g.FillPath(b, path);
                }
            }
        }

        private static GraphicsPath GetRoundedPath(Rectangle r, int radius)
        {
            GraphicsPath path = new GraphicsPath();
            int d = radius * 2;
            path.AddArc(r.X, r.Y, d, d, 180, 90);
            path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button == MouseButtons.Left)
            {
                if (e.Y < HeaderHeight) return;

                Rectangle thumb = GetThumbRectangle();
                if (thumb.Contains(e.Location))
                {
                    _isDragging = true;
                    _dragStartY = e.Y;
                    _dragStartValue = _value;
                }
                else
                {
                    if (e.Y < thumb.Top) Value -= _largeChange;
                    else if (e.Y > thumb.Bottom) Value += _largeChange;
                }
            }
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (_isDragging)
            {
                int trackY = HeaderHeight;
                int trackHeight = Height - trackY - GetBottomPadding();
                Rectangle thumb = GetThumbRectangle();
                int availableTrack = trackHeight - thumb.Height;
                if (availableTrack > 0)
                {
                    int deltaY = e.Y - _dragStartY;
                    int deltaVal = (int)((float)deltaY / availableTrack * (_maximum - _minimum));
                    Value = _dragStartValue + deltaVal;
                }
            }
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            _isDragging = false;
            Invalidate();
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            base.OnMouseEnter(e);
            _isHovered = true;
            Invalidate();
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            _isHovered = false;
            Invalidate();
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            base.OnMouseWheel(e);
            int step = e.Delta > 0 ? -3 : 3;
            Value = Math.Max(_minimum, Math.Min(_maximum, _value + step));
        }

        public static DarkScrollBar BindTo(DataGridView dgv)
        {
            dgv.ScrollBars = ScrollBars.Horizontal;

            DarkScrollBar sb = new DarkScrollBar
            {
                Dock = DockStyle.Right,
                Width = 10,
                HeaderHeight = dgv.ColumnHeadersHeight,
                BackColor = Color.FromArgb(15, 23, 42)
            };
            sb._dgv = dgv;

            sb.ValueChanged += (s, e) =>
            {
                if (dgv.RowCount > 0 && sb.Value >= 0 && sb.Value < dgv.RowCount)
                {
                    if (dgv.FirstDisplayedScrollingRowIndex != sb.Value)
                    {
                        try { dgv.FirstDisplayedScrollingRowIndex = sb.Value; } catch { }
                    }
                }
            };

            dgv.MouseWheel += (s, e) =>
            {
                if (!sb.Visible || sb.Maximum <= 0) return;
                int step = e.Delta > 0 ? -3 : 3;
                sb.Value = Math.Max(0, Math.Min(sb.Maximum, sb.Value + step));
            };

            dgv.RowsAdded += (s, e) => sb.SyncWithGrid();
            dgv.RowsRemoved += (s, e) => sb.SyncWithGrid();
            dgv.Resize += (s, e) => sb.SyncWithGrid();

            dgv.SelectionChanged += (s, e) =>
            {
                if (dgv.FirstDisplayedScrollingRowIndex >= 0 && sb.Value != dgv.FirstDisplayedScrollingRowIndex)
                {
                    sb.Value = dgv.FirstDisplayedScrollingRowIndex;
                }
            };

            return sb;
        }

        public void SyncWithGrid()
        {
            if (_dgv == null) return;

            int totalRows = _dgv.RowCount;
            int visibleRows = _dgv.DisplayedRowCount(false);
            if (visibleRows <= 0)
            {
                int availableHeight = _dgv.ClientSize.Height - _dgv.ColumnHeadersHeight;
                int rowH = _dgv.RowTemplate.Height > 0 ? _dgv.RowTemplate.Height : 22;
                visibleRows = availableHeight / rowH;
            }

            HeaderHeight = _dgv.ColumnHeadersHeight;

            if (totalRows <= visibleRows || visibleRows <= 0)
            {
                Visible = false;
                return;
            }

            Visible = true;
            Minimum = 0;
            Maximum = Math.Max(0, totalRows - visibleRows);
            LargeChange = Math.Max(1, visibleRows);
            if (_dgv.FirstDisplayedScrollingRowIndex >= 0)
            {
                Value = Math.Min(Maximum, _dgv.FirstDisplayedScrollingRowIndex);
            }
            Invalidate();
        }
    }
}
