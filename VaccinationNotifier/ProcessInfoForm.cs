using System;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Text;
using System.Windows.Forms;
using VaccinationCommon;

namespace VaccinationNotifier
{
    /// <summary>
    /// Analyst investigation dialog displaying process details, full process tree,
    /// loaded modules, VirtualQueryEx injection/RWX memory anomalies, active TCP connections,
    /// VirusTotal lookup, and one-click Suspend+Dump / Terminate actions.
    /// </summary>
    internal sealed class ProcessInfoForm : Form
    {
        private readonly ProcessForensicInfo _info;
        private readonly Action<int> _onSuspendAndDump;
        private readonly Action<int> _onTerminate;

        public ProcessInfoForm(
            ProcessForensicInfo info,
            Action<int> onSuspendAndDump,
            Action<int> onTerminate)
        {
            _info = info ?? new ProcessForensicInfo();
            _onSuspendAndDump = onSuspendAndDump;
            _onTerminate = onTerminate;

            Text = $"VaccinationService Process Investigation — {_info.ProcessName ?? "Unknown"} (PID {_info.Pid})";
            Size = new Size(920, 680);
            MinimumSize = new Size(740, 520);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9f);

            BuildUi();
        }

        private void BuildUi()
        {
            var mainLayout = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 1,
                RowCount = 3,
                Padding = new Padding(10)
            };
            mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            mainLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            // 1. Risk indicators banner
            bool highRisk = _info.RiskIndicators.Any(r => r.StartsWith("[HIGH]", StringComparison.OrdinalIgnoreCase));
            var riskPanel = new Panel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                Padding = new Padding(10, 8, 10, 8),
                BackColor = highRisk ? Color.FromArgb(253, 232, 232) : Color.FromArgb(236, 245, 255)
            };
            var riskLabel = new Label
            {
                AutoSize = true,
                MaximumSize = new Size(860, 0),
                ForeColor = highRisk ? Color.FromArgb(140, 20, 20) : Color.FromArgb(20, 60, 110),
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                Text = "Analyst Indicators:\n" + string.Join("\n", _info.RiskIndicators.Select(r => "  • " + r))
            };
            riskPanel.Controls.Add(riskLabel);
            mainLayout.Controls.Add(riskPanel, 0, 0);

            // 2. Tabbed details
            var tabs = new TabControl { Dock = DockStyle.Fill, Margin = new Padding(0, 8, 0, 8) };

            tabs.TabPages.Add(BuildSummaryTab());
            tabs.TabPages.Add(BuildProcessTreeTab());
            tabs.TabPages.Add(BuildMemoryAnomaliesTab());
            tabs.TabPages.Add(BuildModulesTab());
            tabs.TabPages.Add(BuildNetworkTab());

            mainLayout.Controls.Add(tabs, 0, 1);

            // 3. Action bar
            var btnPanel = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                FlowDirection = FlowDirection.RightToLeft,
                AutoSize = true
            };

            var btnClose = new Button { Text = "Close", Width = 90, Height = 30 };
            btnClose.Click += (s, e) => Close();

            var btnCopy = new Button { Text = "Copy Report", Width = 110, Height = 30 };
            btnCopy.Click += (s, e) =>
            {
                try
                {
                    Clipboard.SetText(BuildTextReport());
                    MessageBox.Show("Forensic report copied to clipboard.", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                catch { }
            };

            var btnVt = new Button
            {
                Text = "Open VirusTotal",
                Width = 130,
                Height = 30,
                Enabled = !string.IsNullOrWhiteSpace(_info.Sha256)
            };
            btnVt.Click += (s, e) => OpenVirusTotal(_info.Sha256);

            var btnTerminate = new Button
            {
                Text = "Terminate Process",
                Width = 135,
                Height = 30,
                ForeColor = Color.DarkRed,
                Enabled = _info.Pid > 4 && _info.IsStillRunning
            };
            btnTerminate.Click += (s, e) =>
            {
                var confirm = MessageBox.Show(
                    $"Terminate '{_info.ProcessName}' (PID {_info.Pid})?",
                    "Confirm Termination",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning);
                if (confirm == DialogResult.Yes)
                {
                    _onTerminate?.Invoke(_info.Pid);
                }
            };

            var btnSuspend = new Button
            {
                Text = "Suspend && Dump Memory",
                Width = 175,
                Height = 30,
                Enabled = _info.Pid > 4 && _info.IsStillRunning
            };
            btnSuspend.Click += (s, e) => _onSuspendAndDump?.Invoke(_info.Pid);

            btnPanel.Controls.Add(btnClose);
            btnPanel.Controls.Add(btnCopy);
            btnPanel.Controls.Add(btnVt);
            btnPanel.Controls.Add(btnTerminate);
            btnPanel.Controls.Add(btnSuspend);

            mainLayout.Controls.Add(btnPanel, 0, 2);
            Controls.Add(mainLayout);
        }

        private TabPage BuildSummaryTab()
        {
            var tab = new TabPage("Overview");
            var box = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Both,
                Font = new Font("Consolas", 9.5f),
                BackColor = Color.White,
                Text = BuildOverviewText()
            };
            tab.Controls.Add(box);
            return tab;
        }

        private TabPage BuildProcessTreeTab()
        {
            var tab = new TabPage($"Process Tree ({_info.ProcessTree.Count})");
            var sb = new StringBuilder();
            if (_info.ProcessTree.Count == 0)
            {
                sb.AppendLine("(Process tree unavailable — process may have already exited.)");
            }
            else
            {
                foreach (var node in _info.ProcessTree)
                {
                    string indent = new string(' ', node.Depth * 4);
                    string marker = node.IsTarget ? " >>> TARGET <<<" : "";
                    string branch = node.Depth == 0 ? "" : "└── ";
                    sb.AppendLine($"{indent}{branch}{node.ProcessName} (PID {node.Pid}){marker}");
                    if (!string.IsNullOrWhiteSpace(node.ImagePath))
                    {
                        sb.AppendLine($"{indent}      Path: {node.ImagePath}");
                    }
                }
            }

            tab.Controls.Add(new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Both,
                Font = new Font("Consolas", 9.5f),
                BackColor = Color.White,
                Text = sb.ToString()
            });
            return tab;
        }

        private TabPage BuildMemoryAnomaliesTab()
        {
            var tab = new TabPage($"Memory / Injection Scan ({_info.MemoryAnomalies.Count})");
            var list = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true
            };
            list.Columns.Add("Base Address", 130);
            list.Columns.Add("Size (Bytes)", 100);
            list.Columns.Add("Type", 105);
            list.Columns.Add("Protection", 200);
            list.Columns.Add("Analyst Note", 340);

            foreach (var m in _info.MemoryAnomalies)
            {
                var item = new ListViewItem(m.BaseAddressHex ?? "");
                item.SubItems.Add(m.RegionSize.ToString("N0"));
                item.SubItems.Add(m.MemoryType ?? "");
                item.SubItems.Add(m.Protection ?? "");
                item.SubItems.Add(m.Reason ?? "");
                if ((m.Protection ?? "").Contains("RWX"))
                {
                    item.BackColor = Color.FromArgb(255, 235, 235);
                }
                list.Items.Add(item);
            }

            tab.Controls.Add(list);
            return tab;
        }

        private TabPage BuildModulesTab()
        {
            var tab = new TabPage($"Loaded Modules ({_info.Modules.Count})");
            var list = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true
            };
            list.Columns.Add("Module", 150);
            list.Columns.Add("Base", 120);
            list.Columns.Add("Non-Windows", 95);
            list.Columns.Add("Signer", 220);
            list.Columns.Add("File Path", 300);

            // Show non-Windows / unsigned modules first for quick analyst triage
            var ordered = _info.Modules
                .OrderByDescending(m => m.IsOutsideWindowsDir && string.IsNullOrEmpty(m.Signer))
                .ThenByDescending(m => m.IsOutsideWindowsDir)
                .ThenBy(m => m.ModuleName, StringComparer.OrdinalIgnoreCase);

            foreach (var m in ordered)
            {
                var item = new ListViewItem(m.ModuleName ?? "");
                item.SubItems.Add(m.BaseAddressHex ?? "");
                item.SubItems.Add(m.IsOutsideWindowsDir ? "YES" : "No");
                item.SubItems.Add(m.Signer ?? (m.IsOutsideWindowsDir ? "(Unsigned)" : "(Windows Dir)"));
                item.SubItems.Add(m.FilePath ?? "");
                if (m.IsOutsideWindowsDir && string.IsNullOrEmpty(m.Signer))
                {
                    item.BackColor = Color.FromArgb(255, 245, 225);
                }
                list.Items.Add(item);
            }

            tab.Controls.Add(list);
            return tab;
        }

        private TabPage BuildNetworkTab()
        {
            var tab = new TabPage($"TCP Connections ({_info.NetworkConnections.Count})");
            var list = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true
            };
            list.Columns.Add("Local Endpoint", 220);
            list.Columns.Add("Remote Endpoint", 220);
            list.Columns.Add("State", 160);

            foreach (var c in _info.NetworkConnections)
            {
                var item = new ListViewItem(c.LocalEndpoint ?? "");
                item.SubItems.Add(c.RemoteEndpoint ?? "");
                item.SubItems.Add(c.State ?? "");
                list.Items.Add(item);
            }

            tab.Controls.Add(list);
            return tab;
        }

        private string BuildOverviewText()
        {
            var sb = new StringBuilder();
            sb.AppendLine($"Process Name:        {_info.ProcessName ?? "(unknown)"}");
            sb.AppendLine($"PID / Parent PID:    {_info.Pid} / {_info.ParentPid}");
            sb.AppendLine($"Still Running:       {_info.IsStillRunning}");
            sb.AppendLine($"Session ID:          {_info.SessionId}");
            sb.AppendLine($"Start Time (UTC):    {_info.StartTimeUtc ?? "(unavailable)"}");
            sb.AppendLine($"User / Owner:        {_info.UserName ?? "(unavailable)"}");
            sb.AppendLine($"Integrity Level:     {_info.IntegrityLevel ?? "(unavailable)"}");
            sb.AppendLine($"Image Path:          {_info.ImagePath ?? "(unavailable)"}");
            sb.AppendLine($"Command Line:        {_info.CommandLine ?? "(unavailable)"}");
            sb.AppendLine();
            sb.AppendLine("--- File & Signature Intelligence ---");
            sb.AppendLine($"SHA-256:             {_info.Sha256 ?? "(unavailable)"}");
            sb.AppendLine($"VirusTotal URL:      {(string.IsNullOrWhiteSpace(_info.Sha256) ? "(n/a)" : "https://www.virustotal.com/gui/file/" + _info.Sha256)}");
            sb.AppendLine($"File Size:           {_info.FileSizeBytes:N0} bytes");
            sb.AppendLine($"Authenticode Status: {_info.AuthenticodeStatus ?? "(unavailable)"}");
            sb.AppendLine($"Signer Subject:      {_info.SignerSubject ?? "(none)"}");
            sb.AppendLine($"Company Name:        {_info.CompanyName ?? ""}");
            sb.AppendLine($"File Description:    {_info.FileDescription ?? ""}");
            sb.AppendLine($"File Version:        {_info.FileVersion ?? ""}");
            if (!string.IsNullOrWhiteSpace(_info.ErrorMessage))
            {
                sb.AppendLine();
                sb.AppendLine($"Notes:               {_info.ErrorMessage}");
            }
            return sb.ToString();
        }

        private string BuildTextReport()
        {
            var sb = new StringBuilder();
            sb.AppendLine("=== VaccinationService Forensic Investigation Report ===");
            sb.AppendLine("Risk Indicators:");
            foreach (var r in _info.RiskIndicators) sb.AppendLine("  * " + r);
            sb.AppendLine();
            sb.AppendLine(BuildOverviewText());
            sb.AppendLine("--- Process Tree ---");
            foreach (var n in _info.ProcessTree)
            {
                sb.AppendLine($"{new string(' ', n.Depth * 2)}{n.ProcessName} (PID {n.Pid}) {(n.IsTarget ? "[TARGET]" : "")} {n.ImagePath}");
            }
            sb.AppendLine();
            sb.AppendLine($"--- Memory Anomalies ({_info.MemoryAnomalies.Count}) ---");
            foreach (var m in _info.MemoryAnomalies)
            {
                sb.AppendLine($"  {m.BaseAddressHex} ({m.RegionSize} B) {m.MemoryType} {m.Protection} - {m.Reason}");
            }
            return sb.ToString();
        }

        public static void OpenVirusTotal(string sha256)
        {
            if (string.IsNullOrWhiteSpace(sha256)) return;
            try
            {
                string url = "https://www.virustotal.com/gui/file/" + Uri.EscapeDataString(sha256.Trim());
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            catch { }
        }
    }
}
