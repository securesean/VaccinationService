using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;
using VaccinationCommon;

namespace VaccinationNotifier
{
    /// <summary>
    /// Analyst investigation dialog displaying process details, PE header & PDB intelligence,
    /// pe-sieve-style hook scan results, full process tree, VirtualQueryEx injection/RWX memory
    /// anomalies with starting hex dumps, loaded modules, searchable ASCII/Unicode PE strings,
    /// active TCP connections, VirusTotal lookup, and one-click Suspend+Dump / Terminate actions.
    /// </summary>
    public sealed class ProcessInfoForm : Form
    {
        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        private readonly ProcessForensicInfo _info;
        private readonly Action<int> _onSuspendAndDump;
        private readonly Action<int> _onTerminate;
        private readonly Icon _windowIcon;

        // Strings tab state
        private TabPage _stringsTab;
        private ListView _stringsListView;
        private TextBox _stringsSearchBox;
        private ComboBox _stringsEncodingCombo;
        private ComboBox _stringsMinLenCombo;
        private CheckBox _stringsCaseCheck;
        private Label _stringsStatusLabel;
        private List<PeStringEntry> _allStrings = new List<PeStringEntry>();
        private List<PeStringEntry> _filteredStrings = new List<PeStringEntry>();
        private bool _stringsLoaded;

        public ProcessInfoForm(
            ProcessForensicInfo info,
            Action<int> onSuspendAndDump,
            Action<int> onTerminate)
        {
            _info = info ?? new ProcessForensicInfo();
            NormalizeCollections(_info);
            _onSuspendAndDump = onSuspendAndDump;
            _onTerminate = onTerminate;

            bool highRisk = _info.RiskIndicators.Any(r => r.StartsWith("[HIGH]", StringComparison.OrdinalIgnoreCase));
            _windowIcon = CreateInvestigationIcon(highRisk);

            Text = _info.Pid > 0
                ? $"VaccinationService Process Investigation — {_info.ProcessName ?? "Unknown"} (PID {_info.Pid})"
                : $"VaccinationService PE File Investigation — {_info.ProcessName ?? "Unknown"}";
            Icon = _windowIcon;
            ShowIcon = true;
            Size = new Size(1040, 740);
            MinimumSize = new Size(800, 560);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9f);

            BuildUi(highRisk);
            Load += (s, e) => LoadStringsAsync();
        }

        private static void NormalizeCollections(ProcessForensicInfo info)
        {
            if (info.RiskIndicators == null) info.RiskIndicators = new List<string>();
            if (info.ProcessTree == null) info.ProcessTree = new List<ProcessTreeNode>();
            if (info.Modules == null) info.Modules = new List<LoadedModuleInfo>();
            if (info.MemoryAnomalies == null) info.MemoryAnomalies = new List<MemoryAnomalyInfo>();
            if (info.NetworkConnections == null) info.NetworkConnections = new List<TcpConnectionInfo>();
            if (info.PeSections == null) info.PeSections = new List<PeSectionInfo>();
            if (info.PeHeaderAnomalies == null) info.PeHeaderAnomalies = new List<string>();
            if (info.DetectedHooks == null) info.DetectedHooks = new List<HookFindingInfo>();
            if (info.FallbackStrings == null) info.FallbackStrings = new List<PeStringEntry>();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _windowIcon?.Dispose();
            }
            base.Dispose(disposing);
        }

        /// <summary>
        /// Generates a crisp 32x32 shield + magnifying glass icon for the Process Investigation window.
        /// </summary>
        public static Icon CreateInvestigationIcon(bool highRisk)
        {
            Color fillColor = highRisk ? Color.FromArgb(196, 36, 52) : Color.FromArgb(22, 114, 168);
            Color darkAccent = highRisk ? Color.FromArgb(135, 18, 30) : Color.FromArgb(12, 72, 112);

            using (var bmp = new Bitmap(32, 32))
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);

                Point[] shield =
                {
                    new Point(16, 1),
                    new Point(29, 6),
                    new Point(27, 20),
                    new Point(16, 30),
                    new Point(5, 20),
                    new Point(3, 6)
                };

                using (var brush = new LinearGradientBrush(new Rectangle(0, 0, 32, 32), fillColor, darkAccent, LinearGradientMode.Vertical))
                using (var borderPen = new Pen(Color.White, 1.8f))
                {
                    g.FillPolygon(brush, shield);
                    g.DrawPolygon(borderPen, shield);
                }

                // Crisp white magnifying glass inside shield
                using (var lensPen = new Pen(Color.White, 2.4f))
                using (var handlePen = new Pen(Color.White, 2.8f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                using (var lensFill = new SolidBrush(Color.FromArgb(55, 255, 255, 255)))
                {
                    g.FillEllipse(lensFill, 9, 8, 11, 11);
                    g.DrawEllipse(lensPen, 9, 8, 11, 11);
                    g.DrawLine(handlePen, 18.5f, 17.5f, 23.5f, 22.5f);
                }

                IntPtr hIcon = bmp.GetHicon();
                try
                {
                    using (var temp = Icon.FromHandle(hIcon))
                    {
                        return (Icon)temp.Clone();
                    }
                }
                finally
                {
                    if (hIcon != IntPtr.Zero) DestroyIcon(hIcon);
                }
            }
        }

        private void BuildUi(bool highRisk)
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

            // 1. Risk indicators banner (scrollable if many indicators are triggered)
            var riskPanel = new Panel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoScroll = true,
                MaximumSize = new Size(0, 155),
                Padding = new Padding(10, 8, 10, 8),
                BackColor = highRisk ? Color.FromArgb(253, 232, 232) : Color.FromArgb(236, 245, 255)
            };
            var riskLabel = new Label
            {
                AutoSize = true,
                MaximumSize = new Size(980, 0),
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
            tabs.TabPages.Add(BuildStringsTab());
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
                WordWrap = false,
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

            var split = new SplitContainer
            {
                Dock = DockStyle.Fill,
                Orientation = Orientation.Horizontal,
                SplitterWidth = 5
            };

            var list = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                MultiSelect = false,
                HideSelection = false,
                GridLines = true
            };
            list.Columns.Add("Base Address", 125);
            list.Columns.Add("Size (Bytes)", 95);
            list.Columns.Add("Type", 95);
            list.Columns.Add("Protection", 175);
            list.Columns.Add("Starting Bytes (Hex / ASCII)", 295);
            list.Columns.Add("Analyst Note", 300);

            foreach (var m in _info.MemoryAnomalies)
            {
                var item = new ListViewItem(m.BaseAddressHex ?? "") { Tag = m };
                item.SubItems.Add(m.RegionSize.ToString("N0"));
                item.SubItems.Add(m.MemoryType ?? "");
                item.SubItems.Add(m.Protection ?? "");
                item.SubItems.Add(PeForensicAnalyzer.FormatSingleLineHexPreview(m.StartingBytesHex, 12));
                item.SubItems.Add(m.Reason ?? "");

                bool hasPeHint = !string.IsNullOrEmpty(m.DetectedContentHint) &&
                                 (m.DetectedContentHint.IndexOf("PE Image", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                  m.DetectedContentHint.IndexOf("MZ Header", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                  m.DetectedContentHint.IndexOf("Stomped PE", StringComparison.OrdinalIgnoreCase) >= 0);

                if (hasPeHint)
                {
                    item.BackColor = Color.FromArgb(255, 212, 212);
                }
                else if ((m.Protection ?? "").Contains("RWX"))
                {
                    item.BackColor = Color.FromArgb(255, 235, 235);
                }
                list.Items.Add(item);
            }

            // Bottom pane: Starting Hex Dump viewer for the selected suspicious section
            var hexContainer = new Panel { Dock = DockStyle.Fill };

            var hexHeaderPanel = new Panel
            {
                Dock = DockStyle.Top,
                Height = 30,
                BackColor = Color.FromArgb(240, 243, 248),
                Padding = new Padding(6, 3, 6, 3)
            };

            var hexHeaderLabel = new Label
            {
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                AutoEllipsis = true,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                ForeColor = Color.FromArgb(30, 50, 80),
                Text = _info.MemoryAnomalies.Count > 0
                    ? "Starting Hex Dump — select a memory region above to inspect"
                    : "Starting Hex Dump — no suspicious RWX / unbacked executable sections detected"
            };

            var btnCopyHex = new Button
            {
                Text = "Copy Hex Dump",
                Dock = DockStyle.Right,
                Width = 110,
                Height = 22,
                Enabled = false
            };

            hexHeaderPanel.Controls.Add(hexHeaderLabel);
            hexHeaderPanel.Controls.Add(btnCopyHex);

            var hexBox = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                WordWrap = false,
                ScrollBars = ScrollBars.Both,
                Font = new Font("Consolas", 9f),
                BackColor = Color.FromArgb(250, 251, 253),
                Text = _info.MemoryAnomalies.Count > 0
                    ? ""
                    : "(No suspicious executable memory sections were reported for this process.)"
            };

            btnCopyHex.Click += (s, e) =>
            {
                try
                {
                    if (!string.IsNullOrEmpty(hexBox.Text))
                        Clipboard.SetText(hexBox.Text);
                }
                catch { }
            };

            list.SelectedIndexChanged += (s, e) =>
            {
                if (list.SelectedItems.Count == 0 || !(list.SelectedItems[0].Tag is MemoryAnomalyInfo selected))
                {
                    btnCopyHex.Enabled = false;
                    return;
                }

                string hintPart = string.IsNullOrWhiteSpace(selected.DetectedContentHint)
                    ? ""
                    : $"  |  Detected: {selected.DetectedContentHint}";
                hexHeaderLabel.Text =
                    $"Starting Hex Dump (up to 256 bytes) — {selected.BaseAddressHex} ({selected.RegionSize:N0} B, {selected.MemoryType}, {selected.Protection}){hintPart}";
                hexBox.Text = PeForensicAnalyzer.FormatHexDumpFromHexString(selected.StartingBytesHex, selected.BaseAddressHex);
                btnCopyHex.Enabled = !string.IsNullOrEmpty(hexBox.Text);
            };

            hexContainer.Controls.Add(hexBox);
            hexContainer.Controls.Add(hexHeaderPanel);

            split.Panel1.Controls.Add(list);
            split.Panel2.Controls.Add(hexContainer);

            // Set comfortable initial split ratio once sized
            tab.Resize += (s, e) =>
            {
                if (split.Height > 220 && split.SplitterDistance < 100)
                {
                    split.SplitterDistance = (int)(split.Height * 0.52);
                }
            };
            Shown += (s, e) =>
            {
                try
                {
                    if (split.Height > 220)
                        split.SplitterDistance = (int)(split.Height * 0.52);
                }
                catch { }
            };

            if (list.Items.Count > 0)
            {
                list.Items[0].Selected = true;
            }

            tab.Controls.Add(split);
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
            list.Columns.Add("Signer", 240);
            list.Columns.Add("File Path", 360);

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

        private TabPage BuildStringsTab()
        {
            _stringsTab = new TabPage("Strings");

            var filterPanel = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                WrapContents = true,
                Padding = new Padding(6, 6, 6, 4),
                BackColor = Color.FromArgb(245, 247, 250)
            };

            filterPanel.Controls.Add(new Label
            {
                Text = "Search:",
                AutoSize = true,
                Margin = new Padding(2, 6, 4, 2)
            });

            _stringsSearchBox = new TextBox
            {
                Width = 260,
                Margin = new Padding(0, 3, 10, 2)
            };
            _stringsSearchBox.TextChanged += (s, e) => ApplyStringsFilter();
            filterPanel.Controls.Add(_stringsSearchBox);

            filterPanel.Controls.Add(new Label
            {
                Text = "Encoding:",
                AutoSize = true,
                Margin = new Padding(2, 6, 4, 2)
            });

            _stringsEncodingCombo = new ComboBox
            {
                DropDownStyle = ComboBoxStyle.DropDownList,
                Width = 155,
                Margin = new Padding(0, 3, 10, 2)
            };
            _stringsEncodingCombo.Items.AddRange(new object[]
            {
                "All (ASCII + Unicode)",
                "ASCII only",
                "Unicode only"
            });
            _stringsEncodingCombo.SelectedIndex = 0;
            _stringsEncodingCombo.SelectedIndexChanged += (s, e) => ApplyStringsFilter();
            filterPanel.Controls.Add(_stringsEncodingCombo);

            filterPanel.Controls.Add(new Label
            {
                Text = "Min Len:",
                AutoSize = true,
                Margin = new Padding(2, 6, 4, 2)
            });

            _stringsMinLenCombo = new ComboBox
            {
                DropDownStyle = ComboBoxStyle.DropDownList,
                Width = 56,
                Margin = new Padding(0, 3, 10, 2)
            };
            _stringsMinLenCombo.Items.AddRange(new object[] { "4", "6", "8", "12", "16" });
            _stringsMinLenCombo.SelectedIndex = 0;
            _stringsMinLenCombo.SelectedIndexChanged += (s, e) => ApplyStringsFilter();
            filterPanel.Controls.Add(_stringsMinLenCombo);

            _stringsCaseCheck = new CheckBox
            {
                Text = "Case Sensitive",
                AutoSize = true,
                Margin = new Padding(0, 5, 10, 2)
            };
            _stringsCaseCheck.CheckedChanged += (s, e) => ApplyStringsFilter();
            filterPanel.Controls.Add(_stringsCaseCheck);

            var btnCopyFiltered = new Button
            {
                Text = "Copy Filtered",
                Width = 100,
                Height = 24,
                Margin = new Padding(0, 2, 4, 2)
            };
            btnCopyFiltered.Click += (s, e) => CopyFilteredStringsToClipboard();
            filterPanel.Controls.Add(btnCopyFiltered);

            _stringsStatusLabel = new Label
            {
                Dock = DockStyle.Top,
                Height = 22,
                Padding = new Padding(8, 3, 8, 2),
                BackColor = Color.FromArgb(240, 243, 248),
                ForeColor = Color.FromArgb(50, 65, 85),
                Font = new Font("Segoe UI", 8.5f),
                Text = "Extracting ASCII and Unicode strings from PE file..."
            };

            _stringsListView = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                VirtualMode = true,
                Font = new Font("Consolas", 9f)
            };
            _stringsListView.Columns.Add("Offset", 95);
            _stringsListView.Columns.Add("Encoding", 78);
            _stringsListView.Columns.Add("Length", 58);
            _stringsListView.Columns.Add("String", 720);

            _stringsListView.RetrieveVirtualItem += (s, e) =>
            {
                if (e.ItemIndex < 0 || e.ItemIndex >= _filteredStrings.Count)
                {
                    e.Item = new ListViewItem("");
                    return;
                }
                var entry = _filteredStrings[e.ItemIndex];
                var item = new ListViewItem("0x" + entry.FileOffset.ToString("X8"));
                item.SubItems.Add(entry.IsUnicode ? "Unicode" : "ASCII");
                item.SubItems.Add((entry.Value?.Length ?? 0).ToString());
                item.SubItems.Add(entry.Value ?? "");
                e.Item = item;
            };

            // Context menu and Ctrl+C support for copying strings
            var ctxMenu = new ContextMenuStrip();
            ctxMenu.Items.Add("Copy Selected String(s)", null, (s, e) => CopySelectedStringsToClipboard());
            ctxMenu.Items.Add("Copy All Filtered Strings", null, (s, e) => CopyFilteredStringsToClipboard());
            _stringsListView.ContextMenuStrip = ctxMenu;
            _stringsListView.KeyDown += (s, e) =>
            {
                if (e.Control && e.KeyCode == Keys.C)
                {
                    CopySelectedStringsToClipboard();
                    e.SuppressKeyPress = true;
                }
            };

            // Dock order: Fill first, then Top controls in reverse display order
            _stringsTab.Controls.Add(_stringsListView);
            _stringsTab.Controls.Add(_stringsStatusLabel);
            _stringsTab.Controls.Add(filterPanel);

            return _stringsTab;
        }

        private void LoadStringsAsync()
        {
            string imagePath = _info.ImagePath;
            var fallback = _info.FallbackStrings ?? new List<PeStringEntry>();

            Task.Run(() =>
            {
                List<PeStringEntry> extracted = null;
                bool usedFallback = false;

                if (!string.IsNullOrWhiteSpace(imagePath))
                {
                    extracted = PeForensicAnalyzer.ExtractStringsFromFile(imagePath, minLength: 4, maxStrings: 100000);
                }

                if (extracted == null || extracted.Count == 0)
                {
                    extracted = fallback;
                    usedFallback = fallback.Count > 0;
                }

                try
                {
                    if (!IsDisposed && IsHandleCreated)
                    {
                        BeginInvoke((Action)(() =>
                        {
                            if (IsDisposed) return;
                            _allStrings = extracted ?? new List<PeStringEntry>();
                            _stringsLoaded = true;
                            ApplyStringsFilter(usedFallback);
                        }));
                    }
                }
                catch
                {
                    // Form closed before async extraction completed
                }
            });
        }

        private void ApplyStringsFilter(bool usedFallbackSample = false)
        {
            if (!_stringsLoaded || _stringsListView == null)
                return;

            string query = _stringsSearchBox?.Text ?? "";
            bool hasQuery = query.Length > 0;
            StringComparison cmp = (_stringsCaseCheck != null && _stringsCaseCheck.Checked)
                ? StringComparison.Ordinal
                : StringComparison.OrdinalIgnoreCase;

            int encMode = _stringsEncodingCombo?.SelectedIndex ?? 0; // 0=All, 1=ASCII, 2=Unicode
            int minLen = 4;
            if (_stringsMinLenCombo != null && int.TryParse(_stringsMinLenCombo.SelectedItem as string, out int parsedMin))
                minLen = parsedMin;

            var filtered = new List<PeStringEntry>();
            int totalAscii = 0;
            int totalUnicode = 0;

            for (int i = 0; i < _allStrings.Count; i++)
            {
                var entry = _allStrings[i];
                if (entry.IsUnicode) totalUnicode++;
                else totalAscii++;

                if (encMode == 1 && entry.IsUnicode) continue;
                if (encMode == 2 && !entry.IsUnicode) continue;
                if (entry.Value == null || entry.Value.Length < minLen) continue;
                if (hasQuery && entry.Value.IndexOf(query, cmp) < 0) continue;

                filtered.Add(entry);
            }

            _filteredStrings = filtered;
            _stringsListView.VirtualListSize = _filteredStrings.Count;
            _stringsListView.Invalidate();

            if (_stringsTab != null)
            {
                _stringsTab.Text = $"Strings ({_filteredStrings.Count:N0})";
            }

            if (_stringsStatusLabel != null)
            {
                if (_allStrings.Count == 0)
                {
                    _stringsStatusLabel.Text = "No strings extracted (PE file unavailable on disk).";
                }
                else
                {
                    string suffix = usedFallbackSample ? " [service sample]" : "";
                    _stringsStatusLabel.Text =
                        $"Showing {_filteredStrings.Count:N0} of {_allStrings.Count:N0} strings  (ASCII: {totalAscii:N0} | Unicode: {totalUnicode:N0}){suffix}";
                }
            }
        }

        private void CopySelectedStringsToClipboard()
        {
            if (_stringsListView == null || _stringsListView.SelectedIndices.Count == 0)
                return;

            var sb = new StringBuilder();
            foreach (int idx in _stringsListView.SelectedIndices)
            {
                if (idx >= 0 && idx < _filteredStrings.Count)
                {
                    sb.AppendLine(_filteredStrings[idx].Value);
                }
            }
            try
            {
                if (sb.Length > 0) Clipboard.SetText(sb.ToString().TrimEnd('\r', '\n'));
            }
            catch { }
        }

        private void CopyFilteredStringsToClipboard()
        {
            if (_filteredStrings == null || _filteredStrings.Count == 0)
                return;

            int cap = Math.Min(_filteredStrings.Count, 10000);
            var sb = new StringBuilder();
            for (int i = 0; i < cap; i++)
            {
                var s = _filteredStrings[i];
                sb.AppendFormat("0x{0:X8}\t{1}\t{2}{3}",
                    s.FileOffset,
                    s.IsUnicode ? "Unicode" : "ASCII",
                    s.Value,
                    Environment.NewLine);
            }
            if (_filteredStrings.Count > cap)
            {
                sb.AppendLine($"... (truncated to first {cap:N0} of {_filteredStrings.Count:N0} filtered strings)");
            }

            try
            {
                Clipboard.SetText(sb.ToString());
                MessageBox.Show($"Copied {cap:N0} filtered string(s) to clipboard.", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch { }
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

        public string BuildOverviewText()
        {
            var sb = new StringBuilder();
            if (_info.Pid <= 0)
            {
                sb.AppendLine($"Target File:         {_info.ProcessName ?? "(unknown)"}");
                sb.AppendLine($"Full Path:           {_info.ImagePath ?? "(unavailable)"}");
                sb.AppendLine("Scan Mode:           Static PE File Scan (on disk)");
            }
            else
            {
                sb.AppendLine($"Process Name:        {_info.ProcessName ?? "(unknown)"}");
                sb.AppendLine($"PID / Parent PID:    {_info.Pid} / {_info.ParentPid}");
                sb.AppendLine($"Still Running:       {_info.IsStillRunning}");
                sb.AppendLine($"Session ID:          {_info.SessionId}");
                sb.AppendLine($"Start Time (UTC):    {_info.StartTimeUtc ?? "(unavailable)"}");
                sb.AppendLine($"User / Owner:        {_info.UserName ?? "(unavailable)"}");
                sb.AppendLine($"Integrity Level:     {_info.IntegrityLevel ?? "(unavailable)"}");
                sb.AppendLine($"Image Path:          {_info.ImagePath ?? "(unavailable)"}");
                sb.AppendLine($"Command Line:        {_info.CommandLine ?? "(unavailable)"}");
            }
            sb.AppendLine();
            sb.AppendLine("--- File & Signature Intelligence ---");
            sb.AppendLine($"SHA-256:             {_info.Sha256 ?? "(unavailable)"}");
            sb.AppendLine($"VirusTotal URL:      {(string.IsNullOrWhiteSpace(_info.Sha256) ? "(n/a)" : "https://www.virustotal.com/gui/file/" + _info.Sha256)}");
            sb.AppendLine($"File Size:           {_info.FileSizeBytes:N0} bytes");
            sb.AppendLine($"Authenticode Status: {_info.AuthenticodeStatus ?? "(unavailable)"}");
            sb.AppendLine($"Signer Subject:      {_info.SignerSubject ?? "(none)"}");
            sb.AppendLine($"PDB Path:            {(string.IsNullOrWhiteSpace(_info.PdbPath) ? "(none)" : _info.PdbPath)}");
            if (!string.IsNullOrWhiteSpace(_info.PeArchitecture))
                sb.AppendLine($"PE Architecture:     {_info.PeArchitecture}");
            if (!string.IsNullOrWhiteSpace(_info.PeCompileTimestampUtc))
                sb.AppendLine($"PE Compile Time:     {_info.PeCompileTimestampUtc}");
            sb.AppendLine($"Company Name:        {_info.CompanyName ?? ""}");
            sb.AppendLine($"File Description:    {_info.FileDescription ?? ""}");
            sb.AppendLine($"File Version:        {_info.FileVersion ?? ""}");

            if (_info.PeSections.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine($"--- PE Section Table ({_info.PeSections.Count}) ---");
                sb.AppendLine($"{"Name",-10} {"VirtualAddr",-12} {"VirtualSize",12} {"RawSize",12} {"Entropy",8} {"Perms",-6}");
                foreach (var sec in _info.PeSections)
                {
                    sb.AppendLine($"{(sec.Name ?? ""),-10} 0x{sec.VirtualAddress,-10:X8} {sec.VirtualSize,12:N0} {sec.RawSize,12:N0} {sec.Entropy,8:F2} {(sec.Permissions ?? ""),-6}");
                }
            }

            if (_info.HookScanExecuted || _info.DetectedHooks.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine($"--- Hook Detection (pe-sieve style) — {_info.DetectedHooks.Count} finding(s) across {_info.HookScanModuleCount} module(s) ---");
                if (_info.DetectedHooks.Count == 0)
                {
                    sb.AppendLine("No inline function hooks, AMSI/ETW patches, IAT hooks, or PE header stomping detected.");
                }
                else
                {
                    foreach (var h in _info.DetectedHooks)
                    {
                        sb.AppendLine($"  [{h.HookType}] {h.ModuleName}!{h.FunctionName} @ {h.AddressHex}");
                        if (!string.IsNullOrWhiteSpace(h.Details))
                            sb.AppendLine($"      Details:  {h.Details}");
                        if (!string.IsNullOrWhiteSpace(h.OriginalBytesHex) || !string.IsNullOrWhiteSpace(h.PatchedBytesHex))
                            sb.AppendLine($"      Disk:     {h.OriginalBytesHex}   |   Memory: {h.PatchedBytesHex}");
                    }
                }
            }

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
                if (!string.IsNullOrWhiteSpace(m.StartingBytesHex))
                {
                    sb.AppendLine($"    Start Hex: {PeForensicAnalyzer.FormatSingleLineHexPreview(m.StartingBytesHex, 16)}");
                }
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
