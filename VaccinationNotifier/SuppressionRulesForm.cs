using System;
using System.Drawing;
using System.Windows.Forms;
using VaccinationCommon;

namespace VaccinationNotifier
{
    /// <summary>
    /// Allows the user to inspect and remove "Don't Show" Toast notification suppression rules.
    /// </summary>
    internal sealed class SuppressionRulesForm : Form
    {
        private readonly SuppressionStore _store;
        private readonly ListView _listView;

        public SuppressionRulesForm(SuppressionStore store)
        {
            _store = store;
            Text = "VaccinationService — Suppressed Notification Rules";
            Size = new Size(700, 400);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9f);

            _listView = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true
            };
            _listView.Columns.Add("Event Type", 140);
            _listView.Columns.Add("Actor Process", 180);
            _listView.Columns.Add("Target Decoy / Port", 180);
            _listView.Columns.Add("Created (UTC)", 160);

            var btnPanel = new FlowLayoutPanel
            {
                Dock = DockStyle.Bottom,
                FlowDirection = FlowDirection.RightToLeft,
                Height = 44,
                Padding = new Padding(8)
            };

            var btnClose = new Button { Text = "Close", Width = 90, Height = 28 };
            btnClose.Click += (s, e) => Close();

            var btnRemove = new Button { Text = "Remove Selected", Width = 130, Height = 28 };
            btnRemove.Click += (s, e) =>
            {
                foreach (ListViewItem item in _listView.SelectedItems)
                {
                    if (item.Tag is string id) _store.RemoveRule(id);
                }
                RefreshList();
            };

            var btnClear = new Button { Text = "Clear All", Width = 95, Height = 28 };
            btnClear.Click += (s, e) =>
            {
                if (MessageBox.Show("Remove all notification suppression rules?", Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    _store.ClearAll();
                    RefreshList();
                }
            };

            btnPanel.Controls.Add(btnClose);
            btnPanel.Controls.Add(btnRemove);
            btnPanel.Controls.Add(btnClear);

            Controls.Add(_listView);
            Controls.Add(btnPanel);

            RefreshList();
        }

        private void RefreshList()
        {
            _listView.Items.Clear();
            foreach (var r in _store.GetRules())
            {
                var item = new ListViewItem(r.EventType ?? "") { Tag = r.Id };
                item.SubItems.Add(string.IsNullOrWhiteSpace(r.ActorName) ? "(any)" : r.ActorName);
                item.SubItems.Add(string.IsNullOrWhiteSpace(r.TargetName) ? "(any)" : r.TargetName);
                item.SubItems.Add(r.CreatedUtc ?? "");
                _listView.Items.Add(item);
            }
        }
    }
}
