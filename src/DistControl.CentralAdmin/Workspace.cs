using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace DistControl.CentralAdmin
{
    internal sealed partial class MainForm
    {
        private enum Section { Overview, Computers, Tokens, Requests, Updates, Server }

        private static readonly Color Canvas = Color.FromArgb(245, 247, 250);
        private static readonly Color Ink = Color.FromArgb(23, 41, 58);
        private static readonly Color Muted = Color.FromArgb(77, 96, 116);
        private static readonly Color Accent = Color.FromArgb(0, 106, 111);
        private static readonly Color Sidebar = Color.FromArgb(21, 39, 55);
        private readonly Panel workspace = new Panel { Dock = DockStyle.Fill };
        private readonly Dictionary<Section, Control> sectionViews = new Dictionary<Section, Control>();
        private readonly Dictionary<Section, Button> sectionButtons = new Dictionary<Section, Button>();
        private readonly Label sectionHeading = new Label { Dock = DockStyle.Top, Height = 44, TextAlign = ContentAlignment.MiddleLeft };
        private readonly Label connectionStatus = new Label { AutoSize = true, Anchor = AnchorStyles.Left };
        private readonly TabControl overviewTabs = new TabControl { Dock = DockStyle.Fill };
        private readonly TabControl tokenTabs = new TabControl { Dock = DockStyle.Fill };
        private readonly TabControl serverTabs = new TabControl { Dock = DockStyle.Fill };
        private readonly Button offlineMetric = SummaryButton("ПК без связи");
        private readonly Button requestsMetric = SummaryButton("Новые заявки");
        private readonly Button activeMetric = SummaryButton("Активные токены");
        private readonly Button updateErrorsMetric = SummaryButton("Ошибки обновления");
        private Section activeSection;

        private void BuildWorkspace(TableLayoutPanel root)
        {
            var navigation = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 8,
                Padding = new Padding(9, 9, 9, 9), Margin = Padding.Empty,
                BackColor = SystemInformation.HighContrast ? SystemColors.Control : Sidebar };
            var brand = new Label { Text = "DistControl", Dock = DockStyle.Fill, Padding = new Padding(11, 0, 0, 0),
                TextAlign = ContentAlignment.MiddleLeft, Font = new Font(Font.FontFamily, 13F, FontStyle.Bold),
                ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : Color.White };
            navigation.RowStyles.Add(new RowStyle(SizeType.Absolute, 46));
            navigation.Controls.Add(brand, 0, 0);

            BuildSessionsPage();
            overview.Text = "Сводка";
            BuildOverview();
            overviewTabs.TabPages.AddRange(new[] { overview, BuildAuditPage() });
            tokenTabs.TabPages.AddRange(new[] { sessionsPage, BuildAssignmentsPage(), BuildHistoryPage() });
            serverTabs.TabPages.AddRange(new[] { BuildServerPage(), BuildHubsPage(), BuildServerSettings() });

            AddSection(navigation, Section.Overview, "Обзор", overviewTabs);
            AddSection(navigation, Section.Computers, "Компьютеры", BuildClientsPage());
            AddSection(navigation, Section.Tokens, "Токены", tokenTabs);
            AddSection(navigation, Section.Requests, "Заявки", BuildEnrollmentsPage());
            AddSection(navigation, Section.Updates, "Обновления", BuildUpdatesPage());
            AddSection(navigation, Section.Server, "Сервер", serverTabs);
            navigation.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

            var content = new Panel { Dock = DockStyle.Fill, BackColor = SystemInformation.HighContrast ? SystemColors.Window : Canvas,
                Padding = new Padding(16, 2, 16, 12), Margin = Padding.Empty };
            sectionHeading.Font = new Font(Font.FontFamily, 17F, FontStyle.Bold);
            sectionHeading.ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText : Ink;
            content.Controls.Add(workspace);
            content.Controls.Add(sectionHeading);
            var shell = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, Margin = Padding.Empty };
            shell.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 174));
            shell.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            shell.Controls.Add(navigation, 0, 0);
            shell.Controls.Add(content, 1, 0);
            root.Controls.Add(shell, 0, 2);

            tokenTabs.SelectedIndexChanged += delegate { UpdateActiveView(); };
            overviewTabs.SelectedIndexChanged += delegate { UpdateActiveView(); };
            countdown.Tick += async delegate
            {
                RenderCountdown();
                if (!sessionPoll.IsRunning || sessionPoll.Elapsed.TotalSeconds >= 15) await RefreshSessionsAsync();
            };
            ShowSection(Section.Overview);
            UpdateConnectionStatus();
        }

        private void AddSection(TableLayoutPanel navigation, Section section, string name, Control view)
        {
            var button = new Button { Text = name, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(11, 0, 0, 0), Margin = new Padding(0, 2, 0, 2),
                FlatStyle = SystemInformation.HighContrast ? FlatStyle.Standard : FlatStyle.Flat };
            button.FlatAppearance.BorderSize = 0;
            button.FlatAppearance.MouseOverBackColor = Color.FromArgb(38, 63, 83);
            button.Click += delegate { ShowSection(section); };
            navigation.RowStyles.Add(new RowStyle(SizeType.Absolute, 37));
            navigation.Controls.Add(button, 0, sectionButtons.Count + 1);
            sectionButtons.Add(section, button);
            sectionViews.Add(section, view);
            view.Dock = DockStyle.Fill;
            view.Visible = false;
            workspace.Controls.Add(view);
        }

        private void ShowSection(Section section)
        {
            activeSection = section;
            foreach (var view in sectionViews)
                view.Value.Visible = view.Key == section;
            foreach (var entry in sectionButtons)
            {
                bool selected = entry.Key == section;
                entry.Value.AccessibleDescription = selected ? "Текущий раздел" : "";
                if (SystemInformation.HighContrast) continue;
                entry.Value.BackColor = selected ? Accent : Sidebar;
                entry.Value.ForeColor = Color.White;
            }
            sectionHeading.Text = sectionButtons[section].Text;
            UpdateActiveView();
        }

        private async void UpdateActiveView()
        {
            countdown.Enabled = activeSection == Section.Tokens && tokenTabs.SelectedTab == sessionsPage;
            if (countdown.Enabled) await RefreshSessionsAsync();
            if (activeSection == Section.Overview && overviewTabs.SelectedTab == overview) await LoadOverviewAsync();
        }

        private void ShowTokenView(TabPage page)
        {
            tokenTabs.SelectedTab = page;
            ShowSection(Section.Tokens);
        }

        private void UpdateConnectionStatus()
        {
            bool editingAddress = api != null && !String.Equals(serverText.Text.Trim().TrimEnd('/'),
                api.ServerUrl.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);
            connectionStatus.Text = api == null ? "Сервер не подключён" :
                editingAddress ? "Активен прежний адрес" : "Подключено";
            connectionStatus.ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : api == null ? Muted : Accent;
            connectionStatus.AccessibleDescription = api == null ? "" : api.ServerUrl;
            clientContextHint.SetToolTip(connectionStatus, connectionStatus.AccessibleDescription);
        }

        private static Button SummaryButton(string caption)
        {
            var button = new Button { Text = caption + "\r\n—", AccessibleName = caption, Dock = DockStyle.Fill,
                Height = 62, TextAlign = ContentAlignment.MiddleLeft, Margin = new Padding(0, 0, 7, 0),
                Padding = new Padding(12, 0, 2, 0), AutoEllipsis = true };
            if (!SystemInformation.HighContrast)
            {
                button.FlatStyle = FlatStyle.Flat;
                button.FlatAppearance.BorderColor = Color.FromArgb(217, 226, 234);
                button.BackColor = Color.White;
                button.ForeColor = Ink;
                button.Font = new Font("Segoe UI", 10F, FontStyle.Bold);
            }
            return button;
        }

        private void BuildOverview()
        {
            var metrics = new TableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 4, RowCount = 1,
                Height = 73, Padding = new Padding(0, 8, 0, 3) };
            metrics.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            foreach (var button in new[] { offlineMetric, requestsMetric, activeMetric, updateErrorsMetric })
            {
                metrics.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));
                metrics.Controls.Add(button);
            }
            offlineMetric.Click += delegate
            {
                clientSearch.Clear();
                clientFilter.SelectedIndex = 1;
                ShowSection(Section.Computers);
            };
            requestsMetric.Click += async delegate { ShowSection(Section.Requests); await RefreshEnrollmentsWithFeedbackAsync(); };
            activeMetric.Click += delegate { ShowTokenView(sessionsPage); };
            updateErrorsMetric.Click += async delegate
            {
                updateFilter.SelectedIndex = 1;
                ShowSection(Section.Updates);
                await RefreshUpdateClientsWithFeedbackAsync();
            };
            var summary = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 2, 0, 2) };
            var refresh = new Button { Text = "Обновить сводку", AutoSize = true };
            refresh.Click += async delegate { await LoadOverviewAsync(); };
            summary.Controls.AddRange(new Control[] { refresh, overviewInfo });
            overview.Controls.Add(overviewGrid);
            overview.Controls.Add(summary);
            overview.Controls.Add(metrics);
            SetOverviewMetrics(null, null, null, null);
        }

        private void SetOverviewMetrics(int? offline, int? pending, int? active, int? errors)
        {
            SetMetric(offlineMetric, offline);
            SetMetric(requestsMetric, pending);
            SetMetric(activeMetric, active);
            SetMetric(updateErrorsMetric, errors);
        }

        private static void SetMetric(Button button, int? count)
        {
            button.Text = button.AccessibleName + "\r\n" + (count.HasValue ? count.Value.ToString() : "—");
            button.Enabled = count.HasValue;
        }

        private static bool HasUpdateError(ClientSummary client)
        {
            if (String.IsNullOrWhiteSpace(client.DesiredVersion) || VersionsEquivalent(client.AppVersion, client.DesiredVersion))
                return false;
            string status = client.UpdateStatus ?? "";
            return status.IndexOf("ошиб", StringComparison.OrdinalIgnoreCase) >= 0 ||
                status.IndexOf("не установлено", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static HashSet<string> OfflineComputers(IEnumerable<ClientSummary> profiles)
        {
            return new HashSet<string>(profiles.GroupBy(c => c.MachineName, StringComparer.OrdinalIgnoreCase)
                .Where(group => !group.Any(c => c.Online)).Select(group => group.Key), StringComparer.OrdinalIgnoreCase);
        }

        private static void StylePrimary(Button button)
        {
            button.Height = 29;
            if (SystemInformation.HighContrast) return;
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderSize = 0;
            button.BackColor = Accent;
            button.ForeColor = Color.White;
        }
    }
}
