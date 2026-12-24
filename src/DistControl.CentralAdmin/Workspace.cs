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

        private static readonly Color Canvas = ConsoleAppearance.Canvas;
        private static readonly Color Ink = ConsoleAppearance.Ink;
        private static readonly Color Muted = ConsoleAppearance.Muted;
        private readonly Panel workspace = new Panel { Dock = DockStyle.Fill };
        private readonly Dictionary<Section, Control> sectionViews = new Dictionary<Section, Control>();
        private readonly Dictionary<Section, ConsoleAppearance.NavigationButton> sectionButtons = new Dictionary<Section, ConsoleAppearance.NavigationButton>();
        private readonly Label sectionHeading = new Label { Dock = DockStyle.Top, Height = 44, TextAlign = ContentAlignment.MiddleLeft };
        private readonly Label connectionStatus = new Label { AutoSize = true, Anchor = AnchorStyles.Left };
        private readonly TabControl overviewTabs = new TabControl { Dock = DockStyle.Fill };
        private readonly TabControl tokenTabs = new TabControl { Dock = DockStyle.Fill };
        private readonly TabControl serverTabs = new TabControl { Dock = DockStyle.Fill };
        private readonly ConsoleAppearance.MetricButton offlineMetric = new ConsoleAppearance.MetricButton("ПК без связи");
        private readonly ConsoleAppearance.MetricButton requestsMetric = new ConsoleAppearance.MetricButton("Новые заявки");
        private readonly ConsoleAppearance.MetricButton activeMetric = new ConsoleAppearance.MetricButton("Активные токены");
        private readonly ConsoleAppearance.MetricButton updateErrorsMetric = new ConsoleAppearance.MetricButton("Ошибки обновления");
        private Section activeSection;

        private void BuildWorkspace(TableLayoutPanel root)
        {
            var navigation = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 8,
                Padding = new Padding(9, 9, 9, 9), Margin = Padding.Empty,
                BackColor = ConsoleAppearance.Use(ConsoleAppearance.Paper, SystemColors.Control) };
            var brand = new Label { Text = "DistControl", Dock = DockStyle.Fill, Padding = new Padding(11, 0, 0, 0),
                TextAlign = ContentAlignment.MiddleLeft, Font = new Font(Font.FontFamily, 13F, FontStyle.Bold),
                ForeColor = ConsoleAppearance.Use(Ink, SystemColors.ControlText) };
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
            sectionHeading.Font = new Font("Georgia", 21F, FontStyle.Regular);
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
            var button = new ConsoleAppearance.NavigationButton { Text = name, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(11, 0, 0, 0), Margin = new Padding(0, 2, 0, 2),
                FlatStyle = SystemInformation.HighContrast ? FlatStyle.Standard : FlatStyle.Flat };
            button.FlatAppearance.BorderSize = 0;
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
                entry.Value.Selected = selected;
                if (SystemInformation.HighContrast)
                {
                    entry.Value.BackColor = selected ? SystemColors.Highlight : SystemColors.Control;
                    entry.Value.ForeColor = selected ? SystemColors.HighlightText : SystemColors.ControlText;
                }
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
            connectionStatus.ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : api == null ? Muted : ConsoleAppearance.Positive;
            connectionStatus.AccessibleDescription = api == null ? "" : api.ServerUrl;
            clientContextHint.SetToolTip(connectionStatus, connectionStatus.AccessibleDescription);
        }

        private void BuildOverview()
        {
            var metrics = new TableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 4, RowCount = 1,
                Height = 105, Padding = new Padding(0, 9, 0, 6), BackColor = ConsoleAppearance.Use(Canvas, SystemColors.Control) };
            metrics.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            foreach (var button in new[] { offlineMetric, requestsMetric, activeMetric, updateErrorsMetric })
            {
                metrics.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));
                button.Margin = new Padding(0, 0, 8, 0);
                button.Dock = DockStyle.Fill;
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
            offlineMetric.SetCount(offline);
            requestsMetric.SetCount(pending);
            activeMetric.SetCount(active);
            updateErrorsMetric.SetCount(errors);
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
            ConsoleAppearance.Primary(button);
        }
    }
}
