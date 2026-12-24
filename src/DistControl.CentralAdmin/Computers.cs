using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace DistControl.CentralAdmin
{
    internal sealed partial class MainForm
    {
        private readonly TextBox clientSearch = new TextBox { Width = 250, AccessibleName = "Поиск компьютера или профиля" };
        private readonly ComboBox clientFilter = new ComboBox { Width = 145, DropDownStyle = ComboBoxStyle.DropDownList,
            AccessibleName = "Состояние компьютера" };
        private readonly Label clientIdentity = new Label { Dock = DockStyle.Top, Height = 27, AutoEllipsis = true, AccessibleName = "Выбранный профиль" };
        private readonly Label clientDetail = new Label { Dock = DockStyle.Top, Height = 23, AutoEllipsis = true };
        private readonly ToolTip clientContextHint = new ToolTip();
        private readonly Button editClient = new ConsoleAppearance.PrimaryButton { Text = "Изменить доступы и VPN", AutoSize = true };
        private readonly Button clientHistory = new ConsoleAppearance.PrimaryButton(true) { Text = "История доступов", AutoSize = true };
        private readonly Button clientDiagnostics = new Button { Text = "Диагностика связи", AutoSize = true };
        private readonly Button clientMore = new Button { Text = "Ещё ▾", AutoSize = true, AccessibleName = "Другие действия с профилем" };
        private bool bindingClientRows;
        private readonly ToolStripMenuItem technicalColumns = new ToolStripMenuItem("Технические столбцы") { CheckOnClick = true };
        private static readonly string[] ClientTechnicalColumns = { "SID", "Установка", "Агент", "USB_серверы",
            "Команда", "Результат_команды" };

        private Control BuildClientsPage()
        {
            var page = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 6, 0, 0) };
            var tools = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
            var refresh = new Button { Text = "Обновить", AutoSize = true };
            var directory = new Button { Text = "Найти в АД…", AutoSize = true };
            var clear = new Button { Text = "Сбросить", AutoSize = true };
            clientFilter.Items.AddRange(new object[] { "Все компьютеры", "ПК без связи" });
            clientFilter.SelectedIndex = 0;
            clientSearch.TextChanged += delegate { BindClientsGrid(); };
            clientFilter.SelectedIndexChanged += delegate { BindClientsGrid(); };
            refresh.Click += async delegate { await RefreshClientsWithFeedbackAsync(); };
            clear.Click += delegate { clientSearch.Clear(); clientFilter.SelectedIndex = 0; clientSearch.Focus(); };
            directory.Click += delegate
            {
                ProfilePicker.Show(this, clientSearch.Text.Trim(), api == null ? serverText.Text.Trim() : api.ServerUrl,
                    SelectDirectoryProfile);
            };
            tools.Controls.AddRange(new Control[] { new Label { Text = "Поиск", AutoSize = true, Margin = new Padding(0, 7, 4, 0) },
                clientSearch, directory, clientFilter, clear, refresh });

            var card = new ConsoleAppearance.Card { Dock = DockStyle.Top, Height = 113, Padding = new Padding(12, 10, 12, 7) };
            clientIdentity.Font = new Font(Font.FontFamily, 12F, FontStyle.Bold);
            clientIdentity.ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText : Ink;
            clientDetail.ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText : Muted;
            card.Controls.Add(clientDetail);
            card.Controls.Add(clientIdentity);
            var actions = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 37, WrapContents = false };
            editClient.Click += async delegate { await EditPolicyAsync(); };
            clientHistory.Click += async delegate { await ImportPolicyAsync(true); };
            clientDiagnostics.Click += delegate
            {
                var profile = CurrentClientProfile();
                if (profile != null) OpenDiagnostics(profile);
            };
            var more = new ContextMenuStrip();
            clientMore.Disposed += delegate { more.Dispose(); };
            more.Items.Add("Использование токенов", null, async delegate { await RefreshLogsAsync(true); });
            more.Items.Add("Таймер профиля…", null, async delegate { await EditTimerAsync(); });
            more.Items.Add("Восстановить allow.json…", null, async delegate { await ImportPolicyAsync(); });
            technicalColumns.CheckedChanged += delegate { ApplyClientColumns(); };
            more.Items.Add(technicalColumns);
            more.Items.Add(new ToolStripSeparator());
            more.Items.Add("Принудительно отключить токены…", null, async delegate { await ForceDisconnectAsync(); });
            more.Items.Add("Удалить регистрацию профиля…", null, async delegate { await DeleteClientAsync(); });
            clientMore.ContextMenuStrip = more;
            clientMore.Click += delegate { more.Show(clientMore, 0, clientMore.Height); };
            actions.Controls.AddRange(new Control[] { editClient, clientHistory, clientDiagnostics, clientMore });
            card.Controls.Add(actions);
            clientsGrid.SelectionChanged += delegate { if (!bindingClientRows) UpdateClientCard(); };
            // Windows sends SelectionChanged before updating CurrentRow.
            clientsGrid.CurrentCellChanged += delegate { if (!bindingClientRows) UpdateClientCard(); };
            clientsGrid.CellDoubleClick += async delegate(object sender, DataGridViewCellEventArgs e)
            {
                if (e.RowIndex >= 0 && editClient.Enabled) await EditPolicyAsync();
            };
            page.Controls.Add(clientsGrid);
            page.Controls.Add(tools);
            page.Controls.Add(card);
            UpdateClientCard();
            return page;
        }

        private IEnumerable<ClientSummary> FilteredClients()
        {
            string[] terms = clientSearch.Text.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
            var offline = clientFilter.SelectedIndex == 1 ? OfflineComputers(clients) : null;
            return clients.Where(c => (offline == null || offline.Contains(c.MachineName)) &&
                terms.All(term => new[] { c.MachineName, c.UserName, c.ProfileSid, c.LastIpAddress }
                    .Any(value => (value ?? "").IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0)));
        }

        private ClientSummary CurrentClientProfile()
        {
            if (clientsGrid.SelectedRows.Count != 1 || !clientsGrid.Columns.Contains("Id")) return null;
            DataGridViewRow row = clientsGrid.SelectedRows[0];
            string id = Convert.ToString(row.Cells["Id"].Value);
            return clients.FirstOrDefault(c => String.Equals(c.Id, id, StringComparison.Ordinal));
        }

        private void UpdateClientCard()
        {
            var client = CurrentClientProfile();
            clientIdentity.Text = client == null ? "Выберите профиль компьютера" : client.MachineName + "  ·  " + client.UserName;
            clientContextHint.SetToolTip(clientIdentity, client == null ? "" : clientIdentity.Text + "\r\n" + client.ProfileSid);
            string policy = client == null ? "" : String.IsNullOrWhiteSpace(client.ProfileSid) ? "SID в регистрации отсутствует" :
                "Политика " + (client.PolicyRevision == client.AppliedPolicyRevision ? "применена" : "ожидает применения");
            clientDetail.Text = client == null ? "Поиск по ПК или логину. Для ФИО используйте поиск в АД." :
                (client.Online ? "В сети" : "Нет связи") + "   ·   Последняя связь " + LocalTime(client.LastSeenUtc) +
                "   ·   " + policy;
            editClient.Enabled = client != null;
            clientHistory.Enabled = client != null;
            clientContextHint.SetToolTip(editClient, "Открыть редактор выбранного профиля Windows");
            clientContextHint.SetToolTip(clientHistory, "Открыть серверные копии доступов выбранного профиля");
            clientDiagnostics.Enabled = client != null && connectButton.Enabled;
            clientMore.Enabled = client != null && api != null && connectButton.Enabled;
        }

        private void ApplyClientColumns()
        {
            foreach (string name in ClientTechnicalColumns)
                if (clientsGrid.Columns.Contains(name)) clientsGrid.Columns[name].Visible = technicalColumns.Checked;
        }

        private bool SelectClientRow(string id)
        {
            clientsGrid.CurrentCell = null;
            clientsGrid.ClearSelection();
            if (!String.IsNullOrEmpty(id) && clientsGrid.Columns.Contains("Id"))
            {
                foreach (DataGridViewRow row in clientsGrid.Rows)
                {
                    if (!String.Equals(Convert.ToString(row.Cells["Id"].Value), id, StringComparison.Ordinal)) continue;
                    var cell = row.Cells.Cast<DataGridViewCell>().FirstOrDefault(candidate => candidate.Visible);
                    if (cell == null) break;
                    clientsGrid.CurrentCell = cell;
                    row.Selected = true;
                    if (!bindingClientRows) UpdateClientCard();
                    return true;
                }
            }
            if (!bindingClientRows) UpdateClientCard();
            return false;
        }

        private void SelectDirectoryProfile(string computer, string sid)
        {
            string shortName = computer.Split('.')[0];
            var matches = clients.Where(c => String.Equals(c.ProfileSid, sid, StringComparison.OrdinalIgnoreCase) &&
                (String.Equals(c.MachineName, computer, StringComparison.OrdinalIgnoreCase) ||
                 String.Equals(c.MachineName, shortName, StringComparison.OrdinalIgnoreCase))).ToArray();
            if (matches.Length == 0)
            {
                ProfilePicker.OpenEditor(computer, sid, false);
                return;
            }
            clientFilter.SelectedIndex = 0;
            clientSearch.Text = matches[0].MachineName + " " + sid;
            ShowSection(Section.Computers);
            if (matches.Length == 1) SelectClientRow(matches[0].Id);
            else
            {
                SelectClientRow(null);
                SetOperationResult("Для этого ПК и SID найдено несколько регистраций. Выберите нужную строку.");
            }
            UpdateClientCard();
        }
    }
}
