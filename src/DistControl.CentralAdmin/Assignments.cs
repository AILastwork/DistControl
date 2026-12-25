using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DistControl.CentralAdmin
{
    internal sealed partial class MainForm
    {
        private readonly TextBox tokenSearch = new TextBox { Width = 245 };
        private readonly DataGridView tokenGrid = NewGrid();
        private List<TokenAssignment> assignments = new List<TokenAssignment>();

        private TabPage BuildAssignmentsPage()
        {
            var page = new TabPage("Назначения токенов");
            var tools = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
            var load = new Button { Text = "Обновить", AutoSize = true };
            var vpn = new Button { Text = "Изменить VPN…", AutoSize = true };
            var addVpn = new Button { Text = "Добавить VPN Windows…", AutoSize = true };
            addVpn.Click += delegate
            {
                var item = tokenGrid.CurrentRow == null ? null : tokenGrid.CurrentRow.Tag as TokenAssignment;
                var client = item == null ? null : clients.FirstOrDefault(c => c.Id == item.ClientId);
                if (client == null) { SetOperationResult("Выберите назначение токена с известным профилем Windows."); return; }
                try { ProfilePicker.OpenEditor(client.MachineName, client.ProfileSid, true); }
                catch (Exception error) { ShowError(error); }
            };
            var history = new Button { Text = "История порта", AutoSize = true };
            foreach (string label in new[] { "Токен", "Модель", "Серийный номер", "Endpoint", "ПК", "Профиль", "Получатели", "VPN" })
                tokenGrid.Columns.Add(label, label);
            tokenGrid.Columns["Получатели"].Width = 230;
            tokenGrid.Columns["Endpoint"].Width = 200;
            load.Click += async delegate { await LoadAssignmentsAsync(); };
            vpn.Click += async delegate { await EditAssignmentAsync(); };
            tokenSearch.TextChanged += delegate { FilterAssignments(); };
            history.Click += async delegate
            {
                if (tokenGrid.CurrentRow == null) return;
                var item = (TokenAssignment)tokenGrid.CurrentRow.Tag;
                if (String.IsNullOrEmpty(item.Endpoint)) { SetOperationResult("У назначения нет адреса порта."); return; }
                var source = api;
                if (source == null) return;
                try
                {
                    var profiles = clients.ToDictionary(c => c.Id);
                    var rows = await Task.Run(() => ReadHistory(source, profiles));
                    if (source != api || IsDisposed) return;
                    historyRows = rows;
                    loadedSessionHistory = true;
                    historySearch.Text = item.Endpoint;
                    FilterHistory();
                    historySource.SelectedIndex = 0;
                    ShowTokenView(historyPage);
                }
                catch (Exception error) { ShowError(error); }
            };
            tools.Controls.AddRange(new Control[] { load, new Label { AutoSize = true, Text = "Поиск" }, tokenSearch, vpn, addVpn, history, JournalFilterButton() });
            page.Controls.Add(tokenGrid);
            page.Controls.Add(tools);
            return page;
        }

        private void FilterAssignments()
        {
            tokenGrid.Rows.Clear();
            string query = tokenSearch.Text.Trim();
            foreach (var row in assignments)
            {
                if (!InJournalScope(row.ClientId)) continue;
                string[] values = { row.Nickname, row.Model, row.Serial, row.Endpoint, row.Machine, row.Profile, row.Principals, row.Vpn };
                if (!values.Any(v => (v ?? "").IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)) continue;
                tokenGrid.Rows[tokenGrid.Rows.Add(values)].Tag = row;
            }
        }

        private async Task LoadAssignmentsAsync()
        {
            CentralApi source = api;
            if (source == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
            try
            {
                var loaded = await Task.Run(() => source.Json<List<TokenAssignment>>("GET", "/api/v1/admin/token-assignments", null));
                if (source != api || IsDisposed) return;
                assignments = loaded;
                FilterAssignments();
                SetOperationResult("Назначений по политикам: " + assignments.Count);
            }
            catch (Exception error) { ShowError(error); }
        }

        private async Task EditAssignmentAsync()
        {
            var source = api;
            if (source == null || tokenGrid.CurrentRow == null) return;
            var item = (TokenAssignment)tokenGrid.CurrentRow.Tag;
            string route = "/api/v1/admin/clients/" + Uri.EscapeDataString(item.ClientId) + "/policy";
            try
            {
                var policy = await Task.Run(() => source.Json<PolicyResponse>("GET", route, null));
                if (source != api || IsDisposed) return;
                if (policy.Revision != item.Revision) throw new InvalidOperationException("Политика изменилась. Обновите назначения.");
                var map = json.Deserialize<Dictionary<string,object>>(policy.PolicyJson);
                var assignment = (Dictionary<string,object>)((IList)map["userAssignments"])[item.AssignmentIndex];
                var rule = (Dictionary<string,object>)((IList)assignment["allowedDevices"])[item.RuleIndex];
                using (var dialog = new Form { Text = "VPN · " + item.Machine + " · " + item.Nickname, Width = 490,
                    Height = 230, StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog })
                {
                    var choice = new ComboBox { Left = 12, Top = 74, Width = 440, DropDownStyle = ComboBoxStyle.DropDownList };
                    foreach (var profile in ((IList)map["vpnProfiles"]).OfType<Dictionary<string,object>>())
                    {
                        object id, enabled;
                        if (profile.TryGetValue("enabled", out enabled) && false.Equals(enabled)) continue;
                        if (profile.TryGetValue("id", out id) && !String.IsNullOrWhiteSpace(id as string)) choice.Items.Add(id);
                    }
                    choice.SelectedItem = item.Vpn;
                    dialog.Controls.AddRange(new Control[] {
                        new Label { Left = 12, Top = 12, Width = 440, Height = 58, Text = item.Endpoint + " · " + item.Profile +
                            "\r\nИзменение для всех получателей правила: " + item.Principals },
                        choice, new Button { Left = 236, Top = 124, Width = 100, Text = "Сохранить", DialogResult = DialogResult.OK },
                        new Button { Left = 345, Top = 124, Width = 105, Text = "Отмена", DialogResult = DialogResult.Cancel } });
                    if (dialog.ShowDialog(this) != DialogResult.OK || choice.SelectedIndex < 0 || choice.Text == item.Vpn) return;
                    rule["vpnProfile"] = choice.Text;
                }
                var request = new PolicyUpdateRequest { PolicyJson = json.Serialize(map), ExpectedRevision = policy.Revision };
                await Task.Run(() => source.Json<PolicyResponse>("PUT", route, request));
                await LoadAssignmentsAsync();
            }
            catch (Exception error) { ShowError(error); }
        }
    }
}
