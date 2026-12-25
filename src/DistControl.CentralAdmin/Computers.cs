using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Threading.Tasks;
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
        private readonly HashSet<string> policyPreviews = new HashSet<string>(StringComparer.Ordinal);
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
            directory.Click += async delegate
            {
                var source = api;
                string computer = null, sid = null;
                ProfilePicker.Show(this, clientSearch.Text.Trim(), api == null ? serverText.Text.Trim() : api.ServerUrl,
                    (host, owner) => { computer = host; sid = owner; }, actionText: "Открыть доступы");
                if (computer == null || IsDisposed || source != api) return;
                try { await OpenDirectoryProfileAsync(computer, sid); }
                catch (Exception error) { if (!IsDisposed && source == api) ShowError(error); }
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
            clientContextHint.SetToolTip(editClient, client != null && !client.Online && api != null
                ? "Посмотреть серверную политику или открыть allow.json на ПК вручную"
                : "Открыть редактор выбранного профиля Windows");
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

        private static SecurityIdentifier ResolveAccountSid(string account)
        {
            return (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
        }

        private static ClientSummary[] DirectoryRegistrations(IEnumerable<ClientSummary> registrations, string computer,
            string sid, string account)
        {
            var onComputer = registrations.Where(c => String.Equals(c.MachineName, computer, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (onComputer.Length == 0)
            {
                string shortName = computer.Split('.')[0];
                onComputer = registrations.Where(c => String.Equals(c.MachineName, shortName, StringComparison.OrdinalIgnoreCase)).ToArray();
            }
            var exact = onComputer.Where(c => String.Equals(c.ProfileSid, sid, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (exact.Length > 0 || String.IsNullOrEmpty(account)) return exact;
            return onComputer.Where(c => String.IsNullOrWhiteSpace(c.ProfileSid) &&
                String.Equals(c.UserName, account, StringComparison.OrdinalIgnoreCase)).ToArray();
        }

        private async Task OpenDirectoryProfileAsync(string computer, string sid)
        {
            var source = api;
            var matches = DirectoryRegistrations(clients, computer, sid, null);
            if (matches.Length == 0)
            {
                string account = null;
                try
                {
                    var owner = new SecurityIdentifier(sid);
                    account = await Task.Run(() => owner.Translate(typeof(NTAccount)).Value);
                }
                catch (IdentityNotMappedException) { } // The SID still identifies the live profile.
                if (IsDisposed || api != source) return;
                matches = DirectoryRegistrations(clients, computer, sid, account);
            }

            ClientSummary client = matches.Length == 1 ? matches[0] : null;
            if (client != null)
            {
                clientFilter.SelectedIndex = 0;
                clientSearch.Clear();
                SelectClientRow(client.Id);
            }
            await OpenProfileAccessAsync(computer, sid, client);
        }

        private async Task OpenProfileAccessAsync(string computer, string sid, ClientSummary client)
        {
            var source = api;
            if (client == null || client.Online || source == null)
            {
                await OpenLivePolicyAsync(computer, sid);
                return;
            }
            if (!policyPreviews.Add(client.Id)) return;
            bool openLive;
            try
            {
                SetOperationResult("Проверяем серверную политику для " + computer + "…");
                List<TokenAssignment> rows = null;
                string detail;
                try
                {
                    string route = "/api/v1/admin/clients/" + Uri.EscapeDataString(client.Id) + "/policy";
                    var policy = await Task.Run(() => source.Json<PolicyResponse>("GET", route, null));
                    rows = DirectServerAssignments(policy, client, sid);
                    detail = "Агент не на связи. Прямых назначений на сервере: " + rows.Count + ".\r\n" +
                        "Групповые правила и фактическое состояние доступов проверяются на ПК.";
                }
                catch (Exception error) { detail = "Серверную политику открыть не удалось. " + HumanError(error); }
                if (IsDisposed || source != api) return;
                SetOperationResult(detail.Replace("\r\n", " "), rows == null);
                openLive = ShowServerPolicy(computer, client.UserName, detail, rows);
            }
            finally { policyPreviews.Remove(client.Id); }
            if (openLive && !IsDisposed && source == api) await OpenLivePolicyAsync(computer, sid);
        }

        private bool ShowServerPolicy(string computer, string user, string detail, List<TokenAssignment> rows)
        {
            using (var dialog = new Form { Text = "Доступы на сервере · " + computer + " · " + user,
                Width = 810, Height = 440, MinimumSize = new Size(660, 320), StartPosition = FormStartPosition.CenterParent })
            {
                var explanation = new Label { Text = detail, Dock = DockStyle.Top, Height = 56,
                    Padding = new Padding(8) };
                var grid = NewGrid();
                foreach (string column in new[] { "Токен", "Адрес", "Модель", "Серийный номер", "VPN" })
                    grid.Columns.Add(column, column);
                grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
                if (rows != null)
                    foreach (var row in rows) grid.Rows.Add(row.Nickname, row.Endpoint, row.Model, row.Serial, row.Vpn);
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true,
                    FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(5) };
                var close = new Button { Text = "Закрыть", AutoSize = true, DialogResult = DialogResult.Cancel };
                buttons.Controls.Add(close);
                buttons.Controls.Add(new Button { Text = "Открыть allow.json на ПК…", AutoSize = true, DialogResult = DialogResult.OK });
                dialog.Controls.Add(grid);
                dialog.Controls.Add(buttons);
                dialog.Controls.Add(explanation);
                dialog.CancelButton = close;
                ConsoleAppearance.Apply(dialog);
                return dialog.ShowDialog(this) == DialogResult.OK;
            }
        }

        private static List<TokenAssignment> DirectServerAssignments(PolicyResponse policy, ClientSummary client, string sid)
        {
            if (policy == null || String.IsNullOrWhiteSpace(policy.PolicyJson) || String.IsNullOrWhiteSpace(policy.Revision))
                throw new InvalidDataException("Сервер ещё не получил политику этого профиля.");
            if (!String.Equals(policy.ProfileSid ?? "", client.ProfileSid ?? "", StringComparison.OrdinalIgnoreCase) ||
                (!String.IsNullOrEmpty(client.ProfileSid) && !String.Equals(client.ProfileSid, sid, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException("SID серверной политики не совпадает с выбранным профилем.");

            var serializer = new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = Int32.MaxValue };
            var root = serializer.Deserialize<Dictionary<string, object>>(policy.PolicyJson);
            object value;
            if (root == null || !root.TryGetValue("userAssignments", out value) || !(value is IList))
                throw new InvalidDataException("Серверная политика не содержит массива назначений.");
            var result = new List<TokenAssignment>();
            foreach (var assignment in ((IList)value).OfType<Dictionary<string, object>>())
            {
                object users, devices;
                if (!assignment.TryGetValue("users", out users) || !(users is IList) ||
                    !((IList)users).OfType<string>().Any(user =>
                        String.Equals(user, sid, StringComparison.OrdinalIgnoreCase) ||
                        (!String.IsNullOrEmpty(client.UserName) && client.UserName.Contains("\\") &&
                         String.Equals(user, client.UserName, StringComparison.OrdinalIgnoreCase)))) continue;
                if (!assignment.TryGetValue("allowedDevices", out devices) || !(devices is IList)) continue;
                foreach (var rule in ((IList)devices).OfType<Dictionary<string, object>>())
                {
                    Func<string, string> text = field =>
                    {
                        object item;
                        return rule.TryGetValue(field, out item) ? item as string ?? "" : "";
                    };
                    result.Add(new TokenAssignment { Nickname = text("nickname"), Endpoint = text("endpoint"),
                        Model = text("product"), Serial = text("serial"), Vpn = text("vpnProfile") });
                }
            }
            return result;
        }
    }
}
