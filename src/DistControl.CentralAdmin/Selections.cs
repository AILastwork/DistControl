using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DistControl.CentralAdmin
{
    internal sealed partial class MainForm
    {
        private const string MarkColumn = "DistControlMark";
        private readonly HashSet<string> checkedRequests = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> checkedUpdates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private HashSet<string> journalProfiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private static void AddMarks(DataGridView grid, HashSet<string> ids)
        {
            grid.Columns.Add(new DataGridViewCheckBoxColumn
            {
                Name = MarkColumn, HeaderText = "✓", Width = 42,
                SortMode = DataGridViewColumnSortMode.NotSortable, FalseValue = false, TrueValue = true
            });
            grid.CellContentClick += delegate(object sender, DataGridViewCellEventArgs e)
            {
                if (e.RowIndex < 0 || e.ColumnIndex != grid.Columns[MarkColumn].Index ||
                    !grid.Columns.Contains("Id")) return;
                var row = grid.Rows[e.RowIndex];
                string id = Convert.ToString(row.Cells["Id"].Value);
                if (String.IsNullOrWhiteSpace(id)) return;
                if (!ids.Add(id)) ids.Remove(id);
                row.Cells[MarkColumn].Value = ids.Contains(id);
            };
            // The grid remains read-only. The checkbox is toggled by click or Space.
            grid.ReadOnly = true;
            grid.KeyDown += delegate(object sender, KeyEventArgs e)
            {
                var cell = grid.CurrentCell;
                if (e.KeyCode != Keys.Space || cell == null || cell.OwningColumn.Name != MarkColumn ||
                    !grid.Columns.Contains("Id")) return;
                var row = grid.Rows[cell.RowIndex];
                string id = Convert.ToString(row.Cells["Id"].Value);
                if (String.IsNullOrWhiteSpace(id)) return;
                if (!ids.Add(id)) ids.Remove(id);
                row.Cells[MarkColumn].Value = ids.Contains(id);
                e.Handled = true;
                e.SuppressKeyPress = true;
            };
        }

        private static void BindMarks(DataGridView grid, HashSet<string> ids, bool prune = true)
        {
            if (!grid.Columns.Contains(MarkColumn) || !grid.Columns.Contains("Id")) return;
            var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (DataGridViewRow row in grid.Rows)
            {
                string id = Convert.ToString(row.Cells["Id"].Value);
                present.Add(id);
                row.Cells[MarkColumn].Value = ids.Contains(id);
            }
            if (prune) ids.IntersectWith(present);
        }

        private bool InJournalScope(string clientId)
        {
            return journalProfiles.Count == 0 || journalProfiles.Contains(clientId);
        }

        private Button JournalFilterButton()
        {
            var button = new Button { Text = "Профили ПК…", AutoSize = true };
            button.Click += async delegate { await ChooseJournalProfilesAsync(); };
            return button;
        }

        private async Task ChooseJournalProfilesAsync()
        {
            if (clients.Count == 0) { SetOperationResult("Загрузите список компьютеров с сервера."); return; }
            using (var dialog = new Form { Text = "Общий фильтр по профилям ПК", Width = 575, Height = 455,
                StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog,
                MinimizeBox = false, MaximizeBox = false })
            {
                var profiles = clients.OrderBy(c => c.MachineName).ThenBy(c => c.UserName).ToList();
                var list = new CheckedListBox { Left = 12, Top = 49, Width = 532, Height = 320, CheckOnClick = true };
                foreach (var client in profiles)
                    list.Items.Add(client.MachineName + " · " + client.UserName +
                        (client.Online ? " · в сети" : " · не в сети") +
                        (String.IsNullOrWhiteSpace(client.AgentVersion) ? "" : " · агент " + client.AgentVersion),
                        journalProfiles.Contains(client.Id));
                var apply = new Button { Left = 326, Top = 375, Width = 102, Text = "Применить", DialogResult = DialogResult.OK };
                var cancel = new Button { Left = 438, Top = 375, Width = 102, Text = "Отмена", DialogResult = DialogResult.Cancel };
                dialog.Controls.AddRange(new Control[] { new Label { Left = 12, Top = 9, Width = 532, Height = 38,
                    Text = "Фильтр действует на использование, активные токены и назначения.\r\nБез галочек — все профили. Журнал отдельного ПК можно открыть из «Компьютеры»." },
                    list, apply, cancel });
                dialog.AcceptButton = apply;
                dialog.CancelButton = cancel;
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                SetJournalProfiles(list.CheckedIndices.Cast<int>().Select(i => profiles[i].Id));
                await LoadMissingHistoryAsync();
            }
        }

        private void SetJournalProfiles(IEnumerable<string> ids)
        {
            journalProfiles = new HashSet<string>(ids, StringComparer.OrdinalIgnoreCase);
            FilterHistory();
            FilterAssignments();
            ApplySessionScope();
            if (sessionPoll.IsRunning) UpdateSessionReport();
        }

        private void ApplySessionScope()
        {
            var current = sessionsGrid.CurrentRow;
            if (current != null && current.Tag is SessionSnapshot && !InJournalScope(((SessionSnapshot)current.Tag).ClientId))
                sessionsGrid.CurrentCell = null;
            foreach (DataGridViewRow row in sessionsGrid.Rows)
                row.Visible = InJournalScope(((SessionSnapshot)row.Tag).ClientId);
            UpdateSessionActions();
        }

        private void UpdateSessionReport()
        {
            var shown = sessionsGrid.Rows.Cast<DataGridViewRow>().Where(row => row.Visible)
                .Select(row => row.Tag as SessionSnapshot).Where(session => session != null).ToArray();
            if (sessionsGrid.Rows.Count == 0)
                sessionStatus.Text = "На сервере нет открытых сеансов. Список заполняется после получения событий подключения.";
            else if (shown.Length == 0)
                sessionStatus.Text = "У выбранных профилей нет открытых сеансов. Всего на сервере: " + sessionsGrid.Rows.Count + ".";
            else
                sessionStatus.Text = "Активны: " + shown.Count(s => s.Status == "active") +
                    " · Требуют проверки: " + shown.Count(s => s.Status != "active") + ". Обновлено " + DateTime.Now.ToString("T");
        }
    }
}
