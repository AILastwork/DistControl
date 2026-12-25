using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Xml;

namespace DistControl.CentralAdmin
{
    internal sealed partial class MainForm
    {
        private sealed class HistoryRow
        {
            public string ClientId;
            public DateTime LocalDate;
            public string[] Values;
        }

        private static readonly string[] HistoryHeaders = { "Сотрудник", "Логин", "ПК", "Токен", "Концентратор",
            "Порт", "Начало UTC", "Конец UTC", "Длительность", "VPN", "Внешний IP", "Причина" };
        private List<HistoryRow> historyRows = new List<HistoryRow>();
        private readonly DataGridView historyGrid = NewGrid();
        private readonly TextBox historySearch = new TextBox { Width = 205, AccessibleName = "Поиск по токену, ПК или пользователю" };
        private readonly ComboBox historySource = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList,
            Width = 164, AccessibleName = "Источник записей" };
        private readonly Label historyResult = new Label { Dock = DockStyle.Bottom, Height = 25, TextAlign = System.Drawing.ContentAlignment.MiddleLeft };
        private List<TokenSession> logSessions = new List<TokenSession>();
        private HashSet<string> loadedLogProfiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private bool historyLoading;
        private bool loadedSessionHistory;
        private bool AgentJournalSelected { get { return historySource.SelectedIndex == 1; } }
        private readonly DateTimePicker historyFrom = HistoryDate();
        private readonly DateTimePicker historyTo = HistoryDate();

        private static DateTimePicker HistoryDate()
        {
            return new DateTimePicker { Format = DateTimePickerFormat.Short, Width = 120,
                ShowCheckBox = true, Checked = false };
        }

        private readonly TabPage historyPage = new TabPage("Использование токенов");

        private TabPage BuildHistoryPage()
        {
            var bar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 6, 0, 1) };
            var load = new Button { Text = "Загрузить", AutoSize = true };
            var export = new Button { Text = "Excel", AutoSize = true };
            var reset = new Button { Text = "Сбросить", AutoSize = true };
            var searchLabel = new Label { Text = "Поиск", AutoSize = true, Margin = new Padding(3, 7, 3, 0) };
            historySource.Items.AddRange(new object[] { "Сеансы на сервере", "Журнал агента" });
            historySource.SelectedIndex = 0;
            foreach (string header in HistoryHeaders) historyGrid.Columns.Add(header, header);
            historyGrid.Columns[3].Width = 190;
            historyGrid.Columns[6].Width = historyGrid.Columns[7].Width = 145;
            historySearch.TextChanged += delegate { FilterHistory(); };
            historyFrom.ValueChanged += delegate { FilterHistory(); };
            historyTo.ValueChanged += delegate { FilterHistory(); };
            historySource.SelectedIndexChanged += async delegate { FilterHistory(); await LoadMissingHistoryAsync(); };
            reset.Click += async delegate
            {
                historySearch.Clear();
                historyFrom.Checked = historyTo.Checked = false;
                SetJournalProfiles(new string[0]);
                FilterHistory();
                await LoadMissingHistoryAsync();
            };
            load.Click += async delegate
            {
                if (AgentJournalSelected) await RefreshLogsAsync();
                else await LoadHistoryAsync();
            };
            export.Click += async delegate
            {
                DataGridView grid = AgentJournalSelected ? logsGrid : historyGrid;
                if (grid.Rows.Count == 0) { SetOperationResult("Загрузите записи для экспорта."); return; }
                using (var dialog = new SaveFileDialog { Filter = "Excel (*.xlsx)|*.xlsx", FileName = "DistControl.xlsx" })
                {
                    if (dialog.ShowDialog(this) != DialogResult.OK) return;
                    var columns = grid.Columns.Cast<DataGridViewColumn>().Where(c => c.Visible).OrderBy(c => c.DisplayIndex).ToArray();
                    var headers = columns.Select(c => c.HeaderText).ToArray();
                    var values = grid.Rows.Cast<DataGridViewRow>().Select(r => columns
                        .Select(c => Convert.ToString(r.Cells[c.Index].Value)).ToArray()).ToList();
                    string path = dialog.FileName;
                    try { await Task.Run(() => WriteWorkbookWithHeaders(path, headers, values)); }
                    catch (Exception error) { ShowError(error); }
                }
            };
            var dates = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
            dates.Controls.AddRange(new Control[] { new Label { Text = "С даты", AutoSize = true, Margin = new Padding(3, 7, 3, 0) },
                historyFrom, new Label { Text = "по", AutoSize = true, Margin = new Padding(3, 7, 3, 0) },
                historyTo, reset, export });
            bar.Controls.AddRange(new Control[] { historySource, load, JournalFilterButton(), searchLabel, historySearch });
            var grids = new Panel { Dock = DockStyle.Fill };
            grids.Controls.Add(historyGrid);
            grids.Controls.Add(logsGrid);
            historyPage.Controls.Add(grids);
            historyPage.Controls.Add(historyResult);
            historyPage.Controls.Add(dates);
            historyPage.Controls.Add(bar);
            FilterHistory();
            return historyPage;
        }

        private async Task LoadMissingHistoryAsync()
        {
            if (api == null || activeSection != Section.Tokens || tokenTabs.SelectedTab != historyPage) return;
            // A tab selection can fire while WinForms is still creating its controls.
            await Task.Yield();
            if (IsDisposed || Disposing || api == null || historyLoading ||
                activeSection != Section.Tokens || tokenTabs.SelectedTab != historyPage) return;
            if (AgentJournalSelected)
            {
                if (clients.Any(c => InJournalScope(c.Id) && !loadedLogProfiles.Contains(c.Id)))
                    await RefreshLogsAsync();
            }
            else if (!loadedSessionHistory) await LoadHistoryAsync();
        }

        private async Task LoadHistoryAsync()
        {
            CentralApi source = api;
            if (source == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
            if (historyLoading) return;
            historyLoading = true;
            historyResult.Text = "Загрузка сеансов…";
            try
            {
                var profiles = clients.ToDictionary(c => c.Id);
                var rows = await Task.Run(() => ReadHistory(source, profiles));
                if (!IsDisposed && source == api)
                {
                    historyRows = rows;
                    loadedSessionHistory = true;
                    FilterHistory();
                }
            }
            catch (Exception error) { if (!IsDisposed && source == api) ShowError(error); }
            finally
            {
                historyLoading = false;
                if (!IsDisposed) UpdateHistoryReport();
            }
            if (!IsDisposed && (AgentJournalSelected || source != api)) await LoadMissingHistoryAsync();
        }

        private bool MatchesUsageFilter(string clientId, DateTime? date, params string[] values)
        {
            if (!InJournalScope(clientId)) return false;
            if (historyFrom.Checked && (!date.HasValue || date.Value.Date < historyFrom.Value.Date)) return false;
            if (historyTo.Checked && (!date.HasValue || date.Value.Date > historyTo.Value.Date)) return false;
            string[] terms = historySearch.Text.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
            return terms.All(term => values.Any(value => (value ?? "").IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0));
        }

        private void FilterHistory()
        {
            historyGrid.Visible = !AgentJournalSelected;
            logsGrid.Visible = AgentJournalSelected;
            if (AgentJournalSelected)
            {
                CaptureGridLayout(logsGrid, "logs");
                logsGrid.DataSource = logSessions.Where(session =>
                    MatchesUsageFilter(session.ClientId, session.Connected ?? session.Disconnected,
                        session.Employee, session.User, session.Computer, session.Token, session.Endpoint,
                        session.Product, session.Network, session.Status)).Select(session => new
                {
                    Сотрудник = session.Employee,
                    Учётная_запись = session.User,
                    Компьютер = session.Computer,
                    Токен = session.Token,
                    Endpoint = session.Endpoint,
                    Подключён = SessionTime(session.Connected),
                    Отключён = SessionTime(session.Disconnected),
                    Длительность = SessionDuration(session),
                    Сеть = session.Network,
                    Состояние = session.Status
                }).ToList();
                FormatGrid(logsGrid, "logs");
            }
            else
            {
                historyGrid.Rows.Clear();
                foreach (var row in historyRows)
                {
                    var values = row.Values.Concat(new[] { row.Values[4] + "." + row.Values[5] }).ToArray();
                    if (MatchesUsageFilter(row.ClientId, row.LocalDate, values)) historyGrid.Rows.Add(row.Values);
                }
            }
            UpdateHistoryReport();
        }

        private void UpdateHistoryReport()
        {
            if (historyLoading) return;
            int shown = AgentJournalSelected ? logsGrid.Rows.Count : historyGrid.Rows.Count;
            int loaded = AgentJournalSelected ? logSessions.Count(row => InJournalScope(row.ClientId)) :
                historyRows.Count(row => InJournalScope(row.ClientId));
            historyResult.Text = "Показано " + shown + " из " + loaded + " загруженных записей   ·   " +
                (journalProfiles.Count == 0 ? "Все профили" : "Профилей в фильтре " + journalProfiles.Count);
            if (AgentJournalSelected && clients.Any(c => InJournalScope(c.Id) && !loadedLogProfiles.Contains(c.Id)))
                historyResult.Text += "   ·   Журнал для части профилей ещё не загружен.";
            else if (!AgentJournalSelected && !loadedSessionHistory)
                historyResult.Text += "   ·   Сеансы ещё не загружены.";
            else if (loaded == 0)
                historyResult.Text += "   ·   Сервер не вернул записей для выбранных профилей.";
            else if (shown == 0)
                historyResult.Text += "   ·   Проверьте даты и строку поиска.";
        }

        private static List<HistoryRow> ReadHistory(CentralApi source, Dictionary<string, ClientSummary> profiles)
        {
            var events = new List<SessionSnapshot>();
            while (true)
            {
                var page = source.Json<List<SessionSnapshot>>("GET", "/api/v1/admin/session-history?offset=" + events.Count, null);
                events.AddRange(page);
                if (page.Count < 500) break;
            }
            var names = new Dictionary<string,string>();
            var rows = new List<HistoryRow>();
            foreach (var group in events.GroupBy(e => e.SessionId))
            {
                var start = group.FirstOrDefault(e => e.Operation == "start");
                if (start == null) continue;
                var stop = group.Where(e => e.Operation == "stop").OrderByDescending(e => e.Sequence).FirstOrDefault();
                ClientSummary profile;
                profiles.TryGetValue(start.ClientId, out profile);
                string login = profile == null ? "" : profile.UserName;
                if (!names.ContainsKey(login)) names[login] = login.Length == 0 ? "" : ResolveEmployeeName(login);
                var begin = DateTimeOffset.Parse(start.EventUtc, CultureInfo.InvariantCulture);
                var end = stop == null ? begin : DateTimeOffset.Parse(stop.EventUtc, CultureInfo.InvariantCulture);
                rows.Add(new HistoryRow { ClientId = start.ClientId, LocalDate = begin.LocalDateTime.Date, Values = new[] {
                    names[login], login, profile == null ? start.ClientId : profile.MachineName,
                    String.IsNullOrEmpty(start.Nickname) ? start.Model : start.Nickname, start.HubId, start.UsbPort.ToString(),
                    begin.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss"), stop == null ? "" : end.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss"),
                    stop == null || end < begin ? "" : (end - begin).ToString("c"), start.Vpn, start.PublicIp,
                    stop == null ? "Нет события завершения" : stop.Reason } });
            }
            return rows.OrderByDescending(r => r.Values[6], StringComparer.Ordinal).ToList();
        }

        private static void WriteWorkbook(string path, List<string[]> rows)
        {
            WriteWorkbookWithHeaders(path, HistoryHeaders, rows);
        }

        private static void WriteWorkbookWithHeaders(string path, string[] headers, List<string[]> rows)
        {
            string temp = path + "." + Guid.NewGuid().ToString("N");
            try
            {
                using (var zip = ZipFile.Open(temp, ZipArchiveMode.Create))
                {
                    using (var text = new StreamWriter(zip.CreateEntry("[Content_Types].xml").Open()))
                        text.Write("<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'><Default Extension='rels' ContentType='application/vnd.openxmlformats-package.relationships+xml'/><Override PartName='/xl/workbook.xml' ContentType='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml'/><Override PartName='/xl/worksheets/sheet1.xml' ContentType='application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml'/></Types>");
                    const string rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
                    const string sheet = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
                    using (var text = new StreamWriter(zip.CreateEntry("_rels/.rels").Open()))
                        text.Write("<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'><Relationship Id='r1' Type='" + rel + "/officeDocument' Target='xl/workbook.xml'/></Relationships>");
                    using (var text = new StreamWriter(zip.CreateEntry("xl/_rels/workbook.xml.rels").Open()))
                        text.Write("<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'><Relationship Id='r1' Type='" + rel + "/worksheet' Target='worksheets/sheet1.xml'/></Relationships>");
                    using (var text = new StreamWriter(zip.CreateEntry("xl/workbook.xml").Open()))
                        text.Write("<workbook xmlns='" + sheet + "' xmlns:r='" + rel + "'><sheets><sheet name='Использование' sheetId='1' r:id='r1'/></sheets></workbook>");
                    using (var stream = zip.CreateEntry("xl/worksheets/sheet1.xml").Open())
                    using (var xml = XmlWriter.Create(stream))
                    {
                        xml.WriteStartElement("worksheet", sheet);
                        xml.WriteStartElement("sheetData", sheet);
                        foreach (var row in new[] { headers }.Concat(rows))
                        {
                            xml.WriteStartElement("row", sheet);
                            foreach (string value in row)
                            {
                                xml.WriteStartElement("c", sheet);
                                xml.WriteAttributeString("t", "inlineStr");
                                xml.WriteStartElement("is", sheet);
                                xml.WriteElementString("t", sheet, value);
                                xml.WriteEndElement();
                                xml.WriteEndElement();
                            }
                            xml.WriteEndElement();
                        }
                        xml.WriteEndElement();
                        xml.WriteEndElement();
                    }
                }
                if (File.Exists(path)) File.Replace(temp, path, null);
                else File.Move(temp, path);
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }
    }
}
