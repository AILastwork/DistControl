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
        private readonly TextBox historySearch = new TextBox { Width = 200 };
        private readonly DateTimePicker historyFrom = HistoryDate();
        private readonly DateTimePicker historyTo = HistoryDate();

        private static DateTimePicker HistoryDate()
        {
            return new DateTimePicker { Format = DateTimePickerFormat.Short, Width = 120,
                ShowCheckBox = true, Checked = false };
        }

        private readonly TabPage historyPage = new TabPage("Общий журнал");

        private TabPage BuildHistoryPage()
        {
            var page = historyPage;
            var bar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
            var load = new Button { Text = "Загрузить", AutoSize = true };
            var export = new Button { Text = "Excel", AutoSize = true };
            foreach (string header in HistoryHeaders) historyGrid.Columns.Add(header, header);
            historyGrid.Columns[6].Width = historyGrid.Columns[7].Width = 145;
            historySearch.TextChanged += delegate { FilterHistory(); };
            historyFrom.ValueChanged += delegate { FilterHistory(); };
            historyTo.ValueChanged += delegate { FilterHistory(); };
            load.Click += async delegate
            {
                CentralApi source = api;
                if (source == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
                load.Enabled = false;
                try
                {
                    var profiles = clients.ToDictionary(c => c.Id);
                    var rows = await Task.Run(() => ReadHistory(source, profiles));
                    if (IsDisposed || source != api) return;
                    historyRows = rows;
                    FilterHistory();
                }
                catch (Exception error) { ShowError(error); }
                finally { load.Enabled = true; }
            };
            export.Click += async delegate
            {
                using (var dialog = new SaveFileDialog { Filter = "Excel (*.xlsx)|*.xlsx", FileName = "DistControl.xlsx" })
                {
                    if (dialog.ShowDialog(this) != DialogResult.OK) return;
                    var values = historyGrid.Rows.Cast<DataGridViewRow>().Select(r => r.Cells.Cast<DataGridViewCell>()
                        .Select(c => Convert.ToString(c.Value)).ToArray()).ToList();
                    string path = dialog.FileName;
                    try { await Task.Run(() => WriteWorkbook(path, values)); }
                    catch (Exception error) { ShowError(error); }
                }
            };
            bar.Controls.AddRange(new Control[] { load, new Label { Text = "Поиск", AutoSize = true }, historySearch,
                new Label { Text = "С (местн.)", AutoSize = true }, historyFrom, new Label { Text = "по", AutoSize = true }, historyTo, export, JournalFilterButton() });
            page.Controls.Add(historyGrid);
            page.Controls.Add(bar);
            return page;
        }

        private void FilterHistory()
        {
            historyGrid.Rows.Clear();
            string search = historySearch.Text.Trim();
            foreach (var row in historyRows)
            {
                if (!InJournalScope(row.ClientId)) continue;
                if (historyFrom.Checked && row.LocalDate < historyFrom.Value.Date) continue;
                if (historyTo.Checked && row.LocalDate > historyTo.Value.Date) continue;
                if (search.Length > 0 && !String.Equals(row.Values[4] + "." + row.Values[5], search, StringComparison.OrdinalIgnoreCase) && !row.Values.Any(v => (v ?? "").IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0)) continue;
                historyGrid.Rows.Add(row.Values);
            }
            SetOperationResult("Общий журнал: " + historyGrid.Rows.Count + " из " + historyRows.Count);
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
                        text.Write("<workbook xmlns='" + sheet + "' xmlns:r='" + rel + "'><sheets><sheet name='Журнал UTC' sheetId='1' r:id='r1'/></sheets></workbook>");
                    using (var stream = zip.CreateEntry("xl/worksheets/sheet1.xml").Open())
                    using (var xml = XmlWriter.Create(stream))
                    {
                        xml.WriteStartElement("worksheet", sheet);
                        xml.WriteStartElement("sheetData", sheet);
                        foreach (var row in new[] { HistoryHeaders }.Concat(rows))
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
