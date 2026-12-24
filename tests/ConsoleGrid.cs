using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Windows.Forms;
using DistControl.CentralAdmin;

internal static class ConsoleGrid
{
    private const BindingFlags Instance = BindingFlags.NonPublic | BindingFlags.Instance;
    private static readonly Type Window = typeof(ClientSummary).Assembly.GetType("DistControl.CentralAdmin.MainForm", true);

    private static object Invoke(Form form, string method)
    {
        return Window.GetMethod(method, Instance).Invoke(form, null);
    }

    private static void TestLayout(string path, bool reopen)
    {
        using (var form = (Form)Activator.CreateInstance(Window))
        {
            Window.GetField("settingsPath", Instance).SetValue(form, path);
            if (reopen) Invoke(form, "LoadSettings");
            var clients = (List<ClientSummary>)Window.GetField("clients", Instance).GetValue(form);
            var grid = (DataGridView)Window.GetField("clientsGrid", Instance).GetValue(form);
            grid.BindingContext = new BindingContext();
            for (int i = 0; i < 200; i++)
                clients.Add(new ClientSummary { Id = "id" + i, MachineName = "PC" + (i / 2),
                    UserName = "profile" + i, Online = i % 2 == 0 });
            Invoke(form, "BindClientsGrid");
            if (grid.Rows.Count != 200 || grid.Columns["Id"].Visible)
                throw new Exception("T041: client grid collapsed distinct profiles or exposed internal ID");
            if (!reopen)
            {
                grid.Columns[1].Width = 213;
                grid.Columns[2].DisplayIndex = 0;
            }
            grid.CurrentCell = grid.Rows[91].Cells[1];
            form.Show();
            Application.DoEvents();
            grid.HorizontalScrollingOffset = 250;
            int horizontal = grid.HorizontalScrollingOffset;
            int firstRow = grid.FirstDisplayedScrollingRowIndex;
            for (int i = 0; i < 3; ++i)
            {
                clients.Reverse();
                Invoke(form, "BindClientsGrid");
                if (grid.CurrentRow == null || Convert.ToString(grid.CurrentRow.Cells["Id"].Value) != "id91")
                    throw new Exception("T041: profile selection lost on refresh");
                if (((ClientSummary)Invoke(form, "SelectedClient")).UserName != "profile91")
                    throw new Exception("T041: editor target changed on refresh");
                if (grid.Columns[1].Width != 213 || grid.Columns[2].DisplayIndex != 0 || form.UseWaitCursor)
                    throw new Exception("T049: column layout or idle cursor changed");
                if (grid.HorizontalScrollingOffset != horizontal || grid.FirstDisplayedScrollingRowIndex != firstRow)
                    throw new Exception("T049: viewport moved during refresh");
            }
            if (!reopen) Invoke(form, "SaveSettings");
        }
    }

    private static void TestCheckedProfiles(string path)
    {
        using (var form = (Form)Activator.CreateInstance(Window))
        {
            Window.GetField("settingsPath", Instance).SetValue(form, path);
            var clients = (List<ClientSummary>)Window.GetField("clients", Instance).GetValue(form);
            var grid = (DataGridView)Window.GetField("updateClientsGrid", Instance).GetValue(form);
            var marks = (HashSet<string>)Window.GetField("checkedUpdates", Instance).GetValue(form);
            grid.BindingContext = new BindingContext();
            clients.Add(new ClientSummary { Id = "alice", MachineName = "PC1", UserName = "alice" });
            clients.Add(new ClientSummary { Id = "bob", MachineName = "PC1", UserName = "bob" });
            marks.Add("bob");
            for (int i = 0; i < 2; i++)
            {
                Invoke(form, "BindUpdateClientsGrid");
                foreach (DataGridViewRow row in grid.Rows)
                    if (Convert.ToBoolean(row.Cells["DistControlMark"].Value) != (Convert.ToString(row.Cells["Id"].Value) == "bob"))
                        throw new Exception("The update checkbox followed the row instead of the profile.");
                var selected = (List<ClientSummary>)Invoke(form, "SelectedUpdateClients");
                if (selected.Count != 1 || selected[0].Id != "bob") throw new Exception("Wrong target for batch update.");
                clients.Reverse();
            }
        }
        var picker = typeof(ClientSummary).Assembly.GetType("DistControl.CentralAdmin.ProfilePicker", true);
        var flags = BindingFlags.Static | BindingFlags.NonPublic;
        string filter = (string)picker.GetMethod("EscapeFilter", flags).Invoke(null, new object[] { "Иванов*(x)\\" });
        if (filter != @"Иванов\2a\28x\29\5c") throw new Exception("AD search filters must preserve names and escape special characters.");
        string args = (string)picker.GetMethod("EditorArguments", flags).Invoke(null,
            new object[] { "PC2", "S-1-5-21-10-20-30-1002", true });
        if (args != "--computer \"PC2\" --target-user \"S-1-5-21-10-20-30-1002\" --add-vpn")
            throw new Exception("VPN creation must preserve the chosen computer and owner SID.");
    }

    [STAThread]
    public static void Main()
    {
        string root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            string settings = Path.Combine(root, "settings.json");
            TestLayout(settings, false);
            if (!File.Exists(settings)) throw new Exception("T049: settings not persisted");
            TestLayout(settings, true);
            TestCheckedProfiles(settings);
            string book = Path.Combine(root, "history.xlsx");
            Window.GetMethod("WriteWorkbook", BindingFlags.Static | BindingFlags.NonPublic).Invoke(null,
                new object[] { book, new List<string[]> { new[] { "=1+1", "Тест & <данные>" } } });
            using (var archive = System.IO.Compression.ZipFile.OpenRead(book))
            using (var stream = archive.GetEntry("xl/worksheets/sheet1.xml").Open())
            {
                var xml = new System.Xml.XmlDocument();
                xml.Load(stream);
                if (xml.GetElementsByTagName("f").Count != 0 || !xml.InnerText.Contains("=1+1") ||
                    !xml.InnerText.Contains("Тест & <данные>") || xml.GetElementsByTagName("row").Count != 2)
                    throw new Exception("Invalid workbook export");
            }
            Console.WriteLine("T041 T049: 200 profiles, three reorderings, settings reload");
        }
        finally { Directory.Delete(root, true); }
    }
}
