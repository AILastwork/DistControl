using System;
using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using System.Drawing;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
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

    private static void ShowSection(Form form, string section)
    {
        var method = Window.GetMethod("ShowSection", Instance);
        object value = Enum.Parse(method.GetParameters()[0].ParameterType, section);
        method.Invoke(form, new[] { value });
    }

    private static void TestLayout(string path, bool reopen)
    {
        using (var form = (Form)Activator.CreateInstance(Window))
        {
            Window.GetField("settingsPath", Instance).SetValue(form, path);
            if (reopen) Invoke(form, "LoadSettings");
            ShowSection(form, "Computers");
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
            form.Show();
            Application.DoEvents();
            grid.CurrentCell = grid.Rows[91].Cells[1];
            grid.Rows[91].Selected = true;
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

            var identity = (Label)Window.GetField("clientIdentity", Instance).GetValue(form);
            if (!identity.Text.Contains("profile91") || !identity.Text.Contains("PC45"))
                throw new Exception("The card does not identify the selected PC and profile.");
            var search = (TextBox)Window.GetField("clientSearch", Instance).GetValue(form);
            search.Text = "PC49 profile99";
            if (grid.Rows.Count != 1 || Convert.ToString(grid.Rows[0].Cells["Id"].Value) != "id99" ||
                grid.CurrentRow != null)
                throw new Exception("Filtering must not silently change the target of a computer action.");
            search.Clear();
            var state = (ComboBox)Window.GetField("clientFilter", Instance).GetValue(form);
            state.SelectedIndex = 1;
            if (grid.Rows.Count != 0)
                throw new Exception("A computer with a live profile was marked offline.");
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
        var request = (SearchRequest)picker.GetMethod("EmployeeSearchRequest", flags)
            .Invoke(null, new object[] { "DC=example,DC=test", "Никитин*" });
        if (request.DistinguishedName != "DC=example,DC=test" || request.Scope != SearchScope.Subtree ||
            request.SizeLimit != 101 || !request.Attributes.Contains("objectSid") ||
            !((string)request.Filter).Contains(@"(sn=*Никитин\2a*)"))
            throw new Exception("LDAP must search the domain context with bounded, escaped criteria and request the owner SID.");

        const string profileSid = "S-1-5-21-10-20-30-1002";
        var registrations = new[] {
            new ClientSummary { MachineName = "PC1", ProfileSid = profileSid },
            new ClientSummary { MachineName = "PC2", UserName = @"LAB\legacy" },
            new ClientSummary { MachineName = "PC3", UserName = @"OTHER\legacy" },
            new ClientSummary { MachineName = "PC4", UserName = @"LAB\legacy", ProfileSid = "S-1-5-21-10-20-30-1003" },
            new ClientSummary { MachineName = "PC5", UserName = "legacy" }
        };
        var listComputers = picker.GetMethod("ComputersForProfile", flags);
        var confirmed = (string[])listComputers.Invoke(null, new object[] { registrations, profileSid, @"LAB\legacy" });
        var unconfirmed = (string[])listComputers.Invoke(null, new object[] { registrations, profileSid, null });
        if (!confirmed.SequenceEqual(new[] { "PC1", "PC2" }) || !unconfirmed.SequenceEqual(new[] { "PC1" }))
            throw new Exception("A legacy agent requires a confirmed full account. A registered SID must take priority.");
        string args = (string)picker.GetMethod("EditorArguments", flags).Invoke(null,
            new object[] { "PC2", "S-1-5-21-10-20-30-1002", true });
        if (args != "--computer \"PC2\" --target-user \"S-1-5-21-10-20-30-1002\" --add-vpn")
            throw new Exception("VPN creation must preserve the chosen computer and owner SID.");
    }

    private static void TestWorkspace(string path)
    {
        using (var form = (Form)Activator.CreateInstance(Window))
        {
            Window.GetField("settingsPath", Instance).SetValue(form, path);
            form.Show();
            Application.DoEvents();
            var footer = (StatusStrip)Window.GetField("statusStrip", Instance).GetValue(form);
            if (!footer.Items.Cast<ToolStripItem>().Any(item => item.Text == "Этот ПК  " + Environment.MachineName))
                throw new Exception("The console footer must label the local computer separately from the Windows account.");
            var title = (Label)Window.GetField("sectionHeading", Instance).GetValue(form);
            var views = (Panel)Window.GetField("workspace", Instance).GetValue(form);
            string[] names = { "Overview", "Computers", "Tokens", "Requests", "Updates", "Server" };
            string[] labels = { "Обзор", "Компьютеры", "Токены", "Заявки", "Обновления", "Сервер" };
            if (views.Controls.Count != names.Length || title.Text != labels[0])
                throw new Exception("The console must start in a workspace with six sections.");
            for (int i = 0; i < names.Length; i++)
            {
                ShowSection(form, names[i]);
                if (title.Text != labels[i] || views.Controls.Cast<Control>().Count(view => view.Visible) != 1)
                    throw new Exception("Sidebar navigation must show exactly one labelled workspace.");
            }
            var tokenTabs = (TabControl)Window.GetField("tokenTabs", Instance).GetValue(form);
            var usage = (TabPage)Window.GetField("historyPage", Instance).GetValue(form);
            var countdown = (Timer)Window.GetField("countdown", Instance).GetValue(form);
            ShowSection(form, "Tokens");
            tokenTabs.SelectedIndex = 0;
            if (!countdown.Enabled) throw new Exception("Active tokens stopped updating after navigation.");
            tokenTabs.SelectedTab = usage;
            if (countdown.Enabled) throw new Exception("The countdown should run only on the active sessions screen.");
            var source = (ComboBox)Window.GetField("historySource", Instance).GetValue(form);
            var serverHistory = (DataGridView)Window.GetField("historyGrid", Instance).GetValue(form);
            var agentJournal = (DataGridView)Window.GetField("logsGrid", Instance).GetValue(form);
            source.SelectedIndex = 1;
            if (!agentJournal.Visible || serverHistory.Visible) throw new Exception("The source selector did not switch to the agent journal.");
            source.SelectedIndex = 0;
            if (!serverHistory.Visible || agentJournal.Visible) throw new Exception("The source selector did not switch to server sessions.");
            var filters = Window.GetMethod("MatchesUsageFilter", Instance);
            var search = (TextBox)Window.GetField("historySearch", Instance).GetValue(form);
            var from = (DateTimePicker)Window.GetField("historyFrom", Instance).GetValue(form);
            var to = (DateTimePicker)Window.GetField("historyTo", Instance).GetValue(form);
            search.Text = "Петров PC2";
            from.Value = new DateTime(2026, 6, 10);
            to.Value = new DateTime(2026, 6, 11);
            from.Checked = to.Checked = true;
            var values = new[] { "Петров Иван", "PC2", "Токен" };
            if (!(bool)filters.Invoke(form, new object[] { "p2", new DateTime(2026, 6, 11, 23, 59, 59), values }) ||
                (bool)filters.Invoke(form, new object[] { "p2", new DateTime(2026, 6, 12), values }) ||
                (bool)filters.Invoke(form, new object[] { "p2", new DateTime(2026, 6, 11), new[] { "Иванов", "PC2" } }))
                throw new Exception("Usage search must honor all terms and include the final day.");
        }
    }

    private static void TestVpnCredentialFrame()
    {
        var transport = typeof(ClientSummary).Assembly.GetType("DistControl.Shared.RemoteVpn", true);
        var decode = transport.GetMethod("ReadRequest", BindingFlags.Static | BindingFlags.NonPublic);
        var fields = new[] { "VPN Лаборатория", "test-shared-key", "test-login", "test-password" };
        using (var frame = new MemoryStream())
        using (var writer = new BinaryWriter(frame))
        {
            var payload = Encoding.UTF8.GetBytes(String.Join("\0", fields));
            writer.Write(payload.Length);
            writer.Write(payload);
            frame.Position = 0;
            var parsed = (string[])decode.Invoke(null, new object[] { frame });
            if (!parsed.SequenceEqual(fields)) throw new Exception("Windows VPN request did not preserve credential fields.");

            frame.SetLength(0);
            frame.Position = 0;
            writer.Write(8192);
            frame.Position = 0;
            try { decode.Invoke(null, new object[] { frame }); }
            catch (TargetInvocationException error)
            {
                if (error.GetBaseException() is InvalidDataException) return;
                throw;
            }
            throw new Exception("The VPN endpoint accepted an oversized frame.");
        }
    }

    private static void TestLegacyProfileActions(string path)
    {
        const string userSid = "S-1-5-21-10-20-30-1002";
        var picker = typeof(ClientSummary).Assembly.GetType("DistControl.CentralAdmin.ProfilePicker", true);
        var resolve = picker.GetMethod("ResolveEditorSid", BindingFlags.Static | BindingFlags.NonPublic);
        int calls = 0;
        Func<string, SecurityIdentifier> lookup = account =>
        {
            if (account != @"LAB\legacy") throw new Exception("Only the explicitly selected account can be resolved.");
            calls++;
            return new SecurityIdentifier(userSid);
        };
        if ((string)resolve.Invoke(null, new object[] { userSid, @"LAB\legacy", lookup }) != userSid || calls != 0 ||
            (string)resolve.Invoke(null, new object[] { "", @"LAB\legacy", lookup }) != userSid || calls != 1)
            throw new Exception("Registered SIDs must win. A legacy profile requires resolution of the selected domain account.");
        foreach (object[] input in new[] {
            new object[] { "", "legacy", lookup },
            new object[] { "invalid", @"LAB\legacy", lookup }
        })
        {
            bool refused = false;
            try { resolve.Invoke(null, input); }
            catch (TargetInvocationException error) { refused = error.GetBaseException() is InvalidDataException; }
            if (!refused || calls != 1)
                throw new Exception("An unqualified account or invalid stored SID must never be guessed.");
        }

        using (var form = (Form)Activator.CreateInstance(Window))
        {
            Window.GetField("settingsPath", Instance).SetValue(form, path);
            var apiField = Window.GetField("api", Instance);
            apiField.SetValue(form, Activator.CreateInstance(apiField.FieldType, true));
            var clients = (List<ClientSummary>)Window.GetField("clients", Instance).GetValue(form);
            var grid = (DataGridView)Window.GetField("clientsGrid", Instance).GetValue(form);
            grid.BindingContext = new BindingContext();
            clients.Add(new ClientSummary { Id = "legacy", MachineName = "PC1", UserName = @"LAB\legacy" });
            ShowSection(form, "Computers");
            form.Show();
            Application.DoEvents();
            Invoke(form, "BindClientsGrid");
            Window.GetMethod("SelectClientRow", Instance).Invoke(form, new object[] { "legacy" });
            var edit = (Button)Window.GetField("editClient", Instance).GetValue(form);
            var history = (Button)Window.GetField("clientHistory", Instance).GetValue(form);
            if (!edit.Enabled || !history.Enabled)
                throw new Exception("An older agent must get usable actions and an explanation, even without a registered SID.");
            foreach (var action in new[] { edit, history })
            {
                if (!SystemInformation.HighContrast &&
                    (action.BackColor.GetBrightness() < 0.8f || action.ForeColor.GetBrightness() > 0.3f))
                    throw new Exception("Profile actions need dark text on a light background.");
                action.Enabled = false;
                if (!SystemInformation.HighContrast && action.BackColor.GetBrightness() < 0.8f)
                    throw new Exception("Disabled profile actions must keep a light background.");
            }
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindow(string className, string windowName);

    [DllImport("user32.dll")]
    private static extern IntPtr GetWindow(IntPtr handle, uint command);

    [DllImport("user32.dll")]
    private static extern bool PostMessage(IntPtr handle, uint message, IntPtr wParam, IntPtr lParam);

    private static Task<string> ServePolicyResponse(TcpListener listener, string body)
    {
        return Task.Run(delegate
        {
            using (var connection = listener.AcceptTcpClient())
            using (var stream = connection.GetStream())
            using (var reader = new StreamReader(stream, Encoding.ASCII))
            {
                stream.ReadTimeout = 5000;
                string request = reader.ReadLine();
                string header;
                do { header = reader.ReadLine(); } while (!String.IsNullOrEmpty(header));
                byte[] payload = Encoding.UTF8.GetBytes(body);
                byte[] response = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                    payload.Length + "\r\nConnection: close\r\n\r\n");
                stream.Write(response, 0, response.Length);
                stream.Write(payload, 0, payload.Length);
                return request;
            }
        });
    }

    private static void TestDirectoryRegistrationSelection()
    {
        const string sid = "S-1-5-21-10-20-30-1002";
        var legacy = new ClientSummary { MachineName = "PC1", UserName = @"LAB\alice" };
        var another = new ClientSummary { MachineName = "PC1", UserName = @"OTHER\alice" };
        var registered = new ClientSummary { MachineName = "PC1", UserName = legacy.UserName, ProfileSid = sid };
        var match = Window.GetMethod("DirectoryRegistrations", BindingFlags.Static | BindingFlags.NonPublic);
        var matches = (ClientSummary[])match.Invoke(null, new object[] { new[] { legacy, another }, "PC1.lab.test", sid, legacy.UserName });
        if (matches.Single() != legacy)
            throw new Exception("Directory selection must use only the confirmed account for an older agent.");
        matches = (ClientSummary[])match.Invoke(null, new object[] { new[] { legacy, another, registered }, "PC1", sid, legacy.UserName });
        if (matches.Single() != registered)
            throw new Exception("The registered SID must take priority over an older account-only registration.");
    }

    private static void ClickAndReadNotice(Form form, Button button, string title, string expected)
    {
        var label = (Label)Window.GetField("operationLabel", Instance).GetValue(form);
        bool exactNotice = false;
        bool found = false;
        var elapsed = Stopwatch.StartNew();
        using (var timer = new Timer { Interval = 30 })
        {
            timer.Tick += delegate
            {
                IntPtr dialog = FindWindow("#32770", title);
                if (dialog == IntPtr.Zero || GetWindow(dialog, 4) != form.Handle)
                {
                    if (elapsed.Elapsed.TotalSeconds < 8) return;
                    IntPtr popup = GetWindow(form.Handle, 6); // Enabled popup owned by the form.
                    if (popup == IntPtr.Zero || popup == form.Handle) return;
                    found = true;
                    PostMessage(popup, 0x0010, IntPtr.Zero, IntPtr.Zero);
                    return;
                }
                found = true;
                exactNotice = label.Text.IndexOf(expected, StringComparison.OrdinalIgnoreCase) >= 0;
                PostMessage(dialog, 0x0010, IntPtr.Zero, IntPtr.Zero);
            };
            timer.Start();
            button.PerformClick();
            while (!found && elapsed.Elapsed.TotalSeconds < 8)
            {
                Application.DoEvents();
                System.Threading.Thread.Sleep(15);
            }
        }
        if (!found || !exactNotice)
            throw new Exception(button.Text + " did not respond with the expected result. " + label.Text);
    }

    private static void TestProfileActionClicks(string path)
    {
        using (var form = (Form)Activator.CreateInstance(Window))
        {
            Window.GetField("settingsPath", Instance).SetValue(form, path);
            var apiField = Window.GetField("api", Instance);
            object api = Activator.CreateInstance(apiField.FieldType, true);
            var clients = (List<ClientSummary>)Window.GetField("clients", Instance).GetValue(form);
            var grid = (DataGridView)Window.GetField("clientsGrid", Instance).GetValue(form);
            grid.BindingContext = new BindingContext();
            clients.Add(new ClientSummary { Id = "old-profile", MachineName = "PC1", UserName = "legacy" });
            clients.Add(new ClientSummary { Id = "offline-profile", MachineName = "PC2", UserName = @"LAB\alice",
                ProfileSid = "S-1-5-21-10-20-30-1001", Online = false });
            ShowSection(form, "Computers");
            form.Show();
            Application.DoEvents();
            Invoke(form, "BindClientsGrid");
            var choose = Window.GetMethod("SelectClientRow", Instance);
            var edit = (Button)Window.GetField("editClient", Instance).GetValue(form);
            var history = (Button)Window.GetField("clientHistory", Instance).GetValue(form);
            var connect = (Button)Window.GetField("connectButton", Instance).GetValue(form);

            connect.Enabled = false;
            choose.Invoke(form, new object[] { "old-profile" });
            ClickAndReadNotice(form, edit, "DistControl", "В регистрации нет SID");

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                string endpoint = "http://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port;
                apiField.FieldType.GetField("ServerUrl").SetValue(api, endpoint);
                apiField.SetValue(form, api);
                var received = ServePolicyResponse(listener, "[]");
                choose.Invoke(form, new object[] { "offline-profile" });
                ClickAndReadNotice(form, history, "История доступов", "Сервер пока не получил резервную копию");
                if (!received.Wait(3000) || received.Result != "GET /api/v1/admin/clients/offline-profile/policy-history HTTP/1.1")
                    throw new Exception("The history button must request server history for the selected offline profile.");
                if (connect.Enabled)
                    throw new Exception("Reading profile history must not release an unrelated operation's controls.");

                var payload = new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(new PolicyResponse
                {
                    ProfileSid = "S-1-5-21-10-20-30-1001",
                    Revision = "test",
                    PolicyJson = @"{""userAssignments"":[{""users"":[""LAB\\alice""],""allowedDevices"":[{""nickname"":""Token A""}]},
                        {""users"":[""OTHER\\alice""],""allowedDevices"":[{""nickname"":""Token B""}]}]}"
                });
                received = ServePolicyResponse(listener, payload);
                bool displayed = false;
                bool ownsRows = false;
                var elapsed = Stopwatch.StartNew();
                using (var timer = new Timer { Interval = 30 })
                {
                    timer.Tick += delegate
                    {
                        var preview = Application.OpenForms.Cast<Form>().FirstOrDefault(window =>
                            window.Text.StartsWith("Доступы на сервере · PC2", StringComparison.Ordinal));
                        if (preview == null || !preview.IsHandleCreated || !preview.Visible || displayed) return;
                        var rows = preview.Controls.OfType<DataGridView>().Single().Rows;
                        ownsRows = rows.Count == 1 && Convert.ToString(rows[0].Cells[0].Value) == "Token A";
                        displayed = true;
                        preview.BeginInvoke((Action)preview.Close);
                    };
                    timer.Start();
                    edit.PerformClick();
                    while (!displayed && elapsed.Elapsed.TotalSeconds < 8)
                    {
                        Application.DoEvents();
                        System.Threading.Thread.Sleep(15);
                    }
                }
                if (!displayed || !ownsRows || !received.Wait(3000) ||
                    received.Result != "GET /api/v1/admin/clients/offline-profile/policy HTTP/1.1")
                    throw new Exception("An offline profile must display only its own direct assignments from the server.");

            }
            finally { listener.Stop(); }
        }
    }

    private static void TestJournalLoadsForSelectedProfile(string path)
    {
        using (var form = (Form)Activator.CreateInstance(Window))
        {
            Window.GetField("settingsPath", Instance).SetValue(form, path);
            var clients = (List<ClientSummary>)Window.GetField("clients", Instance).GetValue(form);
            clients.Add(new ClientSummary { Id = "offline-profile", MachineName = "PC2" });
            var historyPage = Window.GetField("historyPage", Instance).GetValue(form);
            Window.GetMethod("ShowTokenView", Instance).Invoke(form, new[] { historyPage });
            var source = (ComboBox)Window.GetField("historySource", Instance).GetValue(form);
            source.SelectedIndex = 1;
            Window.GetMethod("SetJournalProfiles", Instance).Invoke(form, new object[] { new[] { "offline-profile" } });
            form.Show();
            Application.DoEvents();

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var apiField = Window.GetField("api", Instance);
                object api = Activator.CreateInstance(apiField.FieldType, true);
                apiField.FieldType.GetField("ServerUrl").SetValue(api,
                    "http://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port);
                apiField.SetValue(form, api);
                var journal = new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(new[] { new CentralLogRecord
                {
                    FileName = "audit-test.csv",
                    Text = "2026-12-25 09:00:00,alice,PC2,USE,hub.1,Token A,model,OK,test"
                }});
                var received = ServePolicyResponse(listener, journal);
                var loaded = (Task)Invoke(form, "LoadMissingHistoryAsync");
                var elapsed = Stopwatch.StartNew();
                while (!loaded.IsCompleted && elapsed.Elapsed.TotalSeconds < 8)
                {
                    Application.DoEvents();
                    System.Threading.Thread.Sleep(15);
                }
                var journalGrid = (DataGridView)Window.GetField("logsGrid", Instance).GetValue(form);
                if (!loaded.IsCompleted || loaded.IsFaulted || journalGrid.Rows.Count != 1 || !received.Wait(3000) ||
                    received.Result != "GET /api/v1/admin/logs?clientId=offline-profile&limit=5000 HTTP/1.1")
                    throw new Exception("The journal must automatically load records for the selected profile.");
            }
            finally { listener.Stop(); }
        }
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
            TestWorkspace(settings);
            TestLegacyProfileActions(settings);
            TestDirectoryRegistrationSelection();
            TestVpnCredentialFrame();
            if (Environment.OSVersion.Platform == PlatformID.Win32NT)
            {
                TestProfileActionClicks(settings);
                TestJournalLoadsForSelectedProfile(settings);
            }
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
