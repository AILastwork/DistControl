using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.DirectoryServices.ActiveDirectory;
using System.DirectoryServices.Protocols;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DistControl.CentralAdmin
{
    internal static class ProfilePicker
    {
        [DllImport("user32.dll")]
        private static extern bool IsIconic(IntPtr window);
        [DllImport("user32.dll")]
        private static extern bool ShowWindowAsync(IntPtr window, int command);
        [DllImport("user32.dll")]
        private static extern bool SetForegroundWindow(IntPtr window);

        private sealed class Employee
        {
            internal string Name, Login, Sid;
            public override string ToString() { return Name + " · " + Login; }
        }

        internal static string EscapeFilter(string value)
        {
            return value.Replace(@"\", @"\5c").Replace("*", @"\2a").Replace("(", @"\28")
                .Replace(")", @"\29").Replace("\0", @"\00");
        }

        internal static SearchRequest EmployeeSearchRequest(string namingContext, string query)
        {
            string term = EscapeFilter(query);
            return new SearchRequest(namingContext,
                "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=" + term +
                ")(userPrincipalName=" + term + ")(displayName=*" + term + "*)(sn=*" + term +
                "*)(givenName=*" + term + "*)))", SearchScope.Subtree, "displayName", "sAMAccountName", "objectSid")
            {
                SizeLimit = 101,
                TimeLimit = TimeSpan.FromSeconds(6)
            };
        }

        private static List<Employee> Search(string query)
        {
            string domain = null;
            int slash = query.IndexOf('\\');
            if (slash >= 0)
            {
                domain = query.Substring(0, slash);
                if (domain.Length == 0 || domain.Any(c => !Char.IsLetterOrDigit(c) && c != '-' && c != '.'))
                    throw new ArgumentException("Проверьте имя домена.");
                query = query.Substring(slash + 1).Trim();
                if (query.Length == 0) throw new ArgumentException("Укажите логин после имени домена.");
            }
            using (var directory = domain == null ? Domain.GetCurrentDomain() :
                Domain.GetDomain(new DirectoryContext(DirectoryContextType.Domain, domain)))
            using (var controller = directory.FindDomainController())
            using (var ldap = new LdapConnection(new LdapDirectoryIdentifier(controller.Name)))
            {
                ldap.AuthType = AuthType.Negotiate;
                ldap.Timeout = TimeSpan.FromSeconds(10);
                ldap.SessionOptions.ProtocolVersion = 3;
                ldap.SessionOptions.Signing = true;
                ldap.SessionOptions.Sealing = true;
                ldap.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
                ldap.Bind();

                var root = (SearchResponse)ldap.SendRequest(
                    new SearchRequest("", "(objectClass=*)", SearchScope.Base, "defaultNamingContext"));
                var context = root.Entries.Count == 1 ? root.Entries[0].Attributes["defaultNamingContext"] : null;
                if (context == null || context.Count != 1 || String.IsNullOrWhiteSpace(Convert.ToString(context[0])))
                    throw new InvalidOperationException("Контроллер домена не вернул корень каталога Active Directory.");

                SearchResponse response;
                try { response = (SearchResponse)ldap.SendRequest(EmployeeSearchRequest(Convert.ToString(context[0]), query)); }
                catch (DirectoryOperationException error)
                {
                    if (error.Response == null || error.Response.ResultCode != ResultCode.SizeLimitExceeded) throw;
                    throw new InvalidOperationException("Слишком много результатов. Уточните ФИО или логин.", error);
                }
                if (response.Entries.Count > 100)
                    throw new InvalidOperationException("Слишком много результатов. Уточните ФИО или логин.");

                var employees = new List<Employee>();
                foreach (SearchResultEntry entry in response.Entries)
                {
                    var sidAttribute = entry.Attributes["objectSid"];
                    var loginAttribute = entry.Attributes["sAMAccountName"];
                    if (sidAttribute == null || sidAttribute.Count != 1 ||
                        loginAttribute == null || loginAttribute.Count != 1) continue;
                    var sid = new SecurityIdentifier((byte[])sidAttribute.GetValues(typeof(byte[]))[0], 0);
                    if (!sid.IsAccountSid()) continue;
                    string login = Convert.ToString(loginAttribute[0]);
                    var names = entry.Attributes["displayName"];
                    employees.Add(new Employee { Sid = sid.Value, Login = login,
                        Name = names == null || names.Count == 0 ? login : Convert.ToString(names[0]) });
                }
                return employees.OrderBy(employee => employee.Name).ToList();
            }
        }

        internal static string[] ComputersForProfile(IEnumerable<ClientSummary> clients, string sid, string confirmedAccount)
        {
            return clients.Where(client => String.IsNullOrWhiteSpace(client.ProfileSid)
                    ? !String.IsNullOrEmpty(confirmedAccount) &&
                        String.Equals(client.UserName, confirmedAccount, StringComparison.OrdinalIgnoreCase)
                    : String.Equals(client.ProfileSid, sid, StringComparison.OrdinalIgnoreCase))
                .Select(client => client.MachineName).Where(name => !String.IsNullOrWhiteSpace(name))
                .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(name => name).ToArray();
        }

        internal static void OpenEditor(string machine, string sid, bool addVpn)
        {
            using (StartEditor(machine, sid, addVpn)) { }
        }

        internal static Process StartEditor(string machine, string sid, bool addVpn)
        {
            string arguments = EditorArguments(machine, sid, addVpn);
            string editor = EditorLocator.FindInstalledEditor();
            string features = FileVersionInfo.GetVersionInfo(editor).Comments;
            if (features != "DistControl ProfileSid v1; AddVpn v1" &&
                (addVpn || features != "DistControl ProfileSid v1"))
                throw new InvalidOperationException("Обновите DistControl.Admin.exe вместе с консолью.");
            var process = Process.Start(new ProcessStartInfo(editor, arguments)
                { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(editor) });
            if (process == null) throw new InvalidOperationException("Редактор не запущен.");
            return process;
        }

        internal static IntPtr EditorWindow(Process process)
        {
            process.Refresh();
            return process.HasExited ? IntPtr.Zero : process.MainWindowHandle;
        }

        internal static void ActivateEditor(IntPtr window)
        {
            if (IsIconic(window)) ShowWindowAsync(window, 9); // SW_RESTORE
            SetForegroundWindow(window);
        }

        internal static string ResolveEditorSid(string registeredSid, string accountName, Func<string, SecurityIdentifier> resolveAccount)
        {
            SecurityIdentifier owner;
            if (!String.IsNullOrWhiteSpace(registeredSid))
            {
                try { owner = new SecurityIdentifier(registeredSid); }
                catch (ArgumentException) { throw new InvalidDataException("В регистрации записан некорректный SID профиля."); }
            }
            else
            {
                string account = (accountName ?? "").Trim();
                int separator = account.IndexOf('\\');
                if (separator <= 0 || separator == account.Length - 1 || separator != account.LastIndexOf('\\') ||
                    account[0] == '.' || account.Any(Char.IsControl))
                    throw new InvalidDataException("В регистрации нет SID. Выберите точную учётную запись через «Найти в АД».");
                try { owner = resolveAccount(account); }
                catch (IdentityNotMappedException)
                {
                    throw new InvalidOperationException("Windows не смогла подтвердить учётную запись «" + account +
                        "». Проверьте связь с доменом или выберите пользователя через «Найти в АД».");
                }
            }
            if (owner == null || !owner.IsAccountSid())
                throw new InvalidDataException("Не удалось подтвердить SID пользовательского профиля.");
            return owner.Value;
        }

        internal static string EditorArguments(string machine, string sid, bool addVpn)
        {
            var owner = new SecurityIdentifier(sid);
            if (!owner.IsAccountSid() || String.IsNullOrWhiteSpace(machine) || machine.Length > 253 ||
                machine.Split('.').Any(segment => segment.Length == 0 || segment.Length > 63 ||
                    segment.Any(c => !Char.IsLetterOrDigit(c) && c != '-' && c != '_')))
                throw new InvalidDataException("Укажите корректное имя компьютера и SID профиля.");
            string arguments = "--computer \"" + machine + "\" --target-user \"" + owner.Value + "\"" +
                (addVpn ? " --add-vpn" : "");
            return arguments;
        }

        internal static void Show(IWin32Window parent, string initialQuery, string serverUrl,
            Action<string, string> select = null, string preferredMachine = null, string actionText = null)
        {
            using (var dialog = new Form { Text = "Поиск пользователя в Active Directory", Width = 650, Height = 410,
                StartPosition = parent == null ? FormStartPosition.CenterScreen : FormStartPosition.CenterParent,
                MinimizeBox = false, MaximizeBox = false, FormBorderStyle = FormBorderStyle.FixedDialog })
            {
                var query = new TextBox { Left = 12, Top = 34, Width = 492, MaxLength = 128, Text = initialQuery ?? "" };
                var find = new Button { Left = 514, Top = 32, Width = 104, Text = "Найти" };
                var people = new ListBox { Left = 12, Top = 70, Width = 606, Height = 150 };
                var info = new Label { Left = 12, Top = 221, Width = 606, Height = 58 };
                var machine = new ComboBox { Left = 12, Top = 300, Width = 606, DropDownStyle = ComboBoxStyle.DropDown };
                var open = new Button { Left = 385, Top = 334, Width = 133,
                    Text = actionText ?? (select == null ? "Открыть профиль" : "Выбрать"), Enabled = false };
                var close = new Button { Left = 524, Top = 334, Width = 94, Text = "Закрыть", DialogResult = DialogResult.Cancel };
                List<ClientSummary> clients = new List<ClientSummary>();
                string clientStatus = "";
                people.SelectedIndexChanged += async delegate
                {
                    machine.Items.Clear();
                    machine.Text = "";
                    var employee = people.SelectedItem as Employee;
                    open.Enabled = employee != null;
                    if (employee == null) return;
                    if (!String.IsNullOrWhiteSpace(preferredMachine)) machine.Text = preferredMachine;
                    string confirmedAccount = null;
                    if (clients.Any(client => String.IsNullOrWhiteSpace(client.ProfileSid)))
                    {
                        try
                        {
                            confirmedAccount = await Task.Run(() =>
                                new SecurityIdentifier(employee.Sid).Translate(typeof(NTAccount)).Value);
                        }
                        catch (SystemException) { }
                        if (dialog.IsDisposed || !ReferenceEquals(people.SelectedItem, employee)) return;
                    }
                    var computers = ComputersForProfile(clients, employee.Sid, confirmedAccount);
                    machine.Items.AddRange(computers);
                    if (computers.Length == 1 && machine.Text.Length == 0) machine.SelectedIndex = 0;
                    info.Text = computers.Length == 0 ? "В реестре агентов нет ПК для этого профиля. Введите имя компьютера вручную." :
                        (computers.Length == 1 ? "Подставлен ПК из реестра агентов. Имя можно изменить." :
                        "Найдено несколько ПК для этого SID. Выберите нужный или введите имя.");
                    if (clientStatus.Length != 0) info.Text += " " + clientStatus;
                };
                find.Click += async delegate
                {
                    string text = query.Text.Trim();
                    if (text.Length == 0) { info.Text = "Введите ФИО, фамилию, имя или логин."; return; }
                    find.Enabled = false;
                    people.Items.Clear();
                    machine.Text = "";
                    open.Enabled = false;
                    info.Text = "Ищем учётные записи…";
                    try
                    {
                        var found = await Task.Run(() => Search(text));
                        if (dialog.IsDisposed) return;
                        clientStatus = "";
                        clients.Clear();
                        if (found.Count > 0 && !String.IsNullOrWhiteSpace(serverUrl))
                        {
                            try
                            {
                                var source = new CentralApi { ServerUrl = serverUrl };
                                clients = await Task.Run(() => source.Json<List<ClientSummary>>("GET", "/api/v1/admin/clients", null))
                                    ?? new List<ClientSummary>();
                            }
                            catch { clientStatus = "Список агентов недоступен."; }
                        }
                        if (dialog.IsDisposed) return;
                        people.Items.AddRange(found.ToArray());
                        if (found.Count == 1) people.SelectedIndex = 0;
                        else info.Text = found.Count == 0 ? "В Active Directory ничего не найдено." : "Выберите сотрудника из списка.";
                    }
                    catch (Exception error)
                    {
                        if (!dialog.IsDisposed)
                            info.Text = "Поиск в Active Directory не выполнен. " + error.Message;
                    }
                    finally { if (!dialog.IsDisposed) find.Enabled = true; }
                };
                open.Click += delegate
                {
                    var employee = people.SelectedItem as Employee;
                    if (employee == null) return;
                    try
                    {
                        if (select == null) OpenEditor(machine.Text.Trim(), employee.Sid, false);
                        else
                        {
                            EditorArguments(machine.Text.Trim(), employee.Sid, false); // Validate before closing the picker.
                            select(machine.Text.Trim(), employee.Sid);
                        }
                        dialog.Close();
                    }
                    catch (Exception error) { MessageBox.Show(dialog, error.GetBaseException().Message, "DistControl", MessageBoxButtons.OK, MessageBoxIcon.Error); }
                };
                dialog.Controls.AddRange(new Control[] { new Label { Left = 12, Top = 12, Width = 600,
                    Text = "ФИО, фамилия, имя или логин сотрудника" }, query, find, people, info,
                    new Label { Left = 12, Top = 278, Width = 600, Text = "Компьютер с профилем выбранного сотрудника" },
                    machine, open, close });
                dialog.AcceptButton = find;
                dialog.CancelButton = close;
                ConsoleAppearance.Apply(dialog);
                dialog.ShowDialog(parent);
            }
        }
    }
}
