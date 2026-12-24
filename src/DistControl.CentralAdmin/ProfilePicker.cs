using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.DirectoryServices;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DistControl.CentralAdmin
{
    internal static class ProfilePicker
    {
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
            string prefix = domain == null ? "LDAP://" : "LDAP://" + domain + "/";
            using (var root = new DirectoryEntry(prefix + "RootDSE"))
            using (var directory = new DirectoryEntry(prefix + Convert.ToString(root.Properties["defaultNamingContext"].Value)))
            using (var search = new DirectorySearcher(directory))
            {
                string term = EscapeFilter(query);
                search.Filter = "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=" + term +
                    ")(userPrincipalName=" + term + ")(displayName=*" + term + "*)(sn=*" + term +
                    "*)(givenName=*" + term + "*)))";
                search.PropertiesToLoad.AddRange(new[] { "displayName", "sAMAccountName", "objectSid" });
                search.SizeLimit = 101;
                search.ServerTimeLimit = TimeSpan.FromSeconds(6);
                search.ClientTimeout = TimeSpan.FromSeconds(10);
                using (var results = search.FindAll())
                {
                    if (results.Count > 100) throw new InvalidOperationException("Слишком много результатов. Уточните ФИО или логин.");
                    return results.Cast<SearchResult>().Where(r => r.Properties["objectSid"].Count == 1 &&
                        r.Properties["samaccountname"].Count == 1).Select(r =>
                    {
                        var sid = new SecurityIdentifier((byte[])r.Properties["objectSid"][0], 0);
                        string login = Convert.ToString(r.Properties["samaccountname"][0]);
                        return new Employee { Sid = sid.Value, Login = login,
                            Name = r.Properties["displayname"].Count == 0 ? login : Convert.ToString(r.Properties["displayname"][0]) };
                    }).OrderBy(e => e.Name).ToList();
                }
            }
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
            Action<string, string> select = null, string preferredMachine = null)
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
                var open = new Button { Left = 397, Top = 334, Width = 121, Text = select == null ? "Открыть профиль" : "Выбрать", Enabled = false };
                var close = new Button { Left = 524, Top = 334, Width = 94, Text = "Закрыть", DialogResult = DialogResult.Cancel };
                List<ClientSummary> clients = new List<ClientSummary>();
                string clientStatus = "";
                people.SelectedIndexChanged += delegate
                {
                    machine.Items.Clear();
                    machine.Text = "";
                    var employee = people.SelectedItem as Employee;
                    open.Enabled = employee != null;
                    if (employee == null) return;
                    var computers = clients.Where(c => String.Equals(c.ProfileSid, employee.Sid, StringComparison.OrdinalIgnoreCase))
                        .Select(c => c.MachineName).Where(name => !String.IsNullOrWhiteSpace(name))
                        .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(name => name).ToArray();
                    machine.Items.AddRange(computers);
                    if (!String.IsNullOrWhiteSpace(preferredMachine)) machine.Text = preferredMachine;
                    else if (computers.Length == 1) machine.SelectedIndex = 0;
                    info.Text = computers.Length == 0 ? "В реестре агентов нет ПК для этого SID. Введите имя компьютера вручную." :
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
                    catch (Exception error) { if (!dialog.IsDisposed) info.Text = error.GetBaseException().Message; }
                    finally { if (!dialog.IsDisposed) find.Enabled = true; }
                };
                open.Click += delegate
                {
                    var employee = people.SelectedItem as Employee;
                    if (employee == null) return;
                    try
                    {
                        if (select == null) OpenEditor(machine.Text.Trim(), employee.Sid, false);
                        else select(machine.Text.Trim(), employee.Sid);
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
