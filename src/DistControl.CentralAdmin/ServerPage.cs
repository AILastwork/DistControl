using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DistControl.CentralAdmin
{
    internal sealed partial class MainForm
    {
        private TextBox diagnosticComputer;
        private TextBox diagnosticSid;

        private void OpenDiagnostics(ClientSummary client)
        {
            diagnosticComputer.Text = client.MachineName;
            diagnosticSid.Text = client.ProfileSid;
            serverTabs.SelectedIndex = 0;
            ShowSection(Section.Server);
        }

        private TabPage BuildServerPage()
        {
            var page = new TabPage("Адрес и подключение ПК") { AutoScroll = true };
            var url = new TextBox { Left = 168, Top = 17, Width = 475, Text = serverText.Text };
            serverText.TextChanged += delegate { url.Text = serverText.Text; };
            var connect = new Button { Left = 655, Top = 15, Width = 126, Text = "Подключиться" };
            connect.Click += async delegate
            {
                if (!connectButton.Enabled) return;
                serverText.Text = url.Text.Trim();
                await ConnectAsync();
            };
            var source = new Button { Left = 168, Top = 52, Width = 250, Text = "Файл адресов для агентов…" };
            source.Click += async delegate
            {
                if (!connectButton.Enabled) return;
                serverText.Text = url.Text.Trim();
                await PublishAddressAsync();
            };
            var computer = diagnosticComputer = new TextBox { Left = 168, Top = 112, Width = 475 };
            var sid = diagnosticSid = new TextBox { Left = 168, Top = 148, Width = 475 };
            var search = new Button { Left = 655, Top = 146, Width = 126, Text = "Выбрать в АД…" };
            search.Click += delegate
            {
                ProfilePicker.Show(this, "", url.Text.Trim(), delegate(string host, string profileSid)
                {
                    computer.Text = host;
                    sid.Text = profileSid;
                }, computer.Text.Trim());
            };
            var pkg = new TextBox { Left = 168, Top = 184, Width = 475, ReadOnly = true };
            var browse = new Button { Left = 655, Top = 182, Width = 126, Text = "Выбрать MSI…" };
            browse.Click += delegate
            {
                using (var picker = new OpenFileDialog { Filter = "Пакет DistControl (*.msi)|*.msi", CheckFileExists = true })
                    if (picker.ShowDialog(this) == DialogResult.OK) pkg.Text = picker.FileName;
            };
            var changeSource = new CheckBox { Left = 168, Top = 211, Width = 565,
                Text = "Применить выбранный общий файл адресов к установленному агенту" };
            var status = new TextBox { Left = 16, Top = 313, Width = 765, Height = 140,
                Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical };
            var check = new Button { Left = 168, Top = 238, Width = 174, Text = "Проверить связь" };
            var repair = new Button { Left = 351, Top = 238, Width = 292, Text = "Установить или восстановить связь…" };
            Action<bool> controls = enabled => check.Enabled = repair.Enabled = browse.Enabled = search.Enabled = enabled;
            Func<bool, Task> run = async apply =>
            {
                try
                {
                    string[] addresses = ServerAddresses.Parse(url.Text, message => { throw new InvalidDataException(message); });
                    if (addresses.Length != 1) throw new InvalidDataException("Для подключения ПК укажите один адрес сервера.");
                    string endpoint = addresses[0];
                    string host = computer.Text.Trim();
                    var known = clients.Where(c => String.Equals(c.MachineName, host, StringComparison.OrdinalIgnoreCase))
                        .Select(c => c.ProfileSid).Where(value => !String.IsNullOrWhiteSpace(value))
                        .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                    string owner = sid.Text.Trim();
                    if (owner.Length == 0 && known.Length == 1) owner = known[0];
                    SidForRemoteOperation(host, owner);
                    sid.Text = owner;
                    if (apply && MessageBox.Show(this, "ПК " + host + "\r\nSID " + owner + "\r\nСервер " + endpoint +
                        "\r\n\r\nЗапустить восстановление служб или тихую установку выбранного MSI, если клиент отсутствует?",
                        "Подключение компьютера", MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                        MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                    string package = pkg.Text;
                    string addressFile = apply && changeSource.Checked ? ServerAddresses.ResolvePath(serverAddressFile) : "";
                    if (addressFile.Length != 0 && !addressFile.StartsWith(@"\\", StringComparison.Ordinal))
                        throw new InvalidDataException("Для удалённого агента укажите UNC-путь к файлу адресов.");

                    controls(false);
                    status.Text = "Проверяем связь с " + host + "…";
                    string agentStatus = apply ? "" : await ReadAgentConnectionAsync(endpoint, host, owner);
                    if (IsDisposed) return;
                    status.Text = agentStatus + "Проверяем WinRM с Kerberos…";
                    string remoteStatus;
                    try
                    {
                        remoteStatus = await Task.Run(() =>
                        {
                            if (addressFile.Length != 0)
                            {
                                string text = ServerAddresses.Read(addressFile);
                                if (text == null || !ServerAddresses.Parse(text, message => { }).Contains(endpoint, StringComparer.OrdinalIgnoreCase))
                                    throw new InvalidDataException("Адрес сервера отсутствует в выбранном общем файле.");
                            }
                            return RunRemoteClient(host, owner, endpoint, package, addressFile, apply);
                        });
                    }
                    catch (Exception error)
                    {
                        if (!IsDisposed) status.Text = agentStatus + error.GetBaseException().Message;
                        return;
                    }
                    if (IsDisposed) return;
                    status.Text = agentStatus + remoteStatus;
                    if (apply && api != null && String.Equals(api.ServerUrl.TrimEnd('/'), endpoint, StringComparison.OrdinalIgnoreCase))
                    {
                        await RefreshClientsAsync();
                        await RefreshEnrollmentsAsync();
                        string shortName = host.Split('.')[0];
                        var registered = clients.FirstOrDefault(c =>
                            String.Equals(c.MachineName, shortName, StringComparison.OrdinalIgnoreCase) &&
                            String.Equals(c.ProfileSid, owner, StringComparison.OrdinalIgnoreCase));
                        status.AppendText(registered != null && registered.Online ?
                            "\r\nСервер показывает профиль в сети. Последняя связь: " + LocalTime(registered.LastSeenUtc) :
                            "\r\nСервер пока не подтверждает связь. Проверьте «Заявки» и повторите обновление после опроса агента.");

                    }
                }
                catch (Exception error) { if (!IsDisposed) status.Text = error.GetBaseException().Message; }
                finally { if (!IsDisposed) controls(true); }
            };
            check.Click += async delegate { await run(false); };
            repair.Click += async delegate { await run(true); };
            page.Controls.AddRange(new Control[] {
                ServerLabel("Адрес сервера", 20), url, connect, source,
                ServerLabel("Доменный компьютер", 115), computer,
                ServerLabel("SID профиля Windows", 151), sid, search,
                ServerLabel("MSI для установки", 187), pkg, browse,
                changeSource, check, repair, new Label { Left = 16, Top = 278, Width = 765, Height = 34,
                    Text = "Для проверки Windows и установки нужны WinRM, права администратора на ПК и профиль сотрудника." }, status
            });
            page.Size = new System.Drawing.Size(795, 475);
            foreach (Control field in new Control[] { url, computer, sid, pkg, status })
                field.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            foreach (Control button in new Control[] { connect, search, browse })
                button.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            return page;
        }

        private async Task<string> ReadAgentConnectionAsync(string endpoint, string host, string sid)
        {
            var source = api;
            if (source == null || !String.Equals(source.ServerUrl.TrimEnd('/'), endpoint, StringComparison.OrdinalIgnoreCase))
                return "Агент: подключите консоль к указанному серверу, чтобы проверить регистрацию.\r\n\r\n";
            try
            {
                var registered = await Task.Run(() => source.Json<System.Collections.Generic.List<ClientSummary>>(
                    "GET", "/api/v1/admin/clients", null));
                var matches = DirectoryRegistrations(registered ?? new System.Collections.Generic.List<ClientSummary>(), host, sid, null);
                if (matches.Length == 0) return "Агент: на сервере нет регистрации с этим ПК и SID.\r\n\r\n";
                if (matches.Length > 1) return "Агент: на сервере несколько регистраций с этим ПК и SID.\r\n\r\n";
                var client = matches[0];
                return (client.Online ? "Агент: на связи с сервером." : "Агент: сервер пока не подтверждает связь.") +
                    " Последняя связь: " + LocalTime(client.LastSeenUtc) + ".\r\n\r\n";
            }
            catch (Exception error) { return "Агент: не удалось проверить регистрацию. " + HumanError(error) + "\r\n\r\n"; }
        }

        private static Label ServerLabel(string text, int top)
        {
            return new Label { Left = 16, Top = top, Width = 147, Text = text };
        }

        private static void SidForRemoteOperation(string computer, string sid)
        {
            if (String.IsNullOrWhiteSpace(computer) || computer.Length > 253 ||
                computer.Split('.').Any(segment => segment.Length == 0 || segment.Length > 63 ||
                    segment.Any(c => !Char.IsLetterOrDigit(c) && c != '-' && c != '_')))
                throw new InvalidDataException("Укажите имя или DNS-имя доменного компьютера.");
            SecurityIdentifier owner;
            try { owner = new SecurityIdentifier(sid); }
            catch (ArgumentException) { throw new InvalidDataException("Выберите профиль в АД или укажите SID."); }
            if (!owner.IsAccountSid() || owner.Value != sid) throw new InvalidDataException("Требуется SID пользовательского профиля.");
        }

        private static string RunRemoteClient(string computer, string sid, string url, string package, string addressFile, bool apply)
        {
            string script;
            using (var resource = typeof(MainForm).Assembly.GetManifestResourceStream("DistControl.RemoteClient.ps1"))
            {
                if (resource == null) throw new InvalidOperationException("Сценарий подключения компьютеров отсутствует в сборке консоли.");
                using (var reader = new StreamReader(resource, Encoding.UTF8)) script = reader.ReadToEnd();
            }
            string powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            var start = new ProcessStartInfo(powershell, "-NoProfile -NonInteractive -EncodedCommand " +
                Convert.ToBase64String(Encoding.Unicode.GetBytes(script)))
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
            };
            start.EnvironmentVariables["DISTCONTROL_REMOTE_MACHINE"] = computer;
            start.EnvironmentVariables["DISTCONTROL_REMOTE_SID"] = sid;
            start.EnvironmentVariables["DISTCONTROL_REMOTE_SERVER"] = url;
            start.EnvironmentVariables["DISTCONTROL_REMOTE_MSI"] = package;
            start.EnvironmentVariables["DISTCONTROL_REMOTE_ADDRESS_FILE"] = addressFile;
            start.EnvironmentVariables["DISTCONTROL_REMOTE_ACTION"] = apply ? "repair" : "check";
            using (var process = Process.Start(start))
            {
                if (process == null) throw new InvalidOperationException("PowerShell не запущен.");
                var stdout = process.StandardOutput.ReadToEndAsync();
                var stderr = process.StandardError.ReadToEndAsync();
                process.WaitForExit();
                string output = stdout.GetAwaiter().GetResult().Trim();
                string error = stderr.GetAwaiter().GetResult().Trim();
                if (process.ExitCode != 0)
                    throw new InvalidOperationException(String.IsNullOrWhiteSpace(error) ? "Ошибка подключения к ПК." : error);
                return output;
            }
        }
    }
}
