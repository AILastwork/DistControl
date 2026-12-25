using System;
using System.Collections;
using System.Collections.Generic;
using System.DirectoryServices.AccountManagement;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

[assembly: AssemblyTitle("DistControl Central Admin")]
[assembly: AssemblyProduct("DistControl")]
[assembly: AssemblyVersion("0.9.8.0")]
[assembly: AssemblyFileVersion("0.9.8.0")]

namespace DistControl.CentralAdmin
{
    public sealed class AdminSettings
    {
        public string ServerUrl = "http://127.0.0.1:8765";
        public string ServerAddressFile = "";
        public Dictionary<string, List<GridColumnLayout>> GridLayouts = new Dictionary<string, List<GridColumnLayout>>();
    }

    public sealed class GridColumnLayout
    {
        public string Name = "";
        public int DisplayIndex;
        public int Width;
    }

    public sealed class SessionSnapshot
    {
        public string ClientId = "", SessionId = "", Nickname = "", Model = "", HubId = "", EventUtc = "", Vpn = "";
        public string Operation = "", Reason = "", PublicIp = "";
        public long Sequence = 0, IntervalSequence = 0;
        public int UsbPort = 0, TimerLimitMinutes = 0;
        public string Status = "";
        public int? TimerRemainingSeconds = null;
    }

    public sealed class TokenAssignment
    {
        public string ClientId = "", Revision = "", Machine = "", Profile = "", Principals = "";
        public string Endpoint = "", Model = "", Serial = "", Nickname = "", Vpn = "";
        public int AssignmentIndex, RuleIndex;
    }

    public sealed class TimerSettings
    {
        public int Minutes = 20;
        public string Revision = "default";
    }

    public sealed class ClientSummary
    {
        public int TimerMinutes = 20;
        public bool InheritedTimer = true;
        public string InstallationId = "";
        public string ProfileSid = "";
        public string Id = "";
        public string MachineName = "";
        public string UserName = "";
        public string AppVersion = "";
        public string AgentVersion = "";
        public string LastSeenUtc = "";
        public string LastIpAddress = "";
        public string PolicyRevision = "";
        public string AppliedPolicyRevision = "";
        public string DesiredVersion = "";
        public string UpdateStatus = "";
        public string LastError = "";
        public string AppliedHubRevision = "";
        public string HubStatus = "";
        public string CommandStatus = "";
        public string CommandResult = "";
        public bool Online = false;
    }

    public sealed class HubConfiguration
    {
        public string Revision = "";
        public string ManualHubs = "";
        public string DiscoveredManualHubs = "";
        public string UpdatedUtc = "";
        public string UpdatedBy = "";
    }

    public sealed class HubConfigurationUpdateRequest
    {
        public string ManualHubs = "";
    }

    public sealed class PendingEnrollmentSummary
    {
        public string InstallationId = "";
        public string ProfileSid = "";
        public string Id = "";
        public string MachineName = "";
        public string UserName = "";
        public string AppVersion = "";
        public string AgentVersion = "";
        public string RequestedUtc = "";
        public string LastRequestUtc = "";
        public string LastIpAddress = "";
        public string Status = "";
        public string DecidedBy = "";
        public string DecidedUtc = "";
    }

    public sealed class PolicyResponse
    {
        public string ProfileSid = "";
        public string Revision = "";
        public string PolicyJson = "";
    }

    public sealed class PolicyVersion
    {
        public string ProfileSid = "", CreatedUtc = "", Revision = "";
    }

    public sealed class PolicyUpdateRequest
    {
        public string RestoreVersion = "";
        public string ExpectedRevision = "";
        public string PolicyJson = "";
        public bool ConfirmMassExpansion = false;
    }

    internal sealed class PolicyChangeSummary
    {
        public int BeforeCount;
        public int AfterCount;
        public int AddedCount;
        public int RemovedCount;

        public bool IsMassExpansion
        {
            get { return AddedCount >= 10 && AfterCount > Math.Max(BeforeCount * 2, BeforeCount + 10); }
        }
    }

    public sealed class UpdateAssignmentRequest
    {
        public string Version = "";
    }

    public sealed class UpdatePackageManifest
    {
        public string Version = "";
    }

    public sealed class CentralLogRecord
    {
        public string Id = "";
        public string ClientId = "";
        public string ReceivedUtc = "";
        public string FileName = "";
        public string Text = "";
    }

    internal sealed class TokenAuditEvent
    {
        public DateTime Timestamp;
        public string User = "";
        public string Action = "";
        public string Endpoint = "";
        public string Token = "";
        public string Product = "";
        public string Result = "";
        public string Details = "";
    }

    internal sealed class TokenSession
    {
        public string ClientId = "";
        public string User = "";
        public string Employee = "";
        public string Computer = "";
        public string Endpoint = "";
        public string Token = "";
        public string Product = "";
        public DateTime? Connected;
        public DateTime? Disconnected;
        public string Network = "";
        public string Status = "";
    }

    public sealed class AuditRecord
    {
        public string TimestampUtc = "";
        public string Actor = "";
        public string Action = "";
        public string Target = "";
        public string Details = "";
    }

    internal sealed class CentralApi
    {
        private readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = Int32.MaxValue };
        public string ServerUrl;

        public T Json<T>(string method, string path, object body)
        {
            bool requiresBody = String.Equals(method, "POST", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(method, "PUT", StringComparison.OrdinalIgnoreCase);
            byte[] content = body == null
                ? (requiresBody ? Encoding.UTF8.GetBytes("{}") : new byte[0])
                : Encoding.UTF8.GetBytes(json.Serialize(body));
            HttpWebRequest request = Create(method, path);
            if (content.Length > 0)
            {
                request.ContentType = "application/json; charset=utf-8";
                request.ContentLength = content.Length;
                using (Stream output = request.GetRequestStream()) output.Write(content, 0, content.Length);
            }
            using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
            using (StreamReader reader = new StreamReader(response.GetResponseStream(), Encoding.UTF8))
                return json.Deserialize<T>(reader.ReadToEnd());
        }

        public void UploadUpdate(string version, string path, Action<int> progress)
        {
            FileInfo package = new FileInfo(path);
            HttpWebRequest request = Create("POST", "/api/v1/admin/updates/" + Uri.EscapeDataString(version));
            request.ContentType = "application/zip";
            request.ContentLength = package.Length;
            request.Headers["X-DistControl-SHA256"] = Sha256File(path);
            if (progress != null) progress(0);
            using (FileStream input = File.OpenRead(path))
            using (Stream output = request.GetRequestStream())
            {
                byte[] buffer = new byte[128 * 1024];
                long copied = 0;
                int read;
                while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                {
                    output.Write(buffer, 0, read);
                    copied += read;
                    if (progress != null)
                        progress(package.Length == 0 ? 100 : (int)Math.Min(100, copied * 100L / package.Length));
                }
            }
            using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
            using (Stream input = response.GetResponseStream()) { input.CopyTo(Stream.Null); }
        }

        private HttpWebRequest Create(string method, string path)
        {
            Uri root = new Uri(ServerUrl.EndsWith("/") ? ServerUrl : ServerUrl + "/");
            HttpWebRequest request = (HttpWebRequest)WebRequest.Create(new Uri(root, path.TrimStart('/')));
            request.Method = method;
            request.Timeout = 30000;
            request.ReadWriteTimeout = 120000;
            request.KeepAlive = false;
            request.UseDefaultCredentials = true;
            request.PreAuthenticate = true;
            return request;
        }

        private static string Sha256(byte[] value)
        {
            using (SHA256 sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(value)).Replace("-", "");
        }

        private static string Sha256File(string path)
        {
            using (FileStream input = File.OpenRead(path))
            using (SHA256 sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(input)).Replace("-", "");
        }
    }

    internal sealed partial class MainForm : Form
    {
        private readonly string settingsPath;
        private readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = Int32.MaxValue };
        private readonly TextBox serverText = new TextBox { Text = new AdminSettings().ServerUrl, AccessibleName = "Адрес сервера" };
        private readonly Button connectButton = new ConsoleAppearance.PrimaryButton();
        private readonly DataGridView clientsGrid = NewGrid();
        private readonly DataGridView enrollmentsGrid = NewGrid();
        private readonly DataGridView updateClientsGrid = NewGrid();
        private readonly DataGridView logsGrid = NewGrid();
        private readonly DataGridView auditGrid = NewGrid();
        private readonly TabPage overview = new TabPage("Обзор");
        private readonly DataGridView overviewGrid = NewGrid();
        private readonly Label overviewInfo = new Label { AutoSize = true, Padding = new Padding(4, 6, 0, 0) };
        private List<ClientSummary> overviewClients = new List<ClientSummary>();
        private bool loadingOverview;
        private readonly TabPage sessionsPage = new TabPage("Активные токены");
        private readonly DataGridView sessionsGrid = NewGrid();
        private readonly Label sessionStatus = new Label { Dock = DockStyle.Top, Height = 26, Text = "Подключитесь к серверу" };
        private readonly ToolStripButton extendSession = new ToolStripButton("Продлить на…") { Enabled = false };
        private readonly ToolStripButton setSessionTime = new ToolStripButton("Задать остаток…") { Enabled = false };
        private readonly Timer countdown = new Timer { Interval = 1000 };
        private readonly Stopwatch snapshotAge = new Stopwatch();
        private readonly Stopwatch sessionPoll = new Stopwatch();
        private bool loadingSessions;
        private readonly ComboBox updateFilter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList,
            Width = 150, AccessibleName = "Фильтр обновлений" };
        private readonly StatusStrip statusStrip = new StatusStrip();
        private readonly ToolStripStatusLabel statusLabel = new ToolStripStatusLabel();
        private readonly TextBox updateVersion = new TextBox();
        private readonly TextBox updatePath = new TextBox();
        private readonly TextBox hubsText = new TextBox();
        private readonly Label hubsInfo = new Label();
        private readonly Button publishButton = new Button();
        private readonly Button assignButton = new Button();
        private readonly ToolStripLabel updateSummaryLabel = new ToolStripLabel();
        private readonly Timer updateStatusTimer = new Timer();
        private readonly Panel operationPanel = new Panel();
        private readonly Label operationLabel = new Label();
        private readonly ProgressBar operationProgress = new ProgressBar();
        private readonly string legacySettingsPath;
        private Dictionary<string, List<GridColumnLayout>> gridLayouts = new Dictionary<string, List<GridColumnLayout>>();
        private bool applyingGridLayout;
        private bool refreshingUpdateClients;
        private bool refreshingEnrollments;
        private readonly Dictionary<string, Process> policyEditors =
            new Dictionary<string, Process>(StringComparer.OrdinalIgnoreCase);
        private bool policyTransferInProgress;
        private CentralApi api;
        private List<ClientSummary> clients = new List<ClientSummary>();
        private readonly Dictionary<string, string> employeeNameCache =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public MainForm()
        {
            Text = "DistControl Admin - центральное управление";
            StartPosition = FormStartPosition.CenterScreen;
            MinimumSize = new Size(1030, 660);
            Size = new Size(1250, 760);
            Font = new Font("Segoe UI", 9F);
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            settingsPath = Path.Combine(localAppData, "DistControlCentralAdmin", "settings.json");
            legacySettingsPath = Path.Combine(localAppData, "DistControl", "central-admin.json");
            BuildUi();
            ConsoleAppearance.Apply(this);
            LoadSettings();
            updateStatusTimer.Interval = 3000;
            updateStatusTimer.Tick += async delegate
            {
                await RefreshUpdateClientsInBackgroundAsync();
                await RefreshEnrollmentsInBackgroundAsync();
            };
        }

        private void BuildUi()
        {
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.RowCount = 4;
            root.ColumnCount = 1;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 24));
            Controls.Add(root);

            TableLayoutPanel connection = new TableLayoutPanel { BackColor = ConsoleAppearance.Use(ConsoleAppearance.Paper, SystemColors.Control) };
            connection.Dock = DockStyle.Fill;
            connection.Padding = new Padding(8, 7, 8, 5);
            connection.ColumnCount = 4;
            connection.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            connection.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            connection.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 120));
            connection.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            connection.Controls.Add(new Label { Text = "Сервер", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
            serverText.Dock = DockStyle.Fill;
            serverText.TextChanged += delegate { UpdateConnectionStatus(); };
            connection.Controls.Add(serverText, 1, 0);
            connectButton.Text = "Подключиться";
            connectButton.Dock = DockStyle.Fill;
            connectButton.Click += async delegate { await ConnectAsync(); };
            connection.Controls.Add(connectButton, 2, 0);
            connection.Controls.Add(connectionStatus, 3, 0);
            root.Controls.Add(connection, 0, 0);

            operationPanel.Dock = DockStyle.Fill;
            operationPanel.Padding = new Padding(10, 5, 10, 5);
            operationPanel.BackColor = ConsoleAppearance.Use(ConsoleAppearance.Header, SystemColors.Control);
            TableLayoutPanel operationLayout = new TableLayoutPanel();
            operationLayout.Dock = DockStyle.Fill;
            operationLayout.ColumnCount = 2;
            operationLayout.RowCount = 1;
            operationLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            operationLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            operationLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 220));
            operationLabel.Dock = DockStyle.Fill;
            operationLabel.TextAlign = ContentAlignment.MiddleLeft;
            operationLabel.AutoEllipsis = true;
            operationLabel.Margin = Padding.Empty;
            operationLabel.Text = "Готово к работе";
            operationLabel.Font = new Font(operationLabel.Font, FontStyle.Bold);
            operationProgress.Dock = DockStyle.Fill;
            operationProgress.Visible = false;
            operationProgress.Style = ProgressBarStyle.Marquee;
            operationProgress.MarqueeAnimationSpeed = 25;
            operationLayout.Controls.Add(operationLabel, 0, 0);
            operationLayout.Controls.Add(operationProgress, 1, 0);
            operationPanel.Controls.Add(operationLayout);
            root.Controls.Add(operationPanel, 0, 1);

            BuildWorkspace(root);

            statusLabel.Spring = true;
            statusLabel.TextAlign = ContentAlignment.MiddleLeft;
            statusLabel.AutoToolTip = true;
            string localComputer = Environment.MachineName;
            string localAccount = ActorName();
            string localPrefix = localComputer + "\\";
            statusStrip.Items.Add(new ToolStripStatusLabel("Этот ПК  " + localComputer)
            {
                BorderSides = ToolStripStatusLabelBorderSides.Right,
                Padding = new Padding(2, 0, 8, 0)
            });
            statusLabel.Text = "  ·  Пользователь  " + (localAccount.StartsWith(localPrefix, StringComparison.OrdinalIgnoreCase)
                ? localAccount.Substring(localPrefix.Length) : localAccount);
            statusStrip.Items.Add(statusLabel);
            var build = Attribute.GetCustomAttribute(typeof(MainForm).Assembly,
                typeof(AssemblyInformationalVersionAttribute)) as AssemblyInformationalVersionAttribute;
            var version = new ToolStripStatusLabel(DistControl.VersionFooter.Text +
                (build == null ? "" : " · Сборка " + build.InformationalVersion));
            version.ToolTipText = typeof(MainForm).Assembly.Location;
            statusStrip.ShowItemToolTips = true;
            statusStrip.Items.Add(version);
            statusStrip.Dock = DockStyle.Fill;
            root.Controls.Add(statusStrip, 0, 3);
        }

        private void BuildSessionsPage()
        {
            sessionsGrid.Columns.Add("PC", "Компьютер");
            sessionsGrid.Columns.Add("User", "Пользователь");
            sessionsGrid.Columns.Add("Token", "Токен");
            sessionsGrid.Columns.Add("Hub", "Концентратор");
            sessionsGrid.Columns.Add("Port", "Порт");
            sessionsGrid.Columns.Add("Limit", "Лимит, мин");
            sessionsGrid.Columns.Add("Remaining", "Остаток или статус");
            sessionsGrid.Columns.Add("Vpn", "VPN");
            sessionsGrid.Columns["Remaining"].Width = 245;
            sessionsPage.Controls.Add(sessionsGrid);
            sessionsPage.Controls.Add(sessionStatus);
            var actions = new ToolStrip { Dock = DockStyle.Top, GripStyle = ToolStripGripStyle.Hidden };
            var scope = actions.Items.Add("Профили ПК…");
            scope.Click += async delegate { await ChooseJournalProfilesAsync(); };
            extendSession.Click += async delegate { await ChangePeriodAsync(true); };
            setSessionTime.Click += async delegate { await ChangePeriodAsync(false); };
            actions.Items.AddRange(new ToolStripItem[] { extendSession, setSessionTime });
            sessionsGrid.CurrentCellChanged += delegate { UpdateSessionActions(); };
            sessionsPage.Controls.Add(actions);
        }

        private TabPage BuildServerSettings()
        {
            var settings = new TabPage("Таймеры и резервные копии");
            var timers = new Button { Left = 16, Top = 16, Width = 260, Height = 38, Text = "Таймеры · общий лимит…" };
            timers.Click += async delegate { await EditTimerAsync(true); };
            settings.Controls.Add(timers);
            var backup = new Button { Left = 16, Top = 68, Width = 260, Height = 38, Text = "Создать резервную копию" };
            backup.Click += async delegate
            {
                CentralApi source = api;
                if (source == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
                backup.Enabled = false;
                try
                {
                    var result = await Task.Run(() => source.Json<Dictionary<string,string>>("POST", "/api/v1/admin/backup", null));
                    SetOperationResult("Копия на сервере: " + result["directory"]);
                }
                catch (Exception error) { ShowError(error); }
                finally { backup.Enabled = true; }
            };
            settings.Controls.Add(backup);
            var schedule = new Button { Left = 16, Top = 120, Width = 260, Height = 38, Text = "Расписание резервных копий…" };
            schedule.Click += async delegate { await EditBackupScheduleAsync(); };
            settings.Controls.Add(schedule);
            return settings;
        }

        private Control BuildEnrollmentsPage()
        {
            var page = new Panel();
            ToolStrip tools = new ToolStrip { GripStyle = ToolStripGripStyle.Hidden, Dock = DockStyle.Top };
            ToolStripButton refresh = new ToolStripButton("Обновить");
            ToolStripButton approve = new ToolStripButton("Разрешить выбранные");
            ToolStripButton reject = new ToolStripButton("Отклонить выбранные");
            var more = new ToolStripDropDownButton("Ещё");
            var clear = new ToolStripMenuItem("Очистить список…");
            more.DropDownItems.Add(clear);
            refresh.Click += async delegate { await RefreshEnrollmentsWithFeedbackAsync(); };
            approve.Click += async delegate { await DecideEnrollmentsAsync(true); };
            reject.Click += async delegate { await DecideEnrollmentsAsync(false); };
            clear.Click += async delegate { await ClearEnrollmentsAsync(); };
            tools.Items.Add(refresh);
            tools.Items.Add(new ToolStripSeparator());
            tools.Items.Add(approve);
            tools.Items.Add(reject);
            tools.Items.Add(new ToolStripSeparator());
            tools.Items.Add(more);
            AddMarks(enrollmentsGrid, checkedRequests);
            page.Controls.Add(enrollmentsGrid);
            page.Controls.Add(tools);
            return page;
        }

        private TabPage BuildHubsPage()
        {
            TabPage page = new TabPage("USB-серверы");
            TableLayoutPanel root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12), RowCount = 4, ColumnCount = 1 };
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.Controls.Add(new Label
            {
                AutoSize = true,
                Text = "По одному адресу в строке. Формат: IPv4:порт. Если порт не указан, используется 6565."
            }, 0, 0);
            hubsText.Multiline = true;
            hubsText.ScrollBars = ScrollBars.Vertical;
            hubsText.AcceptsReturn = true;
            hubsText.Dock = DockStyle.Fill;
            root.Controls.Add(hubsText, 0, 1);
            FlowLayoutPanel buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight };
            Button refresh = new Button { Text = "Обновить", AutoSize = true };
            Button save = new Button { Text = "Сохранить и применить", AutoSize = true };
            TextBox address = new TextBox { Width = 175 };
            Button add = new Button { Text = "Добавить концентратор", AutoSize = true };
            add.Click += delegate
            {
                string endpoint = NormalizeHub(address.Text.Trim());
                if (endpoint == null)
                {
                    MessageBox.Show(this, "Укажите IPv4 и при необходимости порт, например 10.14.0.74:6565.");
                    return;
                }
                if (hubsText.Text.Split(new[] { ',', ';', '\r', '\n', '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                    .Any(item => NormalizeHub(item) == endpoint))
                {
                    hubsInfo.Text = "Уже в списке: " + endpoint;
                    return;
                }
                hubsText.Text = (hubsText.Text.TrimEnd() + Environment.NewLine + endpoint).TrimStart();
                address.Clear();
                hubsInfo.Text = "Добавлен " + endpoint + ". Изменения ещё не применены.";
            };
            buttons.Controls.Add(address);
            buttons.Controls.Add(add);
            refresh.Click += async delegate { await LoadHubsAsync(true); };
            save.Click += async delegate
            {
                if (!String.IsNullOrWhiteSpace(address.Text))
                {
                    add.PerformClick();
                    if (!String.IsNullOrWhiteSpace(address.Text)) return;
                }
                await SaveHubsAsync();
            };
            buttons.Controls.Add(refresh);
            buttons.Controls.Add(save);
            root.Controls.Add(buttons, 0, 2);
            hubsInfo.AutoSize = true;
            hubsInfo.ForeColor = Color.DimGray;
            root.Controls.Add(hubsInfo, 0, 3);
            page.Controls.Add(root);
            return page;
        }

        private Control BuildUpdatesPage()
        {
            var page = new Panel();
            TableLayoutPanel root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1 };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 155));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 32));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

            TableLayoutPanel panel = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12), ColumnCount = 3, RowCount = 4 };
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 150));
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 130));
            panel.Controls.Add(new Label { Text = "Версия:", Anchor = AnchorStyles.Left, AutoSize = true }, 0, 0);
            updateVersion.Dock = DockStyle.Fill;
            panel.Controls.Add(updateVersion, 1, 0);
            panel.Controls.Add(new Label { Text = "ZIP-пакет:", Anchor = AnchorStyles.Left, AutoSize = true }, 0, 1);
            updatePath.Dock = DockStyle.Fill;
            panel.Controls.Add(updatePath, 1, 1);
            Button browse = new Button { Text = "Выбрать…", Dock = DockStyle.Fill };
            browse.Click += delegate
            {
                using (OpenFileDialog dialog = new OpenFileDialog { Filter = "Пакет DistControl (*.zip)|*.zip|Все файлы (*.*)|*.*" })
                    if (dialog.ShowDialog(this) == DialogResult.OK)
                    {
                        try
                        {
                            string packageVersion = ReadUpdatePackageVersion(dialog.FileName);
                            updatePath.Text = dialog.FileName;
                            updateVersion.Text = packageVersion;
                            SetOperationResult("Выбран пакет обновления " + packageVersion + ".");
                        }
                        catch (Exception error) { ShowError(error); }
                    }
            };
            panel.Controls.Add(browse, 2, 1);
            publishButton.Text = "Опубликовать пакет";
            publishButton.Dock = DockStyle.Fill;
            publishButton.Click += async delegate { await PublishUpdateAsync(); };
            panel.Controls.Add(publishButton, 1, 2);
            assignButton.Text = "Назначить выбранным компьютерам";
            assignButton.Dock = DockStyle.Fill;
            assignButton.Click += async delegate { await AssignUpdateAsync(); };
            panel.Controls.Add(assignButton, 1, 3);

            ToolStrip tools = new ToolStrip { GripStyle = ToolStripGripStyle.Hidden, Dock = DockStyle.Fill };
            ToolStripButton refresh = new ToolStripButton("Обновить статусы");
            refresh.Click += async delegate { await RefreshUpdateClientsWithFeedbackAsync(); };
            updateSummaryLabel.Alignment = ToolStripItemAlignment.Right;
            updateSummaryLabel.Text = "Компьютеры ещё не загружены";
            tools.Items.Add(refresh);
            tools.Items.Add(new ToolStripSeparator());
            updateFilter.Items.AddRange(new object[] { "Все обновления", "С ошибками" });
            updateFilter.SelectedIndex = 0;
            updateFilter.SelectedIndexChanged += delegate { BindUpdateClientsGrid(); };
            tools.Items.Add(new ToolStripControlHost(updateFilter));
            tools.Items.Add(new ToolStripLabel("Отметьте профили"));
            tools.Items.Add(updateSummaryLabel);

            AddMarks(updateClientsGrid, checkedUpdates);
            root.Controls.Add(panel, 0, 0);
            root.Controls.Add(tools, 0, 1);
            root.Controls.Add(updateClientsGrid, 0, 2);
            page.Controls.Add(root);
            return page;
        }

        private TabPage BuildAuditPage()
        {
            TabPage page = new TabPage("Действия администраторов");
            ToolStrip tools = new ToolStrip { GripStyle = ToolStripGripStyle.Hidden, Dock = DockStyle.Top };
            ToolStripButton refresh = new ToolStripButton("Обновить");
            refresh.Click += async delegate { await RefreshAuditAsync(); };
            tools.Items.Add(refresh);
            page.Controls.Add(auditGrid);
            page.Controls.Add(tools);
            return page;
        }


        private string serverAddressFile = ServerAddresses.DefaultFile;

        private async Task PublishAddressAsync()
        {
            try
            {
                string addressFile;
                using (var pathDialog = new Form { Text = "Файл адресов сервера", ClientSize = new Size(630, 108),
                    StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog,
                    MinimizeBox = false, MaximizeBox = false })
                {
                    var path = new TextBox { Left = 12, Top = 38, Width = 606, Text = serverAddressFile };
                    var open = new Button { Left = 405, Top = 73, Width = 100, Text = "Открыть", DialogResult = DialogResult.OK };
                    var cancel = new Button { Left = 515, Top = 73, Width = 100, Text = "Отмена", DialogResult = DialogResult.Cancel };
                    pathDialog.Controls.AddRange(new Control[] { new Label { Left = 12, Top = 10, Width = 606,
                        Text = "Укажите путь, который читают агенты. Поддерживаются DFS и другие общие папки." }, path, open, cancel });
                    pathDialog.AcceptButton = open;
                    pathDialog.CancelButton = cancel;
                    if (pathDialog.ShowDialog(this) != DialogResult.OK) return;
                    addressFile = ServerAddresses.ResolvePath(path.Text);
                }
                SetBusy(true, "Чтение списка серверов из файла…");
                string original = await Task.Run(() => ServerAddresses.Read(addressFile));
                string address;
                string[] addresses;
                using (var form = new Form { Text = "Адреса серверов в DFS", ClientSize = new Size(520, 275),
                    StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog,
                    MaximizeBox = false, MinimizeBox = false })
                {
                    var input = new TextBox { Multiline = true, AcceptsReturn = true, ScrollBars = ScrollBars.Vertical,
                        Left = 12, Top = 50, Width = 496, Height = 175, Text = (original ?? serverText.Text).Replace("\r", "").Replace("\n", Environment.NewLine) };
                    var publish = new Button { Text = "Опубликовать", Left = 280, Top = 235, Width = 120, DialogResult = DialogResult.OK };
                    var cancel = new Button { Text = "Отмена", Left = 408, Top = 235, Width = 100, DialogResult = DialogResult.Cancel };
                    form.Controls.Add(new Label { Left = 12, Top = 10, Width = 496, Height = 38,
                        Text = "По одному адресу в строке, например http://server:8765 (до 8 адресов).\r\nАгент выберет первый сервер, подтвердивший регистрацию." });
                    form.Controls.AddRange(new Control[] { input, publish, cancel });
                    form.CancelButton = cancel;
                    if (form.ShowDialog(this) != DialogResult.OK) return;
                    addresses = ServerAddresses.Parse(input.Text, message => { throw new InvalidDataException(message); });
                    address = String.Join(Environment.NewLine, addresses);
                }
                if (Encoding.UTF8.GetByteCount(address) > 2048) throw new InvalidDataException("Список больше 2048 байт.");
                if (MessageBox.Show(this, "Опубликовать список для зарегистрированных агентов?\r\n" + address +
                    "\r\n" + addressFile, "Публикация в DFS", MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                SetBusy(true, "Проверка серверов и запись в DFS…");
                await Task.Run(delegate
                {
                    var errors = new List<string>();
                    string verified = ServerAddresses.FirstVerified(addresses, "", delegate(string candidate)
                    {
                        CentralApi target = new CentralApi { ServerUrl = candidate };
                        if (target.Json<List<ClientSummary>>("GET", "/api/v1/admin/clients", null) == null)
                            throw new InvalidDataException("Сервер не вернул список компьютеров.");
                    }, errors.Add);
                    if (verified == null) throw new InvalidDataException(String.Join(Environment.NewLine, errors));
                    if (ServerAddresses.Read(addressFile) != original)
                        throw new IOException("Адреса в DFS изменились. Откройте список заново.");
                    string temp = addressFile + "." + Guid.NewGuid().ToString("N");
                    try
                    {
                        File.WriteAllText(temp, address, new UTF8Encoding(false));
                        if (File.Exists(addressFile)) File.Replace(temp, addressFile, null);
                        else File.Move(temp, addressFile);
                    }
                    finally { if (File.Exists(temp)) File.Delete(temp); }
                });
                serverAddressFile = addressFile;
                SaveSettings();
                SetOperationResult("Список опубликован в DFS. Агенты проверят регистрацию при опросе.");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task EditBackupScheduleAsync()
        {
            CentralApi source = api;
            if (source == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
            const string route = "/api/v1/admin/backup-schedule";
            try
            {
                var current = await Task.Run(() => source.Json<Dictionary<string,int>>("GET", route, null));
                if (IsDisposed || source != api) return;
                using (var dialog = new Form { Text = "Автоматические копии", Width = 480, Height = 215,
                    StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog })
                {
                    var interval = new NumericUpDown { Left = 16, Top = 78, Width = 100, Maximum = 168, Value = current["hours"] };
                    dialog.Controls.AddRange(new Control[] {
                        new Label { Left = 16, Top = 12, Width = 425, Height = 62,
                            Text = "Интервал в часах (0 — выключить). Сервер сохранит базу и пакеты в папке backups. После успешной автокопии удаляются автоматические копии старше 30 дней." },
                        interval, new Button { Left = 225, Top = 116, Width = 110, Text = "Сохранить", DialogResult = DialogResult.OK },
                        new Button { Left = 344, Top = 116, Width = 90, Text = "Отмена", DialogResult = DialogResult.Cancel } });
                    if (dialog.ShowDialog(this) != DialogResult.OK) return;
                    int hours = (int)interval.Value;
                    await Task.Run(() => source.Json<object>("PUT", route, new { hours }));
                    SetOperationResult(hours == 0 ? "Автокопирование отключено." : "Интервал резервных копий, ч: " + hours);
                }
            }
            catch (Exception error) { ShowError(error); }
        }

        private void BindOverview()
        {
            overviewGrid.DataSource = overviewClients.Select(c => new
                {
                    Компьютер = c.MachineName, Профиль = c.UserName, Связь = c.Online ? "Есть" : "Нет",
                    Последняя_связь = LocalTime(c.LastSeenUtc), Клиент = c.AppVersion, Агент = c.AgentVersion,
                    Таймер = c.TimerMinutes + " мин · " + (c.InheritedTimer ? "общий" : "профиль"),
                    Политика = c.AppliedPolicyRevision == c.PolicyRevision ? "Применена" : "Ожидает применения",
                    Ошибка = c.LastError
                }).ToList();
            FormatGrid(overviewGrid, "overview");
        }

        private async Task LoadOverviewAsync()
        {
            CentralApi source = api;
            if (source == null || loadingOverview) return;
            loadingOverview = true;
            try
            {
                var result = await Task.Run(() => new {
                    Profiles = source.Json<List<ClientSummary>>("GET", "/api/v1/admin/clients", null),
                    Pending = source.Json<List<PendingEnrollmentSummary>>("GET", "/api/v1/admin/enrollments", null)
                        .Count(r => r.Status == "Ожидает решения"),
                    Open = source.Json<List<SessionSnapshot>>("GET", "/api/v1/admin/open-sessions", null).Count(s => s.Status == "active")
                });
                if (source != api || IsDisposed) return;
                overviewClients = result.Profiles;
                SetOverviewMetrics(OfflineComputers(overviewClients).Count, result.Pending, result.Open,
                    overviewClients.Count(HasUpdateError));
                overviewInfo.Text = "Обновлено " + DateTime.Now.ToString("T");
                BindOverview();
            }
            catch (Exception error) { if (!IsDisposed) overviewInfo.Text = "Сводка устарела. " + error.GetBaseException().Message; }
            finally { loadingOverview = false; }
        }

        private async Task ChangePeriodAsync(bool extend)
        {
            var row = sessionsGrid.CurrentRow;
            var item = row == null ? null : row.Tag as SessionSnapshot;
            if (item == null || api == null || item.Status != "active" || item.IntervalSequence <= 0 || !item.TimerRemainingSeconds.HasValue)
            {
                SetOperationResult("Выберите подтверждённую сессию.");
                return;
            }
            var target = api;
            string action = extend ? "Продлить на" : "Задать остаток";
            var age = snapshotAge.Elapsed;
            int remaining = item.TimerRemainingSeconds.Value - (int)age.TotalSeconds;
            if (remaining <= 0) { SetOperationResult("Срок истёк. Обновите список."); return; }
            var opened = Stopwatch.StartNew();
            using (var dialog = new Form { Text = action + " · " + item.Nickname, Width = 455, Height = 180,
                StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog })
            {
                var minutes = new NumericUpDown { Left = 15, Top = 12, Minimum = 1, Maximum = 480, Value = 5 };
                var preview = new Label { Left = 15, Top = 48, Width = 410, Height = 42 };
                var ok = new Button { Left = 230, Top = 94, Width = 95, Text = "Подтвердить", DialogResult = DialogResult.OK };
                var cancel = new Button { Left = 333, Top = 94, Text = "Отмена", DialogResult = DialogResult.Cancel };
                Action render = delegate {
                    int seconds = (int)minutes.Value * 60 + (extend ? remaining - (int)opened.Elapsed.TotalSeconds : 0);
                    ok.Enabled = seconds <= 28800 && remaining > opened.Elapsed.TotalSeconds;
                    preview.Text = item.HubId + " / " + item.UsbPort + " · " + action + " (мин)\r\n" +
                        (ok.Enabled ? "Ориентировочно до " + DateTime.Now.AddSeconds(seconds).ToString("g") : "Проверьте срок и лимит 480 мин.");
                };
                minutes.ValueChanged += delegate { render(); };
                render();
                dialog.Controls.AddRange(new Control[] { minutes, preview, ok, cancel });
                if (dialog.ShowDialog(this) != DialogResult.OK || target != api) return;
                var change = new { item.SessionId, item.IntervalSequence, Minutes = (int)minutes.Value,
                    Type = extend ? "ADD_TIMER" : "SET_TIMER" };
                try
                {
                    await Task.Run(() => target.Json<object>("POST", "/api/v1/admin/clients/" +
                        Uri.EscapeDataString(item.ClientId) + "/timer", change));
                    SetOperationResult("Команда отправлена. Ожидается подтверждение клиента. Статус на вкладке «Компьютеры».");
                }
                catch (Exception error) { ShowError(error); }
            }
        }

        private void UpdateSessionActions()
        {
            var row = sessionsGrid.CurrentRow;
            var session = row == null ? null : row.Tag as SessionSnapshot;
            extendSession.Enabled = setSessionTime.Enabled = api != null && session != null && row.Visible &&
                session.Status == "active" && session.IntervalSequence > 0 &&
                session.TimerRemainingSeconds > snapshotAge.Elapsed.TotalSeconds;
        }

        private void RenderCountdown()
        {
            int elapsed = (int)snapshotAge.Elapsed.TotalSeconds;
            foreach (DataGridViewRow row in sessionsGrid.Rows)
            {
                var session = (SessionSnapshot)row.Tag;
                if (session == null) continue;
                int? seconds = session.TimerRemainingSeconds - elapsed;
                row.Cells["Remaining"].Value = session.Status == "unconfirmed" ? "Отключение не подтверждено" :
                    session.Status == "offline" ? "Нет связи" : !seconds.HasValue ? "Нет данных" :
                    seconds <= 0 ? "Срок истёк, ждём STOP" : TimeSpan.FromSeconds(seconds.Value).ToString(@"hh\:mm\:ss");
            }
            UpdateSessionActions();
        }

        private async Task RefreshSessionsAsync()
        {
            CentralApi current = api;
            if (current == null || loadingSessions) return;
            loadingSessions = true;
            try
            {
                var sessions = await Task.Run(delegate {
                    return current.Json<List<SessionSnapshot>>("GET", "/api/v1/admin/open-sessions?includeUnconfirmed=1", null);
                });
                if (IsDisposed || current != api) return;
                var rows = sessionsGrid.Rows.Cast<DataGridViewRow>().ToDictionary(r => ((SessionSnapshot)r.Tag).SessionId);
                foreach (var session in sessions)
                {
                    DataGridViewRow row;
                    if (!rows.TryGetValue(session.SessionId, out row))
                        row = sessionsGrid.Rows[sessionsGrid.Rows.Add()];
                    rows.Remove(session.SessionId);
                    var client = clients.FirstOrDefault(c => c.Id == session.ClientId);
                    row.Tag = session;
                    row.SetValues(client == null ? session.ClientId : client.MachineName,
                        client == null ? "" : client.UserName, String.IsNullOrEmpty(session.Nickname) ? session.Model : session.Nickname,
                        session.HubId, session.UsbPort, session.TimerLimitMinutes, "", session.Vpn);
                }
                foreach (var old in rows.Values) sessionsGrid.Rows.Remove(old);
                ApplySessionScope();
                snapshotAge.Restart();
                RenderCountdown();
                UpdateSessionReport();
            }
            catch (Exception error)
            {
                if (!IsDisposed && current == api) sessionStatus.Text = "Данные устарели. " + error.GetBaseException().Message;
            }
            finally
            {
                loadingSessions = false;
                if (current == api) sessionPoll.Restart();
            }
        }

        private async Task ConnectAsync()
        {
            SetBusy(true, "Подключение к серверу…");
            try
            {
                var target = new CentralApi { ServerUrl = serverText.Text.Trim() };
                var loaded = await Task.Run(() => target.Json<List<ClientSummary>>("GET", "/api/v1/admin/clients", null));
                if (IsDisposed) return;
                api = target;
                clients = loaded ?? new List<ClientSummary>();
                SelectClientRow(null);
                enrollmentsGrid.DataSource = null;
                auditGrid.DataSource = null;
                checkedRequests.Clear();
                checkedUpdates.Clear();
                journalProfiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                logSessions.Clear();
                loadedLogProfiles.Clear();
                logsGrid.DataSource = null;
                overviewClients.Clear();
                overviewInfo.Text = "";
                SetOverviewMetrics(null, null, null, null);
                UpdateConnectionStatus();
                BindOverview();
                assignments.Clear();
                FilterAssignments();
                historyRows.Clear();
                loadedSessionHistory = false;
                FilterHistory();
                sessionsGrid.Rows.Clear();
                sessionPoll.Reset();
                SaveSettings();
                BindClientsGrid();
                BindUpdateClientsGrid();
                if (activeSection == Section.Tokens && tokenTabs.SelectedTab == sessionsPage) await RefreshSessionsAsync();
                await LoadMissingHistoryAsync();
                if (activeSection == Section.Overview && overviewTabs.SelectedTab == overview) await LoadOverviewAsync();
                await RefreshEnrollmentsAsync();
                await LoadHubsAsync(false);
                updateStatusTimer.Start();
                SetOperationResult("Подключено к " + api.ServerUrl + ". Компьютеров: " + clients.Count + ".");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task RefreshClientsWithFeedbackAsync()
        {
            SetBusy(true, "Обновляем список компьютеров…");
            try
            {
                await RefreshClientsAsync();
                SetOperationResult("Список обновлён. Компьютеров: " + clients.Count + ", в сети: " +
                    clients.Count(delegate(ClientSummary c) { return c.Online; }) + ".");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task RefreshClientsAsync()
        {
            RequireApi();
            var source = api;
            List<ClientSummary> loaded = await Task.Run(() => source.Json<List<ClientSummary>>("GET", "/api/v1/admin/clients", null));
            if (IsDisposed || source != api) return;
            clients = loaded ?? new List<ClientSummary>();
            BindClientsGrid();
            BindUpdateClientsGrid();
        }

        private void BindClientsGrid()
        {
            int horizontal = clientsGrid.HorizontalScrollingOffset;
            int firstRow = clientsGrid.FirstDisplayedScrollingRowIndex;
            CaptureGridLayout(clientsGrid, "clients");
            var selectedProfile = CurrentClientProfile();
            string selectedId = selectedProfile == null ? null : selectedProfile.Id;
            bindingClientRows = true;
            try
            {
                clientsGrid.DataSource = FilteredClients().Select(delegate(ClientSummary c)
                {
                    return new
                    {
                        Состояние = c.Online ? "В сети" : "Не в сети",
                        Компьютер = c.MachineName,
                        Пользователь = c.UserName,
                        SID = c.ProfileSid,
                        Установка = c.InstallationId,
                        Таймер = c.TimerMinutes + " мин · " + (c.InheritedTimer ? "общий" : "профиль"),
                        Программа = c.AppVersion,
                        Агент = c.AgentVersion,
                        Последняя_связь = LocalTime(c.LastSeenUtc),
                        Политика = c.PolicyRevision == c.AppliedPolicyRevision ? "Применена" : "Ожидает применения",
                        Обновление = c.UpdateStatus,
                        USB_серверы = c.HubStatus,
                        Команда = c.CommandStatus,
                        Результат_команды = c.CommandResult,
                        Ошибка = c.LastError,
                        Id = c.Id
                    };
                }).ToList();
                FormatGrid(clientsGrid, "clients");
                ApplyClientColumns();
                SelectClientRow(selectedId);
                if (firstRow >= 0 && firstRow < clientsGrid.Rows.Count)
                    clientsGrid.FirstDisplayedScrollingRowIndex = firstRow;
                if (clientsGrid.Rows.Count > 0) clientsGrid.HorizontalScrollingOffset = horizontal;
            }
            finally { bindingClientRows = false; }
            UpdateClientCard();
        }

        private async Task RefreshEnrollmentsWithFeedbackAsync()
        {
            SetBusy(true, "Обновляем заявки на подключение…");
            try
            {
                await RefreshEnrollmentsAsync();
                SetOperationResult("Заявки обновлены.");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task RefreshEnrollmentsInBackgroundAsync()
        {
            if (api == null || refreshingEnrollments) return;
            try { await RefreshEnrollmentsAsync(); }
            catch { }
        }

        private async Task RefreshEnrollmentsAsync()
        {
            if (refreshingEnrollments) return;
            refreshingEnrollments = true;
            try
            {
                CaptureGridLayout(enrollmentsGrid, "enrollments");
                CentralApi source = api;
                List<PendingEnrollmentSummary> requests = await Task.Run(() =>
                    source.Json<List<PendingEnrollmentSummary>>("GET", "/api/v1/admin/enrollments", null));
                if (IsDisposed || source != api) return;
                enrollmentsGrid.DataSource = (requests ?? new List<PendingEnrollmentSummary>()).Select(delegate(PendingEnrollmentSummary item)
                {
                    return new
                    {
                        Состояние = item.Status,
                        Компьютер = item.MachineName,
                        Пользователь = item.UserName,
                    SID = item.ProfileSid,
                    Установка = item.InstallationId,
                        Программа = item.AppVersion,
                        Агент = item.AgentVersion,
                        IP = item.LastIpAddress,
                        Получена = LocalTime(item.RequestedUtc),
                        Последний_запрос = LocalTime(item.LastRequestUtc),
                        Решение_принял = item.DecidedBy,
                        Id = item.Id
                    };
                }).ToList();
                FormatGrid(enrollmentsGrid, "enrollments");
                BindMarks(enrollmentsGrid, checkedRequests);
                enrollmentsGrid.ClearSelection();
                foreach (DataGridViewRow row in enrollmentsGrid.Rows)
                {
                    string status = Convert.ToString(row.Cells["Состояние"].Value);
                    if (status.IndexOf("Отклонена", StringComparison.OrdinalIgnoreCase) >= 0)
                        row.DefaultCellStyle.BackColor = ConsoleAppearance.Use(ConsoleAppearance.NegativeTint, SystemColors.Window);
                    else if (status.IndexOf("Разрешена", StringComparison.OrdinalIgnoreCase) >= 0)
                        row.DefaultCellStyle.BackColor = ConsoleAppearance.Use(ConsoleAppearance.PositiveTint, SystemColors.Window);
                    else
                        row.DefaultCellStyle.BackColor = ConsoleAppearance.Use(ConsoleAppearance.Header, SystemColors.Window);
                }
            }
            finally { refreshingEnrollments = false; }
        }

        private async Task DecideEnrollmentsAsync(bool approve)
        {
            var ids = checkedRequests.ToList();
            if (api == null || !connectButton.Enabled || ids.Count == 0)
            {
                SetOperationResult("Отметьте галочками одну или несколько заявок.");
                return;
            }
            CentralApi source = api;
            string action = approve ? "разрешение" : "отклонение";
            SetBusy(true, "Выполняется " + action + " заявок…");
            try
            {
                var completed = new List<string>();
                var failed = new List<string>();
                await Task.Run(delegate
                {
                    foreach (string id in ids)
                    {
                        try
                        {
                            source.Json<object>("POST", "/api/v1/admin/enrollments/" + Uri.EscapeDataString(id) +
                                (approve ? "/approve" : "/reject"), null);
                            completed.Add(id);
                        }
                        catch (Exception error) { failed.Add(error.GetBaseException().Message); }
                    }
                });
                if (IsDisposed || source != api) return;
                checkedRequests.ExceptWith(completed);
                BindMarks(enrollmentsGrid, checkedRequests);
                await RefreshEnrollmentsAsync();
                SetOperationResult((approve ? "Разрешено заявок: " : "Отклонено заявок: ") + completed.Count +
                    (failed.Count == 0 ? "." : ". Ошибок: " + failed.Count + ". " + failed[0]));
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task ClearEnrollmentsAsync()
        {
            int count = enrollmentsGrid.Rows.Count;
            if (count == 0)
            {
                MessageBox.Show(this, "Список заявок уже пуст.", "DistControl",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string message =
                "Удалить все заявки из списка? Всего заявок: " + count + ".\r\n\r\n" +
                "Зарегистрированные компьютеры не удаляются. Агенты, которые ещё не " +
                "получили разрешение, отправят новые заявки автоматически.";
            if (MessageBox.Show(this, message, "Очистка списка заявок",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;

            SetBusy(true, "Очищаем список заявок…");
            try
            {
                await Task.Run(delegate
                {
                    api.Json<object>("DELETE", "/api/v1/admin/enrollments", null);
                });
                await RefreshEnrollmentsAsync();
                SetOperationResult("Список заявок очищен. Удалено записей: " + count + ".");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task LoadHubsAsync(bool feedback)
        {
            if (api == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
            if (feedback) SetBusy(true, "Получаем список USB-серверов…");
            try
            {
                HubConfiguration hubs = await Task.Run(delegate
                {
                    return api.Json<HubConfiguration>("GET", "/api/v1/admin/hubs", null);
                });
                bool usingDiscovered = hubs != null && String.IsNullOrWhiteSpace(hubs.ManualHubs) &&
                    !String.IsNullOrWhiteSpace(hubs.DiscoveredManualHubs);
                string displayed = hubs == null ? "" :
                    (usingDiscovered ? hubs.DiscoveredManualHubs : hubs.ManualHubs) ?? "";
                string[] entries = displayed
                    .Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                hubsText.Text = String.Join(Environment.NewLine, entries);
                hubsInfo.Text = usingDiscovered
                    ? "Адреса обнаружены в dkcl.ini клиентов. Проверьте список и нажмите «Сохранить и применить»."
                    : hubs == null || String.IsNullOrWhiteSpace(hubs.Revision)
                    ? "Клиенты ещё не передали адреса. Они продолжают использовать свой текущий dkcl.ini."
                    : "Последнее изменение: " + LocalTime(hubs.UpdatedUtc) + " | " + hubs.UpdatedBy;
                if (feedback) SetOperationResult("Список USB-серверов обновлён.");
            }
            catch (Exception error) { ShowError(error); }
            finally { if (feedback) SetBusy(false, null); }
        }

        private static string NormalizeHub(string input)
        {
            string[] parts = input.Split(':');
            string[] octets = parts[0].Split('.');
            int port = 6565;
            if (parts.Length > 2 || octets.Length != 4 ||
                (parts.Length == 2 && (!Int32.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out port)
                    || port < 1 || port > 65535))) return null;
            foreach (string octet in octets)
            {
                byte value;
                if (!Byte.TryParse(octet, NumberStyles.None, CultureInfo.InvariantCulture, out value) ||
                    octet != value.ToString(CultureInfo.InvariantCulture)) return null;
            }
            return parts[0] + ":" + port;
        }

        private async Task SaveHubsAsync()
        {
            if (api == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
            var entries = hubsText.Text.Split(new[] { ',', ';', '\r', '\n', '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            var normalized = new List<string>();
            foreach (string entry in entries)
            {
                string endpoint = NormalizeHub(entry);
                if (endpoint == null) { MessageBox.Show(this, "Некорректный адрес: " + entry); return; }
                if (!normalized.Contains(endpoint)) normalized.Add(endpoint);
            }
            string value = String.Join(",", normalized.ToArray());
            string question = String.IsNullOrWhiteSpace(value)
                ? "Список пуст. После применения клиенты удалят управляемые маршруты и отключатся от всех USB-серверов. Продолжить?"
                : "Новый список будет применён ко всем подключённым клиентам. Служба dkclient на каждом компьютере кратковременно перезапустится. Продолжить?";
            if (MessageBox.Show(this, question, "DistControl", MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning) != DialogResult.Yes) return;

            SetBusy(true, "Сохраняем список USB-серверов…");
            try
            {
                HubConfiguration saved = await Task.Run(delegate
                {
                    return api.Json<HubConfiguration>("PUT", "/api/v1/admin/hubs",
                        new HubConfigurationUpdateRequest { ManualHubs = value });
                });
                hubsInfo.Text = "Сохранено: " + LocalTime(saved.UpdatedUtc) + " | " + saved.UpdatedBy;
                hubsText.Text = String.Join(Environment.NewLine,
                    (saved.ManualHubs ?? "").Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries));
                SetOperationResult("Список USB-серверов сохранён. Агенты применят его при ближайшей связи.");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task RefreshUpdateClientsWithFeedbackAsync()
        {
            SetBusy(true, "Обновляем статусы установки на компьютерах…");
            try
            {
                await RefreshUpdateClientsAsync();
                SetOperationResult("Статусы обновлений актуализированы.");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task RefreshUpdateClientsInBackgroundAsync()
        {
            if (api == null || refreshingUpdateClients) return;
            try { await RefreshUpdateClientsAsync(); }
            catch (Exception error) { updateSummaryLabel.Text = "Нет связи: " + HumanError(error); }
        }

        private async Task RefreshUpdateClientsAsync()
        {
            if (refreshingUpdateClients) return;
            refreshingUpdateClients = true;
            CentralApi source = api;
            try
            {
                RequireApi();
                List<ClientSummary> loaded = await Task.Run(delegate
                {
                    return source.Json<List<ClientSummary>>("GET", "/api/v1/admin/clients", null);
                });
                if (IsDisposed || source != api) return;
                clients = loaded ?? new List<ClientSummary>();
                BindClientsGrid();
                BindUpdateClientsGrid();
            }
            finally { refreshingUpdateClients = false; }
        }

        private void BindUpdateClientsGrid()
        {
            CaptureGridLayout(updateClientsGrid, "updates");
            updateClientsGrid.DataSource = clients.Where(c => updateFilter.SelectedIndex != 1 || HasUpdateError(c)).Select(delegate(ClientSummary c)
            {
                return new
                {
                    Состояние = c.Online ? "В сети" : "Не в сети",
                    Компьютер = c.MachineName,
                    Пользователь = c.UserName,
                    Установлено = c.AppVersion,
                    Назначено = c.DesiredVersion,
                    Этап = UpdateStage(c),
                    Последняя_связь = LocalTime(c.LastSeenUtc),
                    Ошибка = c.LastError,
                    Id = c.Id
                };
            }).ToList();
            FormatGrid(updateClientsGrid, "updates");

            checkedUpdates.IntersectWith(clients.Select(c => c.Id));
            BindMarks(updateClientsGrid, checkedUpdates, false);
            updateClientsGrid.ClearSelection();
            foreach (DataGridViewRow row in updateClientsGrid.Rows)
            {
                string id = Convert.ToString(row.Cells["Id"].Value);
                ClientSummary client = clients.FirstOrDefault(delegate(ClientSummary c) { return c.Id == id; });
                if (client == null) continue;
                if (!String.IsNullOrWhiteSpace(client.LastError) ||
                    (!String.IsNullOrWhiteSpace(client.UpdateStatus) &&
                     client.UpdateStatus.IndexOf("не установлено", StringComparison.OrdinalIgnoreCase) >= 0))
                    row.DefaultCellStyle.BackColor = ConsoleAppearance.Use(ConsoleAppearance.NegativeTint, SystemColors.Window);
                else if (!String.IsNullOrWhiteSpace(client.DesiredVersion) && VersionsEquivalent(client.AppVersion, client.DesiredVersion))
                    row.DefaultCellStyle.BackColor = ConsoleAppearance.Use(ConsoleAppearance.PositiveTint, SystemColors.Window);
                else if (!String.IsNullOrWhiteSpace(client.DesiredVersion))
                    row.DefaultCellStyle.BackColor = ConsoleAppearance.Use(ConsoleAppearance.Header, SystemColors.Window);
                else if (!client.Online)
                    row.DefaultCellStyle.ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText : Muted;
            }

            int pending = clients.Count(delegate(ClientSummary c)
            {
                return !String.IsNullOrWhiteSpace(c.DesiredVersion) && !VersionsEquivalent(c.AppVersion, c.DesiredVersion);
            });
            int installed = clients.Count(delegate(ClientSummary c)
            {
                return !String.IsNullOrWhiteSpace(c.DesiredVersion) && VersionsEquivalent(c.AppVersion, c.DesiredVersion);
            });
            updateSummaryLabel.Text = "Компьютеров: " + clients.Count + " | устанавливается/ожидает: " + pending + " | установлено: " + installed;
        }

        private static string UpdateStage(ClientSummary client)
        {
            if (String.IsNullOrWhiteSpace(client.DesiredVersion)) return "Не назначено";
            if (VersionsEquivalent(client.AppVersion, client.DesiredVersion)) return "Установлено успешно";
            if (!client.Online) return "Ожидает подключения компьютера";
            return String.IsNullOrWhiteSpace(client.UpdateStatus) ? "Ожидает получения задания агентом" : client.UpdateStatus;
        }

        private string ReadUpdatePackageVersion(string path)
        {
            using (ZipArchive archive = ZipFile.OpenRead(path))
            {
                ZipArchiveEntry entry = archive.GetEntry("manifest.json");
                if (entry == null) throw new InvalidDataException("В ZIP-пакете отсутствует manifest.json.");
                using (StreamReader reader = new StreamReader(entry.Open(), Encoding.UTF8, true))
                {
                    UpdatePackageManifest manifest = json.Deserialize<UpdatePackageManifest>(reader.ReadToEnd());
                    if (manifest == null || String.IsNullOrWhiteSpace(manifest.Version))
                        throw new InvalidDataException("В manifest.json не указана версия обновления.");
                    return manifest.Version.Trim();
                }
            }
        }

        private async Task EditPolicyAsync()
        {
            ClientSummary client = SelectedClient();
            if (client == null) return;
            SetOperationResult("Проверяем профиль Windows на " + client.MachineName + "…");
            var source = api;
            try
            {
                string sid = await Task.Run(() => ProfilePicker.ResolveEditorSid(client.ProfileSid, client.UserName, ResolveAccountSid));
                if (IsDisposed || source != api) return;
                await OpenProfileAccessAsync(client.MachineName, sid, client);
            }
            catch (Exception error) { if (!IsDisposed && source == api) ShowError(error); }
        }

        private async Task OpenLivePolicyAsync(string computer, string sid)
        {
            string key = computer + "/" + sid;
            Process existing;
            if (policyEditors.TryGetValue(key, out existing) && !existing.HasExited)
            {
                IntPtr window = ProfilePicker.EditorWindow(existing);
                if (window != IntPtr.Zero) ProfilePicker.ActivateEditor(window);
                SetOperationResult(window == IntPtr.Zero
                    ? "Windows ещё открывает профиль на " + computer + "…"
                    : "Редактор профиля на " + computer + " уже открыт.");
                return;
            }

            var source = api;
            using (Process process = ProfilePicker.StartEditor(computer, sid, false))
            {
                policyEditors[key] = process;
                try
                {
                    SetOperationResult("Windows открывает allow.json на " + computer + "…");
                    var closed = Task.Run(delegate { process.WaitForExit(); });
                    if (await Task.WhenAny(closed, Task.Delay(10000)) != closed && !IsDisposed && source == api)
                    {
                        SetOperationResult(ProfilePicker.EditorWindow(process) == IntPtr.Zero
                            ? "Windows ещё не получила профиль с " + computer + ". Проверьте доступ к ПК."
                            : "Редактор профиля на " + computer + " открыт.");
                    }
                    await closed;
                    if (IsDisposed || source != api) return;
                    if (process.ExitCode != 0)
                    {
                        SetOperationResult("Не удалось открыть allow.json на " + computer +
                            ". Причина указана в окне DistControl Admin.", true);
                        return;
                    }
                    if (source != null) await RefreshClientsAsync();
                    if (!IsDisposed && source == api)
                        SetOperationResult("Редактор профиля на " + computer + " закрыт.");
                }
                finally
                {
                    Process tracked;
                    if (policyEditors.TryGetValue(key, out tracked) && ReferenceEquals(tracked, process))
                        policyEditors.Remove(key);
                }
            }
        }

        private async Task ForceDisconnectAsync()
        {
            ClientSummary client = SelectedClient();
            if (client == null) return;
            if (!client.Online)
            {
                MessageBox.Show(this,
                    "Компьютер сейчас не в сети. Команда не будет отправлена, пока агент недоступен.",
                    "DistControl", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string message =
                "Принудительно отключить все токены пользователя «" + client.UserName +
                "» на компьютере «" + client.MachineName + "»?\r\n\r\n" +
                "Токены других пользователей и других компьютеров затронуты не будут. " +
                "Используемые ими подключения останутся активными.";
            if (MessageBox.Show(this, message, "Принудительное отключение токенов",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;

            SetBusy(true, "Передаём команду отключения на " + client.MachineName + "…");
            try
            {
                await Task.Run(delegate
                {
                    api.Json<object>("POST", "/api/v1/admin/clients/" + client.Id + "/disconnect", null);
                });
                await RefreshClientsAsync();
                SetOperationResult("Команда отправлена. Агент выполнит её при ближайшем опросе сервера; результат появится в столбцах «Команда» и «Результат команды».");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task DeleteClientAsync()
        {
            ClientSummary client = SelectedClient();
            if (client == null) return;

            string activity = client.Online
                ? "Компьютер сейчас в сети. Работающий агент потеряет регистрацию и отправит новую заявку."
                : "Компьютер сейчас не в сети. Если агент снова запустится, он отправит новую заявку.";
            string message =
                "Удалить компьютер «" + client.MachineName + "» пользователя «" + client.UserName +
                "» из центрального управления?\r\n\r\n" + activity + "\r\n\r\n" +
                "Программа на компьютере не удаляется. Журнал токенов и история действий сохранятся.";
            if (MessageBox.Show(this, message, "Удаление компьютера",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;

            SetBusy(true, "Удаляем регистрацию компьютера " + client.MachineName + "…");
            try
            {
                await Task.Run(delegate
                {
                    api.Json<object>("DELETE", "/api/v1/admin/clients/" + client.Id, null);
                });
                await RefreshClientsAsync();
                SetOperationResult("Компьютер " + client.MachineName +
                    " удалён. Если агент продолжает работать, новая заявка появится автоматически.");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private static string CreatePolicyEditSessionDirectory(string settingsFile, string clientId)
        {
            string root = Path.Combine(Path.GetDirectoryName(settingsFile), "edit-sessions", clientId ?? "unknown");
            string directory = Path.Combine(root,
                DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + "-" +
                Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            return directory;
        }

        private static void TryDeletePolicyEditSession(string directory)
        {
            if (String.IsNullOrWhiteSpace(directory)) return;
            try
            {
                if (Directory.Exists(directory)) Directory.Delete(directory, true);
            }
            catch
            {
                // A failed cleanup is harmless; the next run uses a different isolated directory.
            }
        }

        private static PolicyChangeSummary SummarizePolicyChange(string beforeJson, string afterJson)
        {
            HashSet<string> before = PolicyAccessKeys(beforeJson);
            HashSet<string> after = PolicyAccessKeys(afterJson);
            return new PolicyChangeSummary
            {
                BeforeCount = before.Count,
                AfterCount = after.Count,
                AddedCount = after.Count(delegate(string key) { return !before.Contains(key); }),
                RemovedCount = before.Count(delegate(string key) { return !after.Contains(key); })
            };
        }

        private static HashSet<string> PolicyAccessKeys(string policyJson)
        {
            JavaScriptSerializer serializer = new JavaScriptSerializer { MaxJsonLength = Int32.MaxValue };
            Dictionary<string, object> root = serializer.DeserializeObject(policyJson) as Dictionary<string, object>;
            if (root == null) throw new InvalidDataException("Корень allow.json должен быть объектом.");

            HashSet<string> result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            object assignmentsValue;
            IList assignments = root.TryGetValue("userAssignments", out assignmentsValue)
                ? assignmentsValue as IList : null;
            if (assignments == null) throw new InvalidDataException("В allow.json отсутствует массив userAssignments.");

            for (int assignmentIndex = 0; assignmentIndex < assignments.Count; assignmentIndex++)
            {
                Dictionary<string, object> assignment = assignments[assignmentIndex] as Dictionary<string, object>;
                if (assignment == null) continue;
                List<string> principals = new List<string>();
                AddPolicyPrincipals(principals, assignment, "users", "user:");
                AddPolicyPrincipals(principals, assignment, "groups", "group:");
                if (principals.Count == 0) principals.Add("assignment:" + assignmentIndex);

                object rulesValue;
                IList rules = assignment.TryGetValue("allowedDevices", out rulesValue)
                    ? rulesValue as IList : null;
                if (rules == null) continue;
                foreach (object ruleValue in rules)
                {
                    Dictionary<string, object> rule = ruleValue as Dictionary<string, object>;
                    if (rule == null) continue;
                    var identity = new List<string>();
                    foreach (var key in new[] { "endpoint", "hubIp", "serial" })
                    {
                        object value;
                        identity.Add(rule.TryGetValue(key, out value) ? (value as string ?? "").Trim() : "");
                    }
                    if (identity[0].Length == 0 && identity[2].Length == 0) continue;
                    foreach (string principal in principals) result.Add(principal + "\u001f" + String.Join("\u001f",identity));
                }
            }
            return result;
        }

        private static void AddPolicyPrincipals(
            List<string> target, Dictionary<string, object> assignment, string propertyName, string prefix)
        {
            object value;
            IList principals = assignment.TryGetValue(propertyName, out value) ? value as IList : null;
            if (principals == null) return;
            foreach (object principalValue in principals)
            {
                string principal = Convert.ToString(principalValue, CultureInfo.InvariantCulture);
                if (!String.IsNullOrWhiteSpace(principal)) target.Add(prefix + principal.Trim());
            }
        }

        private async Task EditTimerAsync(bool global = false)
        {
            if (api == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
            ClientSummary client = global ? null : SelectedClient();
            if (!global && client == null) return;
            SetBusy(true, "Читаем лимит таймера…");
            try
            {
                string route = global ? "/api/v1/admin/timers" : "/api/v1/admin/clients/" + client.Id + "/policy";
                CentralApi target = api;
                var common = await Task.Run(() => target.Json<TimerSettings>("GET", "/api/v1/admin/timers", null));
                var current = global ? null : await Task.Run(() => target.Json<PolicyResponse>("GET", route, null));
                var policy = global ? new Dictionary<string, object>() : json.Deserialize<Dictionary<string, object>>(current.PolicyJson);
                object saved;
                int configured = policy.TryGetValue("timerLimitMinutes", out saved) && saved is int ? (int)saved : 0;
                if (global) configured = common.Minutes;
                using (var dialog = new Form { Text = global ? "Общий таймер" : "Таймер · " + client.UserName, Width = 415, Height = 165,
                    StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog,
                    MaximizeBox = false, MinimizeBox = false })
                {
                    var label = new Label { Left = 12, Top = 12, Width = 380,
                        Text = global ? "Лимит новых подключений, от 1 до 480 минут" : "Лимит в минутах. 0 — наследовать общий (" + common.Minutes + " мин)" };
                    var input = new NumericUpDown { Left = 12, Top = 42, Width = 100, Minimum = global ? 1 : 0,
                        Maximum = 480, Value = Math.Max(0, Math.Min(480, configured)) };
                    var save = new Button { Left = 198, Top = 78, Width = 100, Text = "Сохранить", DialogResult = DialogResult.OK };
                    var cancel = new Button { Left = 305, Top = 78, Width = 85, Text = "Отмена", DialogResult = DialogResult.Cancel };
                    dialog.Controls.AddRange(new Control[] { label, input, save, cancel });
                    dialog.AcceptButton = save;
                    dialog.CancelButton = cancel;
                    if (dialog.ShowDialog(this) != DialogResult.OK || (int)input.Value == configured) return;
                    if (global) common.Minutes = (int)input.Value;
                    else if (input.Value == 0) policy.Remove("timerLimitMinutes");
                    else policy["timerLimitMinutes"] = (int)input.Value;
                }
                if (global) await Task.Run(() => target.Json<TimerSettings>("PUT", route, common));
                else
                {
                    var request = new PolicyUpdateRequest { ExpectedRevision = current.Revision, PolicyJson = json.Serialize(policy) };
                    await Task.Run(() => target.Json<PolicyResponse>("PUT", route, request));
                }
                await RefreshClientsAsync();
                SetOperationResult("Лимит сохранён. Он вступит в силу при следующем подключении токена после синхронизации.");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task ImportPolicyAsync(bool history = false)
        {
            ClientSummary client = SelectedClient();
            if (client == null) return;
            if (api == null)
            {
                ShowPolicyHistoryNotice(client, "Подключитесь к серверу DistControl, чтобы открыть серверные копии.");
                return;
            }
            if (policyTransferInProgress)
            {
                SetOperationResult("Дождитесь завершения текущей операции с серверными копиями.");
                return;
            }
            if (String.IsNullOrWhiteSpace(client.ProfileSid))
            {
                ShowPolicyHistoryNotice(client, "В регистрации этого агента нет SID профиля. " +
                    "Серверные копии появятся после регистрации агента с SID и синхронизации доступов.");
                return;
            }
            string route = "/api/v1/admin/clients/" + client.Id;
            string path, imported, revision = "";
            var source = api;
            policyTransferInProgress = true;
            bool updating = false;
            SetOperationResult("Проверяем доступы " + client.UserName + " на " + client.MachineName + "…");
            try
            {
                if (history)
                {
                    var versions = await Task.Run(() => source.Json<List<PolicyVersion>>("GET",route+"/policy-history",null));
                    if (IsDisposed || source != api) return;
                    if (versions == null || versions.Count == 0)
                    {
                        ShowPolicyHistoryNotice(client, "Сервер пока не получил резервную копию доступов от этого агента.");
                        return;
                    }
                    using (var form = new Form { Text = client.UserName + " · " + client.MachineName,
                        Width=560, Height=380, StartPosition=FormStartPosition.CenterParent })
                    {
                        var list = new ListBox { Dock=DockStyle.Fill };
                        foreach (var v in versions)
                        {
                            if (v.ProfileSid != client.ProfileSid) throw new InvalidDataException("SID копии не совпадает.");
                            list.Items.Add(DateTimeOffset.Parse(v.CreatedUtc).ToLocalTime().ToString("g")+"    "+v.Revision.Substring(0,16));
                        }
                        list.SelectedIndex=0;
                        var preview = new Button { Dock=DockStyle.Bottom, Height=36, Text="Сравнить с политикой сервера", DialogResult=DialogResult.OK };
                        form.Controls.Add(list);
                        form.Controls.Add(preview);
                        if (form.ShowDialog(this)!=DialogResult.OK || list.SelectedIndex<0) return;
                        revision=versions[list.SelectedIndex].Revision;
                        path=list.SelectedItem.ToString();
                    }
                }
                else
                {
                    using (var dialog = new OpenFileDialog { Title="Выберите резервный allow.json",
                        Filter="Политика DistControl|*.json|Все файлы|*.*", CheckFileExists=true })
                    {
                        if (dialog.ShowDialog(this)!=DialogResult.OK) return;
                        path=dialog.FileName;
                    }
                }
                var current = await Task.Run(() => source.Json<PolicyResponse>("GET",route+"/policy",null));
                if (IsDisposed || source != api) return;
                if (current.ProfileSid != client.ProfileSid || String.IsNullOrEmpty(current.ProfileSid))
                    throw new InvalidDataException("Не подтверждён SID выбранного профиля.");
                if (history)
                {
                    var version = await Task.Run(() => source.Json<PolicyResponse>("GET",route+"/policy-history/"+revision,null));
                    if (version.ProfileSid != current.ProfileSid || version.Revision != current.Revision)
                        throw new InvalidOperationException("Данные профиля изменились. Повторите сравнение.");
                    imported = version.PolicyJson;
                }
                else imported = File.ReadAllText(path, Encoding.UTF8);
                PolicyChangeSummary summary = SummarizePolicyChange(current.PolicyJson, imported);
                string message =
                    "Восстановить выбранный allow.json на компьютере «" + client.MachineName + "»?\r\n\r\n" +
                    client.UserName + " · " + client.ProfileSid + "\r\nРазрешений на сервере: " + summary.BeforeCount + "\r\n" +
                    "Разрешений будет: " + summary.AfterCount + "\r\n" +
                    "Добавится: " + summary.AddedCount + "\r\n" +
                    "Удалится: " + summary.RemovedCount + "\r\n\r\n" +
                    (history ? "Версия: " : "Файл: ") + path +
                    "\r\nВосстановление может вернуть отозванные права. Локальные изменения могут отличаться от серверной политики.";
                if (MessageBox.Show(this, message, "Восстановление политики",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;

                if (summary.IsMassExpansion && MessageBox.Show(this,
                    "Резервный файл массово расширяет доступ: добавляется " + summary.AddedCount +
                    " токенов. Подтвердите это изменение отдельно.",
                    "Подтверждение массового изменения", MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;

                PolicyUpdateRequest request = new PolicyUpdateRequest
                {
                    ExpectedRevision = current.Revision,
                    RestoreVersion = revision,
                    PolicyJson = history ? "" : imported,
                    ConfirmMassExpansion = summary.IsMassExpansion
                };
                if (IsDisposed || source != api) return;
                if (!connectButton.Enabled)
                {
                    SetOperationResult("Дождитесь окончания текущей операции и повторите восстановление.");
                    return;
                }
                updating = true;
                SetBusy(true, "Восстанавливаем политику на сервере…");
                await Task.Run(delegate
                {
                    source.Json<PolicyResponse>("PUT", route+"/policy", request);
                });
                await RefreshClientsAsync();
                SetOperationResult("Резервный allow.json сохранён на сервере и ожидает применения клиентом.");
            }
            catch (Exception error) { ShowError(error); }
            finally
            {
                policyTransferInProgress = false;
                if (updating && !IsDisposed) SetBusy(false, null);
            }
        }

        private void ShowPolicyHistoryNotice(ClientSummary client, string description)
        {
            SetOperationResult(description);
            MessageBox.Show(this, client.MachineName + " · " + client.UserName + "\r\n\r\n" + description,
                "История доступов", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private async Task RefreshLogsAsync(bool selectedComputer = false)
        {
            if (api == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
            if (historyLoading) return;
            var profile = selectedComputer ? SelectedClient() : null;
            if (selectedComputer && profile == null) return;
            var source = api;
            var scope = journalProfiles;
            historyLoading = true;
            try
            {
                if (profile != null)
                {
                    historySearch.Clear();
                    historyFrom.Checked = historyTo.Checked = false;
                    SetJournalProfiles(new[] { profile.Id });
                    historySource.SelectedIndex = 1;
                    ShowTokenView(historyPage);
                }
                scope = journalProfiles;
                var targets = clients.Where(c => InJournalScope(c.Id)).ToArray();
                if (targets.Length == 0) { SetOperationResult("Нет доступных профилей для загрузки журнала."); return; }
                historyResult.Text = "Загрузка журнала агента…";
                var sessions = await Task.Run(delegate
                {
                    var built = new List<TokenSession>();
                    foreach (var client in targets)
                    {
                        var records = source.Json<List<CentralLogRecord>>("GET",
                            "/api/v1/admin/logs?clientId=" + Uri.EscapeDataString(client.Id) + "&limit=5000", null);
                        var profileSessions = BuildTokenSessions(records ?? new List<CentralLogRecord>(), client.MachineName);
                        foreach (var session in profileSessions) session.ClientId = client.Id;
                        built.AddRange(profileSessions);
                    }
                    ResolveEmployeeNames(built);
                    return built.OrderByDescending(session => session.Disconnected ?? session.Connected).ToList();
                });
                if (!IsDisposed && source == api)
                {
                    logSessions = sessions;
                    loadedLogProfiles = new HashSet<string>(targets.Select(c => c.Id), StringComparer.OrdinalIgnoreCase);
                    FilterHistory();
                }
            }
            catch (Exception error) { if (!IsDisposed && source == api) ShowError(error); }
            finally
            {
                historyLoading = false;
                if (!IsDisposed) UpdateHistoryReport();
            }
            if (!IsDisposed && (!AgentJournalSelected || scope != journalProfiles || source != api))
                await LoadMissingHistoryAsync();
        }

        private static List<TokenSession> BuildTokenSessions(List<CentralLogRecord> records, string computer)
        {
            List<TokenAuditEvent> events = records
                .Where(delegate(CentralLogRecord item)
                {
                    return (item.FileName ?? "").StartsWith("audit-", StringComparison.OrdinalIgnoreCase);
                })
                .Select(delegate(CentralLogRecord item) { return ParseTokenAuditEvent(item.Text); })
                .Where(delegate(TokenAuditEvent item) { return item != null; })
                .OrderBy(delegate(TokenAuditEvent item) { return item.Timestamp; })
                .ToList();
            List<TokenSession> result = new List<TokenSession>();
            Dictionary<string, TokenSession> open = new Dictionary<string, TokenSession>(StringComparer.OrdinalIgnoreCase);
            foreach (TokenAuditEvent item in events)
            {
                string key = item.User + "\n" + item.Endpoint;
                bool connected = String.Equals(item.Action, "USE", StringComparison.OrdinalIgnoreCase);
                bool disconnected = IsDisconnectAction(item.Action);
                bool success = String.Equals(item.Result, "OK", StringComparison.OrdinalIgnoreCase);
                if (connected && success)
                {
                    TokenSession previous;
                    if (open.TryGetValue(key, out previous))
                    {
                        previous.Status = "Нет записи об отключении";
                        result.Add(previous);
                    }
                    open[key] = NewSession(item, computer, "Подключён");
                    continue;
                }
                if (connected && !success)
                {
                    TokenSession failed = NewSession(item, computer, "Ошибка подключения");
                    failed.Connected = item.Timestamp;
                    result.Add(failed);
                    continue;
                }
                if (!disconnected) continue;
                if (!success)
                {
                    TokenSession failed = NewSession(item, computer, "Ошибка отключения");
                    failed.Disconnected = item.Timestamp;
                    result.Add(failed);
                    continue;
                }
                TokenSession session;
                if (open.TryGetValue(key, out session))
                {
                    open.Remove(key);
                    session.Disconnected = item.Timestamp;
                    session.Status = "Завершён";
                    result.Add(session);
                }
                else
                {
                    session = NewSession(item, computer, "Отключён, подключение было раньше");
                    session.Disconnected = item.Timestamp;
                    result.Add(session);
                }
            }
            foreach (TokenSession session in open.Values)
            {
                session.Status = "Подключён, отключение не зафиксировано";
                result.Add(session);
            }
            return result.OrderByDescending(delegate(TokenSession item)
            {
                return item.Disconnected ?? item.Connected ?? DateTime.MinValue;
            }).ToList();
        }

        private static TokenSession NewSession(TokenAuditEvent item, string computer, string status)
        {
            return new TokenSession
            {
                User = item.User,
                Employee = item.User,
                Computer = computer ?? "",
                Endpoint = item.Endpoint,
                Token = String.IsNullOrWhiteSpace(item.Token) ? item.Endpoint : item.Token,
                Product = item.Product,
                Connected = String.Equals(item.Action, "USE", StringComparison.OrdinalIgnoreCase)
                    ? (DateTime?)item.Timestamp : null,
                Network = NetworkDescription(item.Details),
                Status = status
            };
        }

        private static bool IsDisconnectAction(string action)
        {
            return String.Equals(action, "STOP USING OWN", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(action, "AUTO STOP", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(action, "AUTO STOP BEFORE VPN SWITCH", StringComparison.OrdinalIgnoreCase);
        }

        private static TokenAuditEvent ParseTokenAuditEvent(string line)
        {
            List<string> fields = ParseCsvLine(line ?? "");
            if (fields.Count < 9 || String.Equals(fields[0], "timestamp", StringComparison.OrdinalIgnoreCase)) return null;
            DateTime timestamp;
            if (!DateTime.TryParseExact(fields[0], "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeLocal, out timestamp) &&
                !DateTime.TryParse(fields[0], CultureInfo.CurrentCulture, DateTimeStyles.AssumeLocal, out timestamp)) return null;
            return new TokenAuditEvent
            {
                Timestamp = timestamp,
                User = fields[1],
                Action = fields[3],
                Endpoint = fields[4],
                Token = fields[5],
                Product = fields[6],
                Result = fields[7],
                Details = fields[8]
            };
        }

        private static List<string> ParseCsvLine(string line)
        {
            List<string> fields = new List<string>();
            StringBuilder current = new StringBuilder();
            bool quoted = false;
            for (int index = 0; index < line.Length; ++index)
            {
                char value = line[index];
                if (value == '"')
                {
                    if (quoted && index + 1 < line.Length && line[index + 1] == '"')
                    {
                        current.Append('"');
                        index++;
                    }
                    else quoted = !quoted;
                }
                else if (value == ',' && !quoted)
                {
                    fields.Add(current.ToString());
                    current.Clear();
                }
                else current.Append(value);
            }
            fields.Add(current.ToString());
            return fields;
        }

        private void ResolveEmployeeNames(List<TokenSession> sessions)
        {
            foreach (string user in sessions.Select(delegate(TokenSession item) { return item.User; })
                .Where(delegate(string value) { return !String.IsNullOrWhiteSpace(value); })
                .Distinct(StringComparer.OrdinalIgnoreCase))
            {
                string displayName;
                if (!employeeNameCache.TryGetValue(user, out displayName))
                {
                    displayName = ResolveEmployeeName(user);
                    employeeNameCache[user] = displayName;
                }
                foreach (TokenSession session in sessions.Where(delegate(TokenSession item)
                {
                    return String.Equals(item.User, user, StringComparison.OrdinalIgnoreCase);
                })) session.Employee = displayName;
            }
        }

        private static string ResolveEmployeeName(string account)
        {
            try
            {
                string domain = "";
                string login = account;
                int separator = account.IndexOf('\\');
                if (separator > 0)
                {
                    domain = account.Substring(0, separator);
                    login = account.Substring(separator + 1);
                }
                using (PrincipalContext context = String.IsNullOrWhiteSpace(domain)
                    ? new PrincipalContext(ContextType.Domain)
                    : new PrincipalContext(ContextType.Domain, domain))
                using (UserPrincipal principal = UserPrincipal.FindByIdentity(
                    context, IdentityType.SamAccountName, login))
                {
                    if (principal != null && !String.IsNullOrWhiteSpace(principal.DisplayName))
                        return principal.DisplayName;
                }
            }
            catch { }
            return account;
        }

        private static string NetworkDescription(string details)
        {
            string profile = DetailValue(details, "profileName");
            string address = DetailValue(details, "publicIp");
            if (String.Equals(address, "unknown", StringComparison.OrdinalIgnoreCase)) address = "";
            if (String.IsNullOrWhiteSpace(profile)) return address;
            return String.IsNullOrWhiteSpace(address) ? profile : profile + " / IP " + address;
        }

        private static string DetailValue(string details, string name)
        {
            foreach (string part in (details ?? "").Split(';'))
            {
                string value = part.Trim();
                int separator = value.IndexOf('=');
                if (separator > 0 && String.Equals(value.Substring(0, separator).Trim(), name,
                    StringComparison.OrdinalIgnoreCase)) return value.Substring(separator + 1).Trim();
            }
            return "";
        }

        private static string SessionTime(DateTime? value)
        {
            return value.HasValue ? value.Value.ToString("dd.MM.yyyy HH:mm:ss") : "—";
        }

        private static string SessionDuration(TokenSession session)
        {
            if (!session.Connected.HasValue || !session.Disconnected.HasValue) return "—";
            TimeSpan duration = session.Disconnected.Value - session.Connected.Value;
            if (duration < TimeSpan.Zero) return "—";
            return duration.TotalDays >= 1
                ? ((int)duration.TotalDays) + " д. " + duration.ToString("hh\\:mm\\:ss")
                : duration.ToString("hh\\:mm\\:ss");
        }

        private async Task RefreshAuditAsync()
        {
            if (api == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
            SetBusy(true, "Загружаем историю изменений…");
            try
            {
                CaptureGridLayout(auditGrid, "audit");
                List<AuditRecord> records = await Task.Run(delegate
                {
                    return api.Json<List<AuditRecord>>("GET", "/api/v1/admin/audit?limit=1000", null);
                });
                auditGrid.DataSource = (records ?? new List<AuditRecord>()).Select(delegate(AuditRecord x)
                {
                    return new { Время = LocalTime(x.TimestampUtc), Администратор = x.Actor, Действие = x.Action, Объект = x.Target, Подробности = x.Details };
                }).ToList();
                FormatGrid(auditGrid, "audit");
                SetOperationResult("Действия администраторов загружены: " + (records == null ? 0 : records.Count) + " записей.");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task PublishUpdateAsync()
        {
            if (api == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
            string version = updateVersion.Text.Trim();
            string path = updatePath.Text.Trim();
            if (version.Length == 0 || !File.Exists(path))
            {
                MessageBox.Show(this, "Укажите версию и существующий ZIP-пакет.", "DistControl", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string packageVersion;
            try { packageVersion = ReadUpdatePackageVersion(path); }
            catch (Exception error) { ShowError(error); return; }
            if (!String.Equals(version, packageVersion, StringComparison.OrdinalIgnoreCase))
            {
                MessageBox.Show(this,
                    "В поле указана версия «" + version + "», а внутри ZIP находится версия «" + packageVersion +
                    "». Выберите пакет заново или исправьте номер версии.",
                    "DistControl", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            SetBusy(true, "Подготавливаем обновление " + version + " к загрузке…", true);
            try
            {
                await Task.Run(delegate
                {
                    api.UploadUpdate(version, path, delegate(int percent) { ReportUploadProgress(version, percent); });
                });
                SetOperationResult("Обновление " + version + " опубликовано на сервере.");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private async Task AssignUpdateAsync()
        {
            if (api == null) { SetOperationResult("Сначала подключитесь к серверу."); return; }
            CentralApi source = api;
            List<ClientSummary> selectedClients = SelectedUpdateClients();
            if (selectedClients.Count == 0) return;
            string version = updateVersion.Text.Trim();
            if (version.Length == 0)
            {
                MessageBox.Show(this, "Укажите опубликованную версию.", "DistControl", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            SetBusy(true, "Назначаем обновление " + version + " выбранным компьютерам…");
            try
            {
                UpdateAssignmentRequest request = new UpdateAssignmentRequest { Version = version };
                await Task.Run(delegate
                {
                    foreach (ClientSummary client in selectedClients)
                        source.Json<object>("POST", "/api/v1/admin/clients/" + client.Id + "/update", request);
                });
                await RefreshUpdateClientsAsync();
                SetOperationResult("Обновление " + version + " назначено компьютерам: " + selectedClients.Count +
                    ". Дальнейшие этапы автоматически отображаются в таблице.");
            }
            catch (Exception error) { ShowError(error); }
            finally { SetBusy(false, null); }
        }

        private List<ClientSummary> SelectedUpdateClients()
        {
            List<ClientSummary> result = clients.Where(c => checkedUpdates.Contains(c.Id) &&
                (updateFilter.SelectedIndex != 1 || HasUpdateError(c))).ToList();
            if (result.Count == 0)
                MessageBox.Show(this, "Отметьте галочками компьютеры на вкладке «Обновления».",
                    "DistControl", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return result;
        }

        private ClientSummary SelectedClient()
        {
            var client = CurrentClientProfile();
            if (client == null)
                MessageBox.Show(this, "Выберите профиль на экране «Компьютеры».", "DistControl",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
            return client;
        }

        private void LoadSettings()
        {
            try
            {
                string path = File.Exists(settingsPath) ? settingsPath : legacySettingsPath;
                if (!File.Exists(path)) return;
                AdminSettings settings = json.Deserialize<AdminSettings>(File.ReadAllText(path, Encoding.UTF8));
                if (settings == null) return;
                serverText.Text = settings.ServerUrl;
                serverAddressFile = ServerAddresses.ResolvePath(settings.ServerAddressFile);
                gridLayouts = settings.GridLayouts ?? new Dictionary<string, List<GridColumnLayout>>();
            }
            catch { }
        }

        private void SaveSettings()
        {
            CaptureGridLayout(clientsGrid, "clients");
            CaptureGridLayout(enrollmentsGrid, "enrollments");
            CaptureGridLayout(updateClientsGrid, "updates");
            CaptureGridLayout(logsGrid, "logs");
            CaptureGridLayout(auditGrid, "audit");
            Directory.CreateDirectory(Path.GetDirectoryName(settingsPath));
            AdminSettings settings = new AdminSettings
            {
                ServerUrl = serverText.Text.Trim(),
                ServerAddressFile = serverAddressFile,
                GridLayouts = gridLayouts
            };
            File.WriteAllText(settingsPath, json.Serialize(settings), Encoding.UTF8);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            clientContextHint.Dispose();
            countdown.Dispose();
            updateStatusTimer.Stop();
            try { SaveSettings(); } catch { }
            base.OnFormClosing(e);
        }

        private static DataGridView NewGrid()
        {
            var grid = new DataGridView
            {
                Dock = DockStyle.Fill,
                ReadOnly = true,
                AllowUserToAddRows = false,
                AllowUserToDeleteRows = false,
                AllowUserToOrderColumns = true,
                AllowUserToResizeColumns = true,
                AllowUserToResizeRows = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = false,
                RowHeadersVisible = false,
                ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize,
                BackgroundColor = ConsoleAppearance.Use(ConsoleAppearance.Paper, SystemColors.Window),
                BorderStyle = BorderStyle.FixedSingle,
                CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal,
                ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single
            };
            grid.RowTemplate.Height = 28;
            grid.DefaultCellStyle.Padding = new Padding(6, 1, 6, 1);
            grid.ColumnHeadersDefaultCellStyle.Padding = new Padding(6, 5, 6, 5);
            if (!SystemInformation.HighContrast)
            {
                grid.EnableHeadersVisualStyles = false;
                grid.GridColor = ConsoleAppearance.Rule;
                grid.ColumnHeadersDefaultCellStyle.BackColor = ConsoleAppearance.Header;
                grid.ColumnHeadersDefaultCellStyle.ForeColor = Ink;
                grid.DefaultCellStyle.ForeColor = Ink;
                grid.DefaultCellStyle.BackColor = ConsoleAppearance.Paper;
                grid.DefaultCellStyle.SelectionBackColor = ConsoleAppearance.AccentTint;
                grid.DefaultCellStyle.SelectionForeColor = Ink;
                grid.AlternatingRowsDefaultCellStyle.BackColor = ConsoleAppearance.Alternate;
                grid.CellFormatting += FormatStatusCell;
            }
            return grid;
        }

        private static void FormatStatusCell(object sender, DataGridViewCellFormattingEventArgs e)
        {
            if (e.ColumnIndex < 0 || e.RowIndex < 0 || e.Value == null) return;
            var grid = (DataGridView)sender;
            string column = grid.Columns[e.ColumnIndex].Name;
            string text = Convert.ToString(e.Value);
            if ((column == "Ошибка" && !String.IsNullOrWhiteSpace(text)) ||
                ((column == "Состояние" || column == "Этап" || column == "Remaining") &&
                    (text.IndexOf("ошиб", StringComparison.OrdinalIgnoreCase) >= 0 || text == "Отклонена")))
                e.CellStyle.ForeColor = ConsoleAppearance.ErrorInk;
            else if ((column == "Состояние" && (text == "Не в сети" || text == "Ожидает решения")) ||
                (column == "Связь" && text == "Нет") || (column == "Remaining" && text == "Нет связи"))
                e.CellStyle.ForeColor = Color.FromArgb(131, 76, 19);
        }

        private void FormatGrid(DataGridView grid, string key)
        {
            if (grid.Columns.Contains("Id")) grid.Columns["Id"].Visible = false;
            foreach (DataGridViewColumn column in grid.Columns)
            {
                if (column.Name == MarkColumn)
                {
                    column.SortMode = DataGridViewColumnSortMode.NotSortable;
                    continue;
                }
                column.HeaderText = column.HeaderText.Replace('_', ' ');
                column.SortMode = DataGridViewColumnSortMode.Automatic;
                column.Resizable = DataGridViewTriState.True;
                column.AutoSizeMode = DataGridViewAutoSizeColumnMode.None;
            }

            List<GridColumnLayout> layout;
            if (!gridLayouts.TryGetValue(key, out layout) || layout == null || layout.Count == 0)
            {
                grid.AutoResizeColumns(DataGridViewAutoSizeColumnsMode.DisplayedCells);
                foreach (DataGridViewColumn column in grid.Columns)
                {
                    if (!column.Visible) continue;
                    if (column.Name == MarkColumn) { column.Width = 42; continue; }
                    int minimum = column.Name == "Токен" || column.Name == "Пользователь" ||
                        column.Name == "Профиль" || column.Name == "Сотрудник" || column.Name == "Учётная_запись" ? 160 :
                        column.Name == "Последняя_связь" || column.Name == "Политика" ? 147 : 78;
                    column.Width = Math.Max(minimum, Math.Min(420, column.Width));
                }
                return;
            }

            applyingGridLayout = true;
            try
            {
                foreach (GridColumnLayout item in layout)
                {
                    if (!grid.Columns.Contains(item.Name)) continue;
                    DataGridViewColumn column = grid.Columns[item.Name];
                    column.Width = Math.Max(40, Math.Min(800, item.Width));
                }
                foreach (GridColumnLayout item in layout.OrderBy(delegate(GridColumnLayout x) { return x.DisplayIndex; }))
                {
                    if (!grid.Columns.Contains(item.Name)) continue;
                    try { grid.Columns[item.Name].DisplayIndex = Math.Max(0, Math.Min(grid.Columns.Count - 1, item.DisplayIndex)); }
                    catch { }
                }
            }
            finally { applyingGridLayout = false; }
        }

        private void CaptureGridLayout(DataGridView grid, string key)
        {
            if (applyingGridLayout || grid.Columns.Count == 0) return;
            List<GridColumnLayout> layout = new List<GridColumnLayout>();
            foreach (DataGridViewColumn column in grid.Columns)
            {
                layout.Add(new GridColumnLayout
                {
                    Name = column.Name,
                    DisplayIndex = column.DisplayIndex,
                    Width = column.Width
                });
            }
            gridLayouts[key] = layout;
        }

        private void SetBusy(bool busy, string text, bool determinate = false)
        {
            connectButton.Enabled = !busy;
            publishButton.Enabled = !busy;
            assignButton.Enabled = !busy;
            UpdateClientCard();
            operationProgress.Visible = busy;
            if (busy)
            {
                operationPanel.BackColor = ConsoleAppearance.Use(ConsoleAppearance.Header, SystemColors.Control);
                operationProgress.Style = determinate ? ProgressBarStyle.Continuous : ProgressBarStyle.Marquee;
                operationProgress.MarqueeAnimationSpeed = determinate ? 0 : 25;
                operationProgress.Value = 0;
            }
            if (!String.IsNullOrWhiteSpace(text))
            {
                operationLabel.Text = text;
            }
        }

        private void ReportUploadProgress(string version, int percent)
        {
            if (IsDisposed) return;
            if (InvokeRequired)
            {
                BeginInvoke((MethodInvoker)delegate { ReportUploadProgress(version, percent); });
                return;
            }
            int value = Math.Max(0, Math.Min(100, percent));
            operationProgress.Style = ProgressBarStyle.Continuous;
            operationProgress.Value = value;
            string text = value < 100
                ? "Загружаем обновление " + version + " на сервер: " + value + "%"
                : "Файл загружен на 100%. Сервер проверяет и сохраняет пакет…";
            operationLabel.Text = text;
        }

        private void SetOperationResult(string text, bool error = false)
        {
            operationProgress.Visible = false;
            operationPanel.BackColor = ConsoleAppearance.Use(error ? ConsoleAppearance.NegativeTint : ConsoleAppearance.PositiveTint, SystemColors.Control);
            operationLabel.Text = text;
            clientContextHint.SetToolTip(operationLabel, text);
        }

        private void RequireApi()
        {
            if (api == null) throw new InvalidOperationException("Сначала подключитесь к серверу.");
        }

        private void ShowError(Exception error)
        {
            string message = HumanError(error);
            SetOperationResult(message, true);
            MessageBox.Show(this, message, "DistControl", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }

        private static string HumanError(Exception error)
        {
            WebException web = error as WebException;
            if (web != null)
            {
                HttpWebResponse response = web.Response as HttpWebResponse;
                if (response != null)
                {
                    try
                    {
                        using (StreamReader reader = new StreamReader(response.GetResponseStream(), Encoding.UTF8))
                            return "Сервер отклонил запрос: " + reader.ReadToEnd();
                    }
                    catch { }
                }
                return "Сервер DistControl недоступен: " + web.Message;
            }
            return error.Message;
        }

        private static string LocalTime(string value)
        {
            DateTime parsed;
            return DateTime.TryParse(value, null, System.Globalization.DateTimeStyles.RoundtripKind, out parsed)
                ? parsed.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss") : value;
        }

        private static bool VersionsEquivalent(string left, string right)
        {
            if (String.Equals(left, right, StringComparison.OrdinalIgnoreCase)) return true;
            Version leftVersion;
            Version rightVersion;
            if (!Version.TryParse(left, out leftVersion) || !Version.TryParse(right, out rightVersion)) return false;
            return VersionComponent(leftVersion.Major) == VersionComponent(rightVersion.Major) &&
                VersionComponent(leftVersion.Minor) == VersionComponent(rightVersion.Minor) &&
                VersionComponent(leftVersion.Build) == VersionComponent(rightVersion.Build) &&
                VersionComponent(leftVersion.Revision) == VersionComponent(rightVersion.Revision);
        }

        private static int VersionComponent(int value)
        {
            return value < 0 ? 0 : value;
        }

        private static string ActorName()
        {
            return Environment.UserDomainName + "\\" + Environment.UserName;
        }

        private static string Protect(string value)
        {
            if (String.IsNullOrEmpty(value)) return "";
            return Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), null, DataProtectionScope.CurrentUser));
        }

        private static string Unprotect(string value)
        {
            if (String.IsNullOrEmpty(value)) return "";
            try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(value), null, DataProtectionScope.CurrentUser)); }
            catch { return ""; }
        }

        private static string Sha256(byte[] value)
        {
            using (SHA256 sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(value)).Replace("-", "");
        }
    }

    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            if (args.Length == 3 && args[0] == "--vpn-credentials")
            {
                using (var input = Console.OpenStandardInput())
                    Environment.ExitCode = DistControl.Shared.RemoteVpn.Send(args[1], args[2], input);
                return;
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (args.Length > 0 && args[0] == "--find-profile")
            {
                var settings = new AdminSettings();
                try
                {
                    string root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                    string path = Path.Combine(root, "DistControlCentralAdmin", "settings.json");
                    if (File.Exists(path))
                        settings = new JavaScriptSerializer().Deserialize<AdminSettings>(File.ReadAllText(path, Encoding.UTF8)) ?? settings;
                }
                catch (IOException) { }
                catch (ArgumentException) { }
                catch (InvalidOperationException) { }
                ProfilePicker.Show(null, args.Length > 1 ? args[1] : "", settings.ServerUrl);
                return;
            }
            Application.Run(new MainForm());
        }
    }
}
