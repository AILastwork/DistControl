using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

namespace DistControl.Server
{
    public sealed class ServerStore
    {
        private readonly object sync = new object();
        private readonly string dataPath;
        private readonly StateRepository repository;
        private readonly string packagesDirectory;
        private readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = Int32.MaxValue };
        private ServerData data;

        public ServerStore(string dataDirectory)
        {
            StateRepository.RequireLocal(dataDirectory);
            Directory.CreateDirectory(dataDirectory);
            packagesDirectory = Path.Combine(dataDirectory, "packages");
            Directory.CreateDirectory(packagesDirectory);
            dataPath = Path.Combine(dataDirectory, "server-data.json");
            bool fresh = !File.Exists(dataPath) && !File.Exists(Path.Combine(dataDirectory,"DistControl.db"));
            repository = new StateRepository(dataDirectory);
            data = repository.Open(dataPath);
            if (fresh && !File.Exists(SchedulePath)) AtomicWrite(SchedulePath,Encoding.UTF8.GetBytes("24"));
            WriteBootstrapInformation();
        }

        internal void StartWriter() { lock (sync) repository.StartWriter(); }
        internal void CloseWriter() { lock (sync) repository.CloseWriter(); }

        public EnrollResponse Enroll(EnrollRequest request, string remoteAddress)
        {
            lock (sync)
            {
                if (String.IsNullOrWhiteSpace(request.RequestToken))
                    throw new InvalidDataException("Клиент не передал секрет заявки на регистрацию.");
                if (String.IsNullOrWhiteSpace(request.MachineName))
                    throw new InvalidDataException("Клиент не передал имя компьютера.");

                Guid installationId;
                if (!Guid.TryParse(request.InstallationId, out installationId) || installationId == Guid.Empty)
                    throw new InvalidDataException("Требуется ID установки агента.");
                string profileSid;
                try
                {
                    var sid = new SecurityIdentifier(request.ProfileSid ?? "");
                    if (!sid.IsAccountSid()) throw new ArgumentException();
                    profileSid = sid.Value;
                }
                catch (ArgumentException) { throw new InvalidDataException("Требуется SID профиля Windows."); }
                string installation = installationId.ToString("D");
                if (data.Clients.Any(c => c.InstallationId == installation && c.ProfileSid == profileSid))
                    throw new InvalidOperationException("Установка уже зарегистрирована. При утрате токена согласуйте отзыв регистрации с администратором.");

                string requestTokenHash = Hash(request.RequestToken);
                PendingEnrollmentRecord pending = data.PendingEnrollments.FirstOrDefault(delegate(PendingEnrollmentRecord item)
                {
                    return FixedEquals(item.RequestTokenHash, requestTokenHash);
                });
                if (pending == null)
                {
                    pending = new PendingEnrollmentRecord
                    {
                        Id = Guid.NewGuid().ToString("N"),
                        RequestTokenHash = requestTokenHash,
                        InstallationId = installation,
                        ProfileSid = profileSid,
                        MachineName = request.MachineName ?? "",
                        UserName = request.UserName ?? "",
                        AppVersion = request.AppVersion ?? "",
                        AgentVersion = request.AgentVersion ?? "",
                        PolicyJson = String.IsNullOrWhiteSpace(request.PolicyJson) ? EmptyPolicy() : request.PolicyJson,
                        RequestedUtc = UtcNow(),
                        LastRequestUtc = UtcNow(),
                        LastIpAddress = remoteAddress ?? ""
                    };
                    data.PendingEnrollments.Add(pending);
                    AddAudit("SYSTEM", "ENROLLMENT_REQUESTED", pending.Id,
                        pending.MachineName + " / " + pending.UserName + " / " + pending.LastIpAddress);
                    SaveLocked();
                }
                else
                {
                    if (pending.InstallationId != installation || pending.ProfileSid != profileSid)
                        throw new InvalidDataException("ID установки или SID отличается от исходной заявки.");
                    pending.AppVersion = request.AppVersion ?? pending.AppVersion;
                    pending.AgentVersion = request.AgentVersion ?? pending.AgentVersion;
                    pending.LastRequestUtc = UtcNow();
                    pending.LastIpAddress = remoteAddress ?? pending.LastIpAddress;
                }

                if (pending.Rejected)
                {
                    SaveLocked();
                    return new EnrollResponse
                    {
                        Rejected = true,
                        RequestId = pending.Id,
                        Status = "Заявка отклонена администратором домена."
                    };
                }
                if (!pending.Approved)
                {
                    SaveLocked();
                    return new EnrollResponse
                    {
                        RequestId = pending.Id,
                        Status = "Заявка ожидает подтверждения администратором домена."
                    };
                }

                string token = RandomToken(32);
                var existing = new ClientRecord
                {
                    Id = Guid.NewGuid().ToString("N"),
                    InstallationId = pending.InstallationId,
                    ProfileSid = pending.ProfileSid,
                    MachineName = pending.MachineName,
                    UserName = pending.UserName,
                    PolicyJson = pending.PolicyJson
                };
                existing.PolicyRevision = PolicyRevision(existing.PolicyJson);
                data.Clients.Add(existing);

                existing.TokenHash = Hash(token);
                existing.AppVersion = request.AppVersion ?? "";
                existing.AgentVersion = request.AgentVersion ?? "";
                existing.LastSeenUtc = UtcNow();
                data.PendingEnrollments.Remove(pending);
                AddAudit(pending.DecidedBy, "CLIENT_ENROLLED", existing.Id,
                    existing.MachineName + " / " + existing.UserName);
                SaveLocked();

                return new EnrollResponse
                {
                    Approved = true,
                    RequestId = pending.Id,
                    Status = "Компьютер разрешён администратором домена.",
                    ClientId = existing.Id,
                    ClientToken = token,
                    PolicyRevision = existing.PolicyRevision
                };
            }
        }

        public List<PendingEnrollmentSummary> ListPendingEnrollments()
        {
            lock (sync)
            {
                return data.PendingEnrollments.Select(delegate(PendingEnrollmentRecord item)
                {
                    return new PendingEnrollmentSummary
                    {
                        Id = item.Id,
                        InstallationId = item.InstallationId,
                        ProfileSid = item.ProfileSid,
                        MachineName = item.MachineName,
                        UserName = item.UserName,
                        AppVersion = item.AppVersion,
                        AgentVersion = item.AgentVersion,
                        RequestedUtc = item.RequestedUtc,
                        LastRequestUtc = item.LastRequestUtc,
                        LastIpAddress = item.LastIpAddress,
                        Status = item.Rejected ? "Отклонена" : item.Approved ? "Разрешена, ожидается клиент" : "Ожидает решения",
                        DecidedBy = item.DecidedBy,
                        DecidedUtc = item.DecidedUtc
                    };
                }).OrderByDescending(delegate(PendingEnrollmentSummary item) { return item.RequestedUtc; }).ToList();
            }
        }

        public void DecideEnrollment(string requestId, bool approve, string actor)
        {
            lock (sync)
            {
                PendingEnrollmentRecord pending = data.PendingEnrollments.FirstOrDefault(delegate(PendingEnrollmentRecord item)
                {
                    return String.Equals(item.Id, requestId, StringComparison.OrdinalIgnoreCase);
                });
                if (pending == null) throw new KeyNotFoundException("Заявка на регистрацию не найдена.");
                pending.Approved = approve;
                pending.Rejected = !approve;
                pending.DecidedBy = actor ?? "";
                pending.DecidedUtc = UtcNow();
                AddAudit(actor, approve ? "ENROLLMENT_APPROVED" : "ENROLLMENT_REJECTED", pending.Id,
                    pending.MachineName + " / " + pending.UserName);
                SaveLocked();
            }
        }

        public int ClearPendingEnrollments(string actor)
        {
            lock (sync)
            {
                int waiting = data.PendingEnrollments.Count(delegate(PendingEnrollmentRecord item)
                {
                    return !item.Approved && !item.Rejected;
                });
                int approved = data.PendingEnrollments.Count(delegate(PendingEnrollmentRecord item)
                {
                    return item.Approved;
                });
                int rejected = data.PendingEnrollments.Count(delegate(PendingEnrollmentRecord item)
                {
                    return item.Rejected;
                });
                int removed = data.PendingEnrollments.Count;
                if (removed == 0) return 0;

                data.PendingEnrollments.Clear();
                AddAudit(actor, "ENROLLMENTS_CLEARED", "ALL",
                    "total=" + removed + "; waiting=" + waiting +
                    "; approved=" + approved + "; rejected=" + rejected);
                SaveLocked();
                return removed;
            }
        }

        public string ServerProof(string id, string nonce)
        {
            Guid challenge;
            if (!Guid.TryParseExact(nonce, "N", out challenge)) throw new InvalidDataException("Invalid nonce");
            lock (sync)
            {
                ClientRecord client = FindClientLocked(id);
                if (client == null || String.IsNullOrEmpty(client.TokenHash)) throw new UnauthorizedAccessException();
                using (var mac = new HMACSHA256(Encoding.UTF8.GetBytes(client.TokenHash)))
                    return Convert.ToBase64String(mac.ComputeHash(Encoding.UTF8.GetBytes("DistControl/server/" + nonce)));
            }
        }

        public ClientRecord AuthenticateClient(string clientId, string token)
        {
            lock (sync)
            {
                ClientRecord client = FindClientLocked(clientId);
                if (client == null || !FixedEquals(client.TokenHash, Hash(token ?? "")))
                    throw new UnauthorizedAccessException("Клиент не авторизован.");
                return client;
            }
        }

        public void Heartbeat(string clientId, string token, HeartbeatRequest request, string remoteAddress)
        {
            lock (sync)
            {
                ClientRecord client = RequireClientLocked(clientId, token);
                client.AppVersion = request.AppVersion ?? "";
                client.AgentVersion = request.AgentVersion ?? "";
                client.AppliedPolicyRevision = request.AppliedPolicyRevision ?? "";
                client.UpdateStatus = request.UpdateStatus ?? "";
                client.LastError = request.LastError ?? "";
                client.LastNetworkStateJson = request.NetworkStateJson ?? "";
                client.CurrentManualHubs = request.CurrentManualHubs ?? "";
                client.AppliedHubRevision = request.AppliedHubRevision ?? "";
                client.HubStatus = request.HubStatus ?? "";
                client.LastIpAddress = remoteAddress ?? "";
                client.LastSeenUtc = UtcNow();
                try { repository.Save(data, null, data.Clients.IndexOf(client)); }
                catch { data = repository.Restore(); throw; }
            }
        }

        private static string RuleText(Dictionary<string,object> rule, string key)
        {
            object value;
            return rule.TryGetValue(key, out value) ? value as string ?? "" : "";
        }

        private static IList PolicyArray(Dictionary<string,object> map, string key)
        {
            object value;
            return map != null && map.TryGetValue(key, out value) && value is IList ? (IList)value : new object[0];
        }

        public List<TokenAssignment> ListAssignments()
        {
            var result = new List<TokenAssignment>();
            lock (sync)
            {
                foreach (var client in data.Clients)
                {
                    var policy = json.Deserialize<Dictionary<string, object>>(client.PolicyJson);
                    var assignments = PolicyArray(policy, "userAssignments");
                    for (int i = 0; i < assignments.Count; i++)
                    {
                        var assignment = assignments[i] as Dictionary<string, object>;
                        string principals = String.Join(", ", PolicyArray(assignment, "users").OfType<string>()
                            .Concat(PolicyArray(assignment, "groups").OfType<string>().Select(g => "Группа " + g)));
                        var rules = PolicyArray(assignment, "allowedDevices");
                        for (int j = 0; j < rules.Count; j++)
                        {
                            var rule = rules[j] as Dictionary<string, object>;
                            if (rule == null) continue;
                            result.Add(new TokenAssignment {
                                ClientId = client.Id, Revision = client.PolicyRevision, Machine = client.MachineName,
                                Profile = client.UserName, Principals = principals, AssignmentIndex = i, RuleIndex = j,
                                Endpoint = RuleText(rule, "endpoint"), Model = RuleText(rule, "product"),
                                Serial = RuleText(rule, "serial"), Nickname = RuleText(rule, "nickname"), Vpn = RuleText(rule, "vpnProfile")
                            });
                        }
                    }
                }
            }
            return result.OrderBy(x => x.Nickname).ThenBy(x => x.Endpoint).ToList();
        }

        private string SchedulePath { get { return Path.Combine(Path.GetDirectoryName(dataPath), "backup-hours.txt"); } }

        public int BackupHours()
        {
            lock (sync)
            {
                if (!File.Exists(SchedulePath)) return 0;
                int hours;
                if (!Int32.TryParse(File.ReadAllText(SchedulePath), out hours) || hours < 0 || hours > 168)
                    throw new InvalidDataException("Повреждено расписание резервного копирования.");
                return hours;
            }
        }

        public void SetBackupHours(int hours, string actor)
        {
            if (hours < 0 || hours > 168) throw new InvalidDataException("Интервал должен быть от 0 до 168 часов.");
            lock (sync)
            {
                int previous = BackupHours();
                if (previous == hours) return;
                AtomicWrite(SchedulePath, Encoding.UTF8.GetBytes(hours.ToString()));
                try
                {
                    AddAudit(actor, "BACKUP_SCHEDULE", "GLOBAL", previous + " -> " + hours);
                    SaveLocked();
                }
                catch { AtomicWrite(SchedulePath, Encoding.UTF8.GetBytes(previous.ToString())); throw; }
            }
        }

        public void BackupIfDue()
        {
            lock (sync)
            {
                int hours = BackupHours();
                if (hours == 0) return;
                string root = Path.Combine(Path.GetDirectoryName(dataPath), "backups");
                Directory.CreateDirectory(root);
                var existing = new DirectoryInfo(root).GetDirectories("auto-*")
                    .Where(d => System.Text.RegularExpressions.Regex.IsMatch(d.Name, @"^auto-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$") &&
                        (d.Attributes & FileAttributes.ReparsePoint) == 0 && File.Exists(Path.Combine(d.FullName, "SHA256SUMS.txt")))
                    .ToList();
                if (existing.Any(d => d.CreationTimeUtc.AddHours(hours) > DateTime.UtcNow)) return;
                CreateBackup("SYSTEM", true);
                foreach (var old in existing.Where(d => d.CreationTimeUtc < DateTime.UtcNow.AddDays(-30)))
                    old.Delete(true);
            }
        }

        public string CreateBackup(string actor, bool automatic = false)
        {
            string directory = Path.GetDirectoryName(dataPath);
            string backups = Path.Combine(directory, "backups");
            Directory.CreateDirectory(backups);
            string name = (automatic ? "auto-" : "") + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N");
            string temporary = Path.Combine(backups, name + ".partial");
            string ready = Path.Combine(backups, name);
            string packages = Path.Combine(temporary, "packages");
            Directory.CreateDirectory(packages);
            try
            {
                var manifest = new List<string>();
                lock (sync)
                {
                    string database = Path.Combine(temporary, "DistControl.db");
                    using (var source = new LocalDatabase(Path.Combine(directory, "DistControl.db")))
                        source.Snapshot(database);
                    manifest.Add(FileHash(database) + "  DistControl.db");
                    if (File.Exists(SchedulePath))
                    {
                        string schedule = Path.Combine(temporary, "backup-hours.txt");
                        File.Copy(SchedulePath, schedule);
                        manifest.Add(FileHash(schedule) + "  backup-hours.txt");
                    }
                    foreach (var package in data.Updates)
                    {
                        if (Path.GetFileName(package.FileName) != package.FileName)
                            throw new InvalidDataException("Недопустимое имя пакета.");
                        string destination = Path.Combine(packages, package.FileName);
                        File.Copy(Path.Combine(packagesDirectory, package.FileName), destination);
                        string hash = FileHash(destination);
                        if (!String.Equals(hash, package.Sha256, StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException("Проверка пакета не пройдена: " + package.FileName);
                        manifest.Add(hash + "  packages/" + package.FileName);
                    }
                    File.WriteAllLines(Path.Combine(temporary, "SHA256SUMS.txt"), manifest, new UTF8Encoding(false));
                    Directory.Move(temporary, ready);
                    AddAudit(actor, "BACKUP_CREATED", "GLOBAL", name);
                    SaveLocked();
                    repository.Rotate();
                }
                return ready;
            }
            finally { if (Directory.Exists(temporary)) Directory.Delete(temporary, true); }
        }

        private static string FileHash(string file)
        {
            using (var sha = SHA256.Create())
            using (var stream = File.OpenRead(file))
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
        }

        public TimerSettings GetTimers()
        {
            lock (sync) return new TimerSettings { Minutes = data.Timers.Minutes, Revision = data.Timers.Revision };
        }

        public TimerSettings SetTimers(TimerSettings input, string actor)
        {
            lock (sync)
            {
                if (input == null || input.Minutes < 1 || input.Minutes > 480)
                    throw new InvalidDataException("Допустимо от 1 до 480 минут.");
                if (input.Revision != data.Timers.Revision)
                    throw new InvalidOperationException("Лимит изменён. Прочитайте настройку повторно.");
                if (input.Minutes == data.Timers.Minutes) return GetTimers();
                int before = data.Timers.Minutes;
                data.Timers = new TimerSettings { Minutes = input.Minutes, Revision = Guid.NewGuid().ToString("N") };
                AddAudit(actor, "TIMER_CHANGED", "GLOBAL", before + " -> " + input.Minutes);
                SaveLocked();
                return GetTimers();
            }
        }

        private PolicyResponse EffectivePolicy(ClientRecord client)
        {
            var policy = new PolicyResponse { ProfileSid = client.ProfileSid, PolicyJson = client.PolicyJson, Revision = client.PolicyRevision };
            if (data.Timers.Revision == "default") return policy;
            var map = json.Deserialize<Dictionary<string, object>>(client.PolicyJson);
            if (map.ContainsKey("timerLimitMinutes")) return policy;
            map["timerLimitMinutes"] = data.Timers.Minutes;
            policy.PolicyJson = json.Serialize(map);
            policy.Revision = PolicyRevision(policy.PolicyJson);
            return policy;
        }

        public PolicyResponse GetPolicy(string clientId, string token)
        {
            lock (sync)
            {
                ClientRecord client = RequireClientLocked(clientId, token);
                return EffectivePolicy(client);
            }
        }

        public PolicyResponse GetPolicyForAdmin(string clientId)
        {
            lock (sync)
            {
                ClientRecord client = FindClientLocked(clientId);
                if (client == null) throw new KeyNotFoundException("Компьютер не найден.");
                return new PolicyResponse { ProfileSid = client.ProfileSid, Revision = client.PolicyRevision, PolicyJson = client.PolicyJson };
            }
        }

        private static void RejectSecrets(object node)
        {
            var map = node as Dictionary<string,object>;
            if (map != null)
            {
                foreach (var pair in map)
                {
                    if (System.Text.RegularExpressions.Regex.IsMatch(pair.Key,
                        "password|credential|secret|psk|preshared|privatekey", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                        throw new InvalidDataException("В копии обнаружены учётные данные.");
                    RejectSecrets(pair.Value);
                }
            }
            else if (node is IList) foreach (object child in (IList)node) RejectSecrets(child);
        }

        public void BackupPolicy(string clientId,string token,PolicyResponse snapshot)
        {
            lock (sync)
            {
                var client = RequireClientLocked(clientId,token);
                if (snapshot == null || String.IsNullOrEmpty(client.ProfileSid) || snapshot.ProfileSid != client.ProfileSid ||
                    snapshot.Revision != PolicyRevision(snapshot.PolicyJson))
                    throw new InvalidDataException("Неверный SID или ревизия копии.");
                ValidatePolicyJson(snapshot.PolicyJson);
                var source = json.Deserialize<Dictionary<string,object>>(snapshot.PolicyJson);
                var access = new Dictionary<string,object>();
                foreach (string key in new[] {"userAssignments","vpnProfiles","strictNickname"})
                    if (source.ContainsKey(key)) access[key] = source[key];
                RejectSecrets(access);
                if (!(access["userAssignments"] is IList) || !(access["vpnProfiles"] is IList))
                    throw new InvalidDataException("Некорректные массивы политики.");
                foreach (object item in (IList)access["userAssignments"])
                {
                    var row = item as Dictionary<string,object>;
                    if (row == null || !row.ContainsKey("allowedDevices") || !(row["allowedDevices"] is IList) ||
                        (row.ContainsKey("users") && !(row["users"] is IList)) ||
                        (row.ContainsKey("groups") && !(row["groups"] is IList)) ||
                        PolicyArray(row,"users").Count + PolicyArray(row,"groups").Count == 0)
                        throw new InvalidDataException("Некорректное назначение.");
                    foreach (object principal in PolicyArray(row,"users"))
                    {
                        string name = principal as string;
                        if (String.IsNullOrEmpty(name) || (name != client.ProfileSid &&
                            !String.Equals(name,client.UserName,StringComparison.OrdinalIgnoreCase) &&
                            !String.Equals(name,client.UserName.Split('\\').Last(),StringComparison.OrdinalIgnoreCase)))
                            throw new InvalidDataException("Назначение другого профиля.");
                    }
                }
                repository.SaveVersion(client,json.Serialize(access));
            }
        }

        public List<PolicyVersion> PolicyHistory(string clientId)
        {
            lock (sync)
            {
                var client = FindClientLocked(clientId);
                if (client == null) throw new KeyNotFoundException("Нет регистрации.");
                return repository.Versions(client);
            }
        }

        public PolicyResponse PreviewVersion(string clientId,string revision)
        {
            lock (sync)
            {
                var client = FindClientLocked(clientId);
                if (client == null) throw new KeyNotFoundException("Нет регистрации.");
                string payload = repository.Version(client,revision);
                if (payload == null || Hash(payload)!=revision) throw new KeyNotFoundException("Копия недоступна.");
                var access = json.Deserialize<Dictionary<string,object>>(payload);
                var current = json.Deserialize<Dictionary<string,object>>(client.PolicyJson);
                foreach (string key in new[] {"userAssignments","vpnProfiles","strictNickname"})
                {
                    current.Remove(key);
                    if (access.ContainsKey(key)) current[key] = access[key];
                }
                return new PolicyResponse { ProfileSid=client.ProfileSid, Revision=client.PolicyRevision,
                    PolicyJson=json.Serialize(current) };
            }
        }

        public PolicyResponse UpdatePolicy(string clientId, PolicyUpdateRequest request)
        {
            lock (sync)
            {
                ClientRecord client = FindClientLocked(clientId);
                if (client == null) throw new KeyNotFoundException("Компьютер не найден.");
                if (!String.IsNullOrEmpty(request.ExpectedRevision) &&
                    !String.Equals(request.ExpectedRevision, client.PolicyRevision, StringComparison.Ordinal))
                    throw new InvalidOperationException("Политика уже изменена другим администратором. Обновите данные.");

                if (!String.IsNullOrEmpty(request.RestoreVersion))
                {
                    if (String.IsNullOrEmpty(request.ExpectedRevision))
                        throw new InvalidDataException("Для восстановления нужна текущая ревизия.");
                    var preview = PreviewVersion(clientId,request.RestoreVersion);
                    var restored = json.Deserialize<Dictionary<string,object>>(preview.PolicyJson);
                    // Even a restore of the same server version must reach a locally edited file.
                    restored["profileRestoreId"] = Guid.NewGuid().ToString("N");
                    request.PolicyJson = json.Serialize(restored);
                }
                ValidatePolicyJson(request.PolicyJson);
                int oldAccessCount = PolicyAccessCount(client.PolicyJson);
                int newAccessCount = PolicyAccessCount(request.PolicyJson);
                int addedAccessCount = Math.Max(0, newAccessCount - oldAccessCount);
                bool massExpansion = addedAccessCount >= 10 &&
                    newAccessCount > Math.Max(oldAccessCount * 2, oldAccessCount + 10);
                if (massExpansion && !request.ConfirmMassExpansion)
                    throw new InvalidOperationException(
                        "Обнаружено массовое расширение доступа: было " + oldAccessCount +
                        ", станет " + newAccessCount + ". Повторите действие в новой версии админки и подтвердите изменение.");
                int? previousLimit = ProfileMinutes(client);
                client.PolicyJson = request.PolicyJson;
                if (previousLimit != ProfileMinutes(client))
                    AddAudit(request.Actor, "PROFILE_TIMER_CHANGED", client.Id,
                        client.MachineName + " " + client.ProfileSid + " " + (previousLimit.HasValue ? previousLimit.ToString() : "inherit") +
                        " -> " + (ProfileMinutes(client).HasValue ? ProfileMinutes(client).ToString() : "inherit"));
                client.PolicyRevision = PolicyRevision(request.PolicyJson);
                if (!String.IsNullOrEmpty(request.RestoreVersion))
                    AddAudit(request.Actor,"POLICY_RESTORED",client.Id,client.ProfileSid+" "+request.RestoreVersion);
                AddAudit(request.Actor, "POLICY_UPDATED", client.Id,
                    "revision=" + client.PolicyRevision + "; accessBefore=" + oldAccessCount +
                    "; accessAfter=" + newAccessCount + "; massConfirmed=" + request.ConfirmMassExpansion);
                SaveLocked();
                return new PolicyResponse { ProfileSid = client.ProfileSid, Revision = client.PolicyRevision, PolicyJson = client.PolicyJson };
            }
        }

        public bool AppendSessionEvent(string clientId, string token, SessionEvent entry)
        {
            lock (sync)
            {
                var client = RequireClientLocked(clientId, token);
                if (String.IsNullOrEmpty(client.ProfileSid))
                    throw new InvalidOperationException("События сеанса требуют регистрации с SID профиля.");
                if (entry == null || entry.ProfileSid != client.ProfileSid)
                    throw new UnauthorizedAccessException("SID события не совпадает с регистрацией.");
                Guid eventId, sessionId;
                DateTimeOffset eventTime;
                if (!Guid.TryParse(entry.EventId, out eventId) || eventId == Guid.Empty ||
                    !Guid.TryParse(entry.SessionId, out sessionId) || sessionId == Guid.Empty ||
                    !DateTimeOffset.TryParseExact(entry.EventUtc, "o", System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.None, out eventTime) || eventTime.Offset != TimeSpan.Zero ||
                    entry.TimerLimitMinutes < 1 || entry.TimerLimitMinutes > 480 ||
                    entry.UsbPort <= 0 || String.IsNullOrWhiteSpace(entry.HubId) || entry.HubId.Length > 255 ||
                    (entry.Operation != "start" && entry.Operation != "extend" && entry.Operation != "stop") ||
                    (entry.Operation == "start" ? entry.Sequence != 1 : entry.Sequence <= 1))
                    throw new InvalidDataException("Недопустимое событие сеанса.");
                entry.EventId = eventId.ToString("D");
                entry.SessionId = sessionId.ToString("D");
                entry.ClientId = client.Id;
                entry.EventUtc = eventTime.ToString("o", System.Globalization.CultureInfo.InvariantCulture);
                entry.ReceivedUtc = UtcNow();
                if (repository.IsReplay(entry)) return false;
                if (!String.IsNullOrEmpty(entry.CommandId))
                {
                    var command = data.Commands.FirstOrDefault(c => c.Id == entry.CommandId && c.ClientId == client.Id &&
                        c.SessionId == entry.SessionId && c.IntervalSequence + 1 == entry.Sequence);
                    if (command == null || entry.Operation != "extend" || entry.PeriodMs <= 0 || entry.PeriodMs > 28800000 ||
                        (command.Type == "SET_TIMER" && entry.PeriodMs != command.Minutes * 60000))
                        throw new InvalidDataException("Событие не соответствует команде таймера.");
                    command.Status = "Выполнено";
                    command.CompletedUtc = UtcNow();
                    command.Result = "Изменение подтверждено клиентом";
                    AddAudit("CLIENT", "TIMER_APPLIED", client.Id, command.Id);
                }
                else if (entry.PeriodMs != 0) throw new InvalidDataException("Отсутствует команда таймера.");
                try { repository.Save(String.IsNullOrEmpty(entry.CommandId) ? null : data, entry); }
                catch { data = repository.Restore(); throw; }
                return true;
            }
        }

        public List<SessionEvent> SessionPage(int offset, int count)
        {
            if (offset < 0 || count < 1 || count > 500) throw new InvalidDataException("Неверная страница событий.");
            lock (sync)
            {
                return repository.Page(offset, count);
            }
        }

        public List<OpenSession> ListOpenSessions()
        {
            return ListOpenSessionsAt(DateTimeOffset.UtcNow);
        }

        public List<OpenSession> ListOpenSessionsAt(DateTimeOffset now)
        {
            lock (sync)
            {
                // A newer start supersedes an older session on the same port
                // for this registration. Closing it must not revive the older one.
                var events = repository.Current();
                var latestStarts = events.Where(e => e.Operation == "start");
                var extensions = events.Where(e => e.Operation == "extend").ToDictionary(e => e.SessionId);
                return latestStarts.Select(start =>
                {
                    var view = json.Deserialize<OpenSession>(json.Serialize(start));
                    SessionEvent extend;
                    var period = extensions.TryGetValue(start.SessionId, out extend) ? extend : start;
                    view.IntervalSequence = period.Sequence;
                    int duration = period.PeriodMs > 0 ? period.PeriodMs : start.TimerLimitMinutes * 60000;
                    var deadline = DateTimeOffset.Parse(period.EventUtc, System.Globalization.CultureInfo.InvariantCulture)
                        .AddMilliseconds(duration);
                    view.TimerDeadlineUtc = deadline.ToString("o", System.Globalization.CultureInfo.InvariantCulture);
                    view.TimerRemainingSeconds = (int)Math.Max(0, Math.Min(Math.Ceiling(duration / 1000.0),
                        Math.Ceiling((deadline - now).TotalSeconds)));
                    var owner = FindClientLocked(start.ClientId);
                    DateTimeOffset last;
                    bool offline = owner == null || !DateTimeOffset.TryParse(owner.LastSeenUtc, out last)
                        || now - last > TimeSpan.FromSeconds(90);
                    view.Status = now - deadline >= TimeSpan.FromMinutes(5) ? "unconfirmed" :
                        now >= deadline ? "expired" : offline ? "offline" : "active";
                    return view;
                }).ToList();
            }
        }

        public int AppendLogs(string clientId, string token, LogUploadRequest request)
        {
            lock (sync)
            {
                RequireClientLocked(clientId, token);
                HashSet<string> known = new HashSet<string>(data.Logs.Select(delegate(CentralLogRecord x) { return x.Id; }));
                int added = 0;
                foreach (LogUploadItem item in request.Items ?? new List<LogUploadItem>())
                {
                    if (String.IsNullOrWhiteSpace(item.Id) || known.Contains(item.Id) || !IsAuditLogFile(item.FileName)) continue;
                    data.Logs.Add(new CentralLogRecord
                    {
                        Id = item.Id,
                        ClientId = clientId,
                        ReceivedUtc = UtcNow(),
                        FileName = item.FileName ?? "",
                        Text = item.Text ?? ""
                    });
                    known.Add(item.Id);
                    added++;
                }
                TrimLogsLocked();
                if (added > 0) SaveLocked();
                return added;
            }
        }

        public List<ClientSummary> ListClients()
        {
            lock (sync)
            {
                DateTime now = DateTime.UtcNow;
                return data.Clients.Select(delegate(ClientRecord c)
                {
                    DateTime seen;
                    bool parsed = DateTime.TryParse(c.LastSeenUtc, null,
                        System.Globalization.DateTimeStyles.RoundtripKind, out seen);
                    return new ClientSummary
                    {
                        Id = c.Id,
                        InstallationId = c.InstallationId,
                        ProfileSid = c.ProfileSid,
                        MachineName = c.MachineName,
                        UserName = c.UserName,
                        AppVersion = c.AppVersion,
                        AgentVersion = c.AgentVersion,
                        LastSeenUtc = c.LastSeenUtc,
                        LastIpAddress = c.LastIpAddress,
                        PolicyRevision = EffectivePolicy(c).Revision,
                        TimerMinutes = ProfileMinutes(c) ?? data.Timers.Minutes,
                        InheritedTimer = !ProfileMinutes(c).HasValue,
                        AppliedPolicyRevision = c.AppliedPolicyRevision,
                        DesiredVersion = c.DesiredVersion,
                        UpdateStatus = c.UpdateStatus,
                        LastError = c.LastError,
                        AppliedHubRevision = c.AppliedHubRevision,
                        HubStatus = c.HubStatus,
                        CommandStatus = LatestCommandLocked(c.Id) == null ? "" : LatestCommandLocked(c.Id).Status,
                        CommandResult = LatestCommandLocked(c.Id) == null ? "" : LatestCommandLocked(c.Id).Result,
                        Online = parsed && now.Subtract(seen.ToUniversalTime()).TotalSeconds <= 90
                    };
                }).OrderBy(delegate(ClientSummary c) { return c.MachineName; }).ToList();
            }
        }

        public void DeleteClient(string clientId, string actor)
        {
            lock (sync)
            {
                ClientRecord client = FindClientLocked(clientId);
                if (client == null) throw new KeyNotFoundException("Компьютер не найден.");

                int preservedLogs = data.Logs.Count(delegate(CentralLogRecord item)
                {
                    return String.Equals(item.ClientId, client.Id, StringComparison.OrdinalIgnoreCase);
                });
                int removedCommands = data.Commands.RemoveAll(delegate(ClientCommandRecord item)
                {
                    return String.Equals(item.ClientId, client.Id, StringComparison.OrdinalIgnoreCase);
                });
                data.Clients.Remove(client);
                AddAudit(actor, "CLIENT_DELETED", client.Id,
                    client.MachineName + " / " + client.UserName +
                    "; preservedLogs=" + preservedLogs + "; removedCommands=" + removedCommands);
                SaveLocked();
            }
        }

        public List<CentralLogRecord> ListLogs(string clientId, int limit)
        {
            lock (sync)
            {
                int take = Math.Max(1, Math.Min(limit, 5000));
                return data.Logs.Where(delegate(CentralLogRecord x)
                {
                    return String.IsNullOrWhiteSpace(clientId) || String.Equals(x.ClientId, clientId, StringComparison.OrdinalIgnoreCase);
                }).Reverse().Take(take).Reverse().ToList();
            }
        }

        public List<AuditRecord> ListAudit(int limit)
        {
            lock (sync)
            {
                return data.Audit.AsEnumerable().Reverse().Take(Math.Max(1, Math.Min(limit, 5000))).Reverse().ToList();
            }
        }

        public UpdateRecord PublishUpdate(string version, byte[] package, string expectedSha256, string actor)
        {
            if (String.IsNullOrWhiteSpace(version)) throw new InvalidOperationException("Версия обновления не указана.");
            if (package == null || package.Length == 0) throw new InvalidOperationException("Пакет обновления пуст.");
            string sha = HashBytes(package);
            if (!String.IsNullOrWhiteSpace(expectedSha256) &&
                !String.Equals(expectedSha256.Trim(), sha, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("SHA-256 пакета не совпадает.");

            lock (sync)
            {
                string safeVersion = SafeName(version);
                string fileName = "DistControl-Update-" + safeVersion + ".zip";
                string path = Path.Combine(packagesDirectory, fileName);
                AtomicWrite(path, package);
                UpdateRecord record = data.Updates.FirstOrDefault(delegate(UpdateRecord x)
                {
                    return String.Equals(x.Version, version, StringComparison.OrdinalIgnoreCase);
                });
                if (record == null)
                {
                    record = new UpdateRecord();
                    data.Updates.Add(record);
                }
                record.Version = version;
                record.FileName = fileName;
                record.Sha256 = sha;
                record.Size = package.LongLength;
                record.PublishedUtc = UtcNow();
                record.PublishedBy = actor ?? "";
                AddAudit(actor, "UPDATE_PUBLISHED", version, sha);
                SaveLocked();
                return record;
            }
        }

        public void AssignUpdate(string clientId, UpdateAssignmentRequest request)
        {
            lock (sync)
            {
                ClientRecord client = FindClientLocked(clientId);
                if (client == null) throw new KeyNotFoundException("Компьютер не найден.");
                if (!String.IsNullOrWhiteSpace(request.Version) &&
                    !data.Updates.Any(delegate(UpdateRecord x) { return String.Equals(x.Version, request.Version, StringComparison.OrdinalIgnoreCase); }))
                    throw new KeyNotFoundException("Такая версия обновления не опубликована.");
                client.DesiredVersion = request.Version ?? "";
                client.UpdateStatus = String.IsNullOrWhiteSpace(client.DesiredVersion) ? "" : "Ожидает получения клиентом";
                AddAudit(request.Actor, "UPDATE_ASSIGNED", client.Id, client.DesiredVersion);
                SaveLocked();
            }
        }

        private void ExpireTimers(string clientId)
        {
            foreach (var item in data.Commands.Where(c => c.ClientId == clientId && !String.IsNullOrEmpty(c.SessionId) &&
                (c.Status == "Ожидает выполнения" || c.Status == "Выполняется")))
            {
                if (DateTime.UtcNow.ToFileTimeUtc() <= Int64.Parse(item.ExpiresFileTime)) continue;
                item.Status = "Нет подтверждения";
                item.CompletedUtc = UtcNow();
                SaveLocked();
            }
        }

        public ClientCommandRecord QueueTimer(string clientId, ClientCommandResponse change, string actor)
        {
            lock (sync)
            {
                if (change == null || (change.Type != "SET_TIMER" && change.Type != "ADD_TIMER") ||
                    change.Minutes < 1 || change.Minutes > 480) throw new InvalidDataException("Проверьте действие и минуты.");
                var session = ListOpenSessions().SingleOrDefault(s => s.ClientId == clientId &&
                    s.SessionId == change.SessionId && s.IntervalSequence == change.IntervalSequence);
                if (session == null || session.TimerRemainingSeconds <= 0)
                    throw new InvalidOperationException("Сеанс или интервал изменился. Обновите список.");
                if (change.Type == "ADD_TIMER" && session.TimerRemainingSeconds + change.Minutes * 60 > 28800)
                    throw new InvalidDataException("Итоговый остаток превышает 480 минут.");
                return Enqueue(clientId, actor, change);
            }
        }

        public ClientCommandRecord QueueForceDisconnect(string clientId, string actor)
        {
            return Enqueue(clientId, actor, null);
        }

        private ClientCommandRecord Enqueue(string clientId, string actor, ClientCommandResponse timer)
        {
            lock (sync)
            {
                ClientRecord client = FindClientLocked(clientId);
                if (client == null) throw new KeyNotFoundException("Компьютер не найден.");
                ExpireTimers(clientId);
                ClientCommandRecord active = data.Commands.LastOrDefault(delegate(ClientCommandRecord item)
                {
                    return String.Equals(item.ClientId, clientId, StringComparison.OrdinalIgnoreCase) &&
                        (item.Status == "Ожидает выполнения" || item.Status == "Выполняется");
                });
                if (active != null) throw new InvalidOperationException("На компьютере уже ожидает выполнения команда администратора.");

                ClientCommandRecord command = new ClientCommandRecord
                {
                    Id = Guid.NewGuid().ToString("N"),
                    ClientId = clientId,
                    Type = timer == null ? "FORCE_DISCONNECT" : timer.Type,
                    SessionId = timer == null ? "" : timer.SessionId,
                    IntervalSequence = timer == null ? 0 : timer.IntervalSequence,
                    Minutes = timer == null ? 0 : timer.Minutes,
                    ExpiresFileTime = timer == null ? "" : DateTime.UtcNow.AddSeconds(60).ToFileTimeUtc().ToString(),
                    Status = "Ожидает выполнения",
                    RequestedUtc = UtcNow(),
                    RequestedBy = actor ?? ""
                };
                data.Commands.Add(command);
                if (data.Commands.Count > 20000) data.Commands.RemoveRange(0, data.Commands.Count - 20000);
                AddAudit(actor, command.Type + "_QUEUED", client.Id, command.Id + " " + command.SessionId + " " + command.Minutes + " " +
                    client.MachineName + " / " + client.UserName);
                SaveLocked();
                return command;
            }
        }

        public ClientCommandResponse GetPendingCommand(string clientId, string token)
        {
            lock (sync)
            {
                RequireClientLocked(clientId, token);
                ExpireTimers(clientId);
                ClientCommandRecord command = data.Commands.FirstOrDefault(delegate(ClientCommandRecord item)
                {
                    return String.Equals(item.ClientId, clientId, StringComparison.OrdinalIgnoreCase) &&
                        (item.Status == "Ожидает выполнения" || item.Status == "Выполняется");
                });
                if (command == null) return new ClientCommandResponse();
                if (command.Status != "Выполняется")
                {
                    command.Status = "Выполняется";
                    SaveLocked();
                }
                return new ClientCommandResponse { Available = true, Id = command.Id, Type = command.Type,
                    SessionId = command.SessionId, IntervalSequence = command.IntervalSequence,
                    Minutes = command.Minutes, ExpiresFileTime = command.ExpiresFileTime };
            }
        }

        public void CompleteCommand(string clientId, string token, string commandId, ClientCommandResultRequest request)
        {
            lock (sync)
            {
                RequireClientLocked(clientId, token);
                ClientCommandRecord command = data.Commands.FirstOrDefault(delegate(ClientCommandRecord item)
                {
                    return String.Equals(item.Id, commandId, StringComparison.OrdinalIgnoreCase) &&
                        String.Equals(item.ClientId, clientId, StringComparison.OrdinalIgnoreCase);
                });
                if (command == null) throw new KeyNotFoundException("Команда для компьютера не найдена.");
                if (command.Status == "Выполнено" || command.Status == "Ошибка") return;
                if (!String.IsNullOrEmpty(command.SessionId) && request != null && request.Success)
                    throw new InvalidDataException("Для подтверждения нужен факт изменения таймера.");
                command.Status = request != null && request.Success ? "Выполнено" : "Ошибка";
                command.Result = request == null ? "Клиент не передал результат команды." : (request.Message ?? "");
                command.CompletedUtc = UtcNow();
                AddAudit("CLIENT", request != null && request.Success
                    ? "FORCE_DISCONNECT_COMPLETED" : "FORCE_DISCONNECT_FAILED", clientId, command.Result);
                SaveLocked();
            }
        }

        public UpdateManifestResponse GetUpdate(string clientId, string token)
        {
            lock (sync)
            {
                ClientRecord client = RequireClientLocked(clientId, token);
                UpdateRecord update = data.Updates.FirstOrDefault(delegate(UpdateRecord x)
                {
                    return String.Equals(x.Version, client.DesiredVersion, StringComparison.OrdinalIgnoreCase);
                });
                if (update == null || VersionsEquivalent(client.AppVersion, update.Version))
                    return new UpdateManifestResponse();
                return new UpdateManifestResponse
                {
                    Available = true,
                    Version = update.Version,
                    Sha256 = update.Sha256,
                    Size = update.Size,
                    DownloadPath = "/api/v1/client/update/package"
                };
            }
        }

        public HubConfiguration GetHubConfiguration()
        {
            lock (sync)
            {
                return new HubConfiguration
                {
                    Revision = data.Hubs.Revision,
                    ManualHubs = data.Hubs.ManualHubs,
                    DiscoveredManualHubs = DiscoveredManualHubsLocked(),
                    UpdatedUtc = data.Hubs.UpdatedUtc,
                    UpdatedBy = data.Hubs.UpdatedBy
                };
            }
        }

        public HubConfiguration UpdateHubConfiguration(HubConfigurationUpdateRequest request, string actor)
        {
            lock (sync)
            {
                string normalized = NormalizeManualHubs(request == null ? "" : request.ManualHubs);
                data.Hubs.ManualHubs = normalized;
                data.Hubs.Revision = PolicyRevision(normalized);
                data.Hubs.UpdatedUtc = UtcNow();
                data.Hubs.UpdatedBy = actor ?? "";
                AddAudit(actor, "HUBS_UPDATED", "GLOBAL", normalized);
                SaveLocked();
                return GetHubConfiguration();
            }
        }

        public byte[] GetUpdatePackage(string clientId, string token, out UpdateRecord update)
        {
            lock (sync)
            {
                ClientRecord client = RequireClientLocked(clientId, token);
                update = data.Updates.FirstOrDefault(delegate(UpdateRecord x)
                {
                    return String.Equals(x.Version, client.DesiredVersion, StringComparison.OrdinalIgnoreCase);
                });
                if (update == null) throw new KeyNotFoundException("Обновление клиенту не назначено.");
                return File.ReadAllBytes(Path.Combine(packagesDirectory, update.FileName));
            }
        }

        private void WriteBootstrapInformation()
        {
            string bootstrap = "Регистрация клиентов: по подтверждению администратора домена" + Environment.NewLine +
                "Административный доступ: встроенная Windows-аутентификация, группа Domain Admins" + Environment.NewLine +
                "Создано: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + Environment.NewLine;
            File.WriteAllText(Path.Combine(Path.GetDirectoryName(dataPath), "bootstrap.txt"), bootstrap, Encoding.UTF8);
        }

        private ClientRecord FindClientLocked(string id)
        {
            return data.Clients.FirstOrDefault(delegate(ClientRecord c) { return String.Equals(c.Id, id, StringComparison.OrdinalIgnoreCase); });
        }

        private ClientCommandRecord LatestCommandLocked(string clientId)
        {
            return data.Commands.LastOrDefault(delegate(ClientCommandRecord item)
            {
                return String.Equals(item.ClientId, clientId, StringComparison.OrdinalIgnoreCase);
            });
        }

        private ClientRecord RequireClientLocked(string id, string token)
        {
            ClientRecord client = FindClientLocked(id);
            if (client == null || !FixedEquals(client.TokenHash, Hash(token ?? "")))
                throw new UnauthorizedAccessException("Клиент не авторизован.");
            return client;
        }

        private void AddAudit(string actor, string action, string target, string details)
        {
            data.Audit.Add(new AuditRecord
            {
                TimestampUtc = UtcNow(),
                Actor = String.IsNullOrWhiteSpace(actor) ? "SYSTEM" : actor,
                Action = action ?? "",
                Target = target ?? "",
                Details = details ?? ""
            });
            if (data.Audit.Count > 20000) data.Audit.RemoveRange(0, data.Audit.Count - 20000);
        }

        private void TrimLogsLocked()
        {
            if (data.Logs.Count > 100000) data.Logs.RemoveRange(0, data.Logs.Count - 100000);
        }

        private static bool IsAuditLogFile(string fileName)
        {
            string name = Path.GetFileName(fileName ?? "");
            return name.StartsWith("audit-", StringComparison.OrdinalIgnoreCase) &&
                String.Equals(Path.GetExtension(name), ".csv", StringComparison.OrdinalIgnoreCase);
        }

        private T Read<T>(Func<T> value)
        {
            lock (sync) { return value(); }
        }

        private void SaveLocked()
        {
            try { repository.Save(data); }
            catch { data = repository.Restore(); throw; }
        }

        private static void AtomicWrite(string path, byte[] bytes)
        {
            string temp = path + ".tmp-" + Guid.NewGuid().ToString("N");
            File.WriteAllBytes(temp, bytes);
            if (File.Exists(path)) File.Replace(temp, path, path + ".bak", true);
            else File.Move(temp, path);
        }

        private void ValidatePolicyJson(string text)
        {
            if (String.IsNullOrWhiteSpace(text)) throw new InvalidDataException("Политика пуста.");
            object root = json.DeserializeObject(text);
            if (!(root is Dictionary<string, object>)) throw new InvalidDataException("Корень allow.json должен быть объектом.");
            Dictionary<string, object> map = (Dictionary<string, object>)root;
            object timer;
            if (map.TryGetValue("timerLimitMinutes", out timer) &&
                (!(timer is int) || (int)timer < 1 || (int)timer > 480))
                throw new InvalidDataException("Лимит таймера должен быть целым числом от 1 до 480 минут.");
            if (!map.ContainsKey("userAssignments") || !map.ContainsKey("vpnProfiles"))
                throw new InvalidDataException("В allow.json отсутствуют userAssignments или vpnProfiles.");
        }

        private int? ProfileMinutes(ClientRecord client)
        {
            object minutes;
            var policy = json.Deserialize<Dictionary<string, object>>(client.PolicyJson);
            return policy.TryGetValue("timerLimitMinutes", out minutes) ? minutes as int? : null;
        }

        private int PolicyAccessCount(string text)
        {
            if (String.IsNullOrWhiteSpace(text)) return 0;
            object parsed = json.DeserializeObject(text);
            Dictionary<string, object> root = parsed as Dictionary<string, object>;
            if (root == null) return 0;
            object assignmentsValue;
            IList assignments = root.TryGetValue("userAssignments", out assignmentsValue)
                ? assignmentsValue as IList : null;
            if (assignments == null) return 0;

            int count = 0;
            foreach (object assignmentValue in assignments)
            {
                Dictionary<string, object> assignment = assignmentValue as Dictionary<string, object>;
                if (assignment == null) continue;
                object rulesValue;
                IList rules = assignment.TryGetValue("allowedDevices", out rulesValue)
                    ? rulesValue as IList : null;
                if (rules != null) count += rules.Count;
            }
            return count;
        }

        public static string PolicyRevision(string value)
        {
            return Hash(value ?? "").Substring(0, 24).ToLowerInvariant();
        }

        public static string Hash(string value)
        {
            return HashBytes(Encoding.UTF8.GetBytes(value ?? ""));
        }

        public static string HashBytes(byte[] value)
        {
            using (SHA256 sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(value)).Replace("-", "");
        }

        private static bool FixedEquals(string left, string right)
        {
            if (left == null || right == null || left.Length != right.Length) return false;
            int difference = 0;
            for (int i = 0; i < left.Length; ++i) difference |= left[i] ^ right[i];
            return difference == 0;
        }

        private static string RandomToken(int byteCount)
        {
            byte[] bytes = new byte[byteCount];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create()) random.GetBytes(bytes);
            return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        private static string NormalizeManualHubs(string value)
        {
            List<string> result = new List<string>();
            string[] entries = (value ?? "").Split(new[] { ',', ';', '\r', '\n', '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string raw in entries)
            {
                string entry = raw.Trim();
                int separator = entry.LastIndexOf(':');
                string addressText = separator < 0 ? entry : entry.Substring(0, separator);
                string portText = separator < 0 ? "6565" : entry.Substring(separator + 1);
                IPAddress address;
                int port;
                if (!IPAddress.TryParse(addressText, out address) || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                    throw new InvalidDataException("Некорректный IPv4-адрес USB-сервера: " + entry + ".");
                if (!Int32.TryParse(portText, out port) || port < 1 || port > 65535)
                    throw new InvalidDataException("Некорректный порт USB-сервера: " + entry + ".");
                string normalized = address + ":" + port;
                if (!result.Contains(normalized, StringComparer.OrdinalIgnoreCase)) result.Add(normalized);
            }
            return String.Join(",", result.ToArray());
        }

        private string DiscoveredManualHubsLocked()
        {
            List<string> discovered = new List<string>();
            foreach (ClientRecord client in data.Clients)
            {
                string normalized;
                try { normalized = NormalizeManualHubs(client.CurrentManualHubs); }
                catch { continue; }
                foreach (string endpoint in normalized.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                    if (!discovered.Contains(endpoint, StringComparer.OrdinalIgnoreCase)) discovered.Add(endpoint);
            }
            return String.Join(",", discovered.ToArray());
        }

        private static string RandomDigits(int count)
        {
            byte[] bytes = new byte[count];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create()) random.GetBytes(bytes);
            StringBuilder result = new StringBuilder(count);
            foreach (byte value in bytes) result.Append((char)('0' + (value % 10)));
            return result.ToString();
        }

        private static string SafeName(string value)
        {
            StringBuilder result = new StringBuilder();
            foreach (char character in value)
                result.Append(Char.IsLetterOrDigit(character) || character == '.' || character == '-' || character == '_' ? character : '_');
            return result.Length == 0 ? "update" : result.ToString();
        }

        private static string UtcNow()
        {
            return DateTime.UtcNow.ToString("o");
        }

        private static bool VersionsEquivalent(string left, string right)
        {
            if (String.Equals(left, right, StringComparison.OrdinalIgnoreCase)) return true;
            Version leftVersion;
            Version rightVersion;
            if (!Version.TryParse(left, out leftVersion) || !Version.TryParse(right, out rightVersion)) return false;
            return Component(leftVersion.Major) == Component(rightVersion.Major) &&
                Component(leftVersion.Minor) == Component(rightVersion.Minor) &&
                Component(leftVersion.Build) == Component(rightVersion.Build) &&
                Component(leftVersion.Revision) == Component(rightVersion.Revision);
        }

        private static int Component(int value)
        {
            return value < 0 ? 0 : value;
        }

        private static string EmptyPolicy()
        {
            return "{\n  \"pipeName\": \"dkclient\",\n  \"refreshSeconds\": 5,\n  \"vpnProfiles\": [],\n  \"userAssignments\": []\n}\n";
        }
    }
}
