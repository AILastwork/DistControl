using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32;
using Map = System.Collections.Generic.Dictionary<string, object>;

namespace DistControl.Agent
{
    internal static class OwnerPolicy
    {
        private static void Require(bool ok, string message)
        {
            if (!ok) throw new InvalidDataException(message);
        }

        internal static void VerifyResponse(string registered, string response, string revision, string calculated)
        {
            Require(!String.IsNullOrEmpty(registered) && registered == response &&
                !String.IsNullOrEmpty(revision) && revision == calculated,
                "Сервер не подтвердил SID или ревизию политики.");
        }

        private static IList ArrayField(Map map, string key, bool optional = false)
        {
            object value;
            if (optional && !map.ContainsKey(key)) return new object[0];
            Require(map.TryGetValue(key, out value) && value is IList, "Ожидается массив " + key);
            return (IList)value;
        }

        private static string Text(Map map, string key)
        {
            object value;
            if (!map.TryGetValue(key, out value)) return "";
            Require(value is string, "Ожидается строка " + key);
            return (string)value;
        }

        private static Map ObjectMap(object item)
        {
            Require(item is Map, "Некорректная запись allow.json");
            return (Map)item;
        }

        private static void RemoveSecrets(object node)
        {
            var map = node as Map;
            if (map != null)
            {
                foreach (string key in map.Keys.ToArray())
                {
                    switch (key.ToLowerInvariant())
                    {
                        case "password": case "vpnpassword": case "psk": case "presharedkey":
                        case "credentials": case "vpncredentials": case "secret":
                            map.Remove(key);
                            break;
                        default: RemoveSecrets(map[key]); break;
                    }
                }
            }
            else if (node is IList) foreach (object child in (IList)node) RemoveSecrets(child);
        }

        private static bool Same(string a, string b)
        {
            return String.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        // Preserve order and the complete rule objects. The native client ORs the
        // principals within each assignment and appends matching rules in order.
        internal static string Project(string raw, string sid, string account, Func<string,bool> member,
            bool fromServer, string usagePath = null)
        {
            Require(!String.IsNullOrWhiteSpace(sid) && !String.IsNullOrWhiteSpace(account), "Не задан владелец");
            var json = new JavaScriptSerializer();
            StrictJson.Check(raw, json);
            var root = ObjectMap(json.DeserializeObject(raw));
            string before = json.Serialize(root);
            RemoveSecrets(root);
            if (root.ContainsKey("profileSid"))
                Require(Same(Text(root, "profileSid"), sid), "SID внутри политики не совпадает");
            if (root.ContainsKey("ownerSid"))
                Require(Same(Text(root, "ownerSid"), sid), "SID владельца не совпадает");
            var kept = new List<Map>();
            var needed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string login = account.Substring(account.LastIndexOf('\\') + 1);
            IList assignments = ArrayField(root, "userAssignments");
            foreach (object item in assignments)
            {
                var row = ObjectMap(item);
                var users = new List<string>();
                var groups = new List<string>();
                foreach (object principal in ArrayField(row, "users", true))
                {
                    string name = principal as string;
                    Require(!String.IsNullOrWhiteSpace(name), "Повреждено имя пользователя");
                    if (Same(name, sid) || Same(name, account) || Same(name, login)) users.Add(name);
                }
                foreach (object principal in ArrayField(row, "groups", true))
                {
                    string group = principal as string;
                    Require(!String.IsNullOrWhiteSpace(group), "Повреждено имя группы");
                    if (member(group)) groups.Add(group);
                }
                IList rules = ArrayField(row, "allowedDevices");
                if (users.Count + groups.Count == 0) continue;
                if (row.ContainsKey("users")) row["users"] = users;
                if (row.ContainsKey("groups")) row["groups"] = groups;
                foreach (object device in rules)
                {
                    var rule = ObjectMap(device);
                    Require(Text(rule,"endpoint").Length + Text(rule,"serial").Length > 0, "Не задан токен");
                    Text(rule, "hubIp");
                    string vpn = Text(rule, "vpnProfile");
                    if (vpn.Length > 0) needed.Add(vpn);
                }
                kept.Add(row);
            }
            Require(!fromServer || assignments.Count == 0 || kept.Count > 0,
                "Политика не содержит назначений владельца. Для отзыва нужен пустой userAssignments.");
            var profiles = new List<Map>();
            foreach (object item in ArrayField(root, "vpnProfiles"))
            {
                var profile = ObjectMap(item);
                string id = Text(profile, "id");
                if (!needed.Contains(id)) continue;
                Require(!profiles.Any(p => Same(Text(p,"id"), id)), "Неоднозначный VPN-профиль");
                // Only fields read by vpnProfileFromJson. Never persist credentials.
                var safe = new Map();
                foreach (var field in profile)
                    if (new[] {"id","name","mode","serverAddress","tunnelType","phonebookScope","ipCheckUrl","enabled"}.Contains(field.Key))
                        safe.Add(field.Key, field.Value);
                foreach (var pair in safe)
                    Require(pair.Key == "enabled" ? pair.Value is bool : pair.Value is string, "Повреждён VPN-профиль");
                profiles.Add(safe);
            }
            Require(profiles.Count == needed.Count, "Отсутствует привязанный VPN-профиль");
            root["userAssignments"] = kept;
            root["vpnProfiles"] = profiles;
            if (usagePath != null) root["usageStatePath"] = usagePath;
            string result = json.Serialize(root);
            if (result == before) return raw;
            Require(json.Serialize(json.DeserializeObject(result)) == result, "Проверка преобразования JSON не пройдена");
            return result;
        }

        [DllImport("advapi32.dll", SetLastError=true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);

        // SYSTEM and the elevated administrator are never evidence of membership.
        private static bool Member(SecurityIdentifier owner, string group)
        {
            var groupSid = group.StartsWith("S-", StringComparison.Ordinal)
                ? new SecurityIdentifier(group)
                : (SecurityIdentifier)new NTAccount(group).Translate(typeof(SecurityIdentifier));
            bool? found = null;
            foreach (Process shell in Process.GetProcessesByName("explorer"))
            using (shell)
            {
                IntPtr token;
                try { if (!OpenProcessToken(shell.Handle, 0x000A, out token)) continue; }
                catch (System.ComponentModel.Win32Exception) { continue; }
                try
                {
                    using (var identity = new WindowsIdentity(token))
                    {
                        if (!owner.Equals(identity.User)) continue;
                        bool current = new WindowsPrincipal(identity).IsInRole(groupSid);
                        Require(!found.HasValue || found == current, "Разное членство в сеансах владельца");
                        found = current;
                    }
                }
                finally { CloseHandle(token); }
            }
            Require(found.HasValue, "Не удалось проверить группы. Войдите в Windows под владельцем профиля.");
            return found.Value;
        }

        private static SecurityIdentifier Verify(string sid, string path)
        {
            var owner = new SecurityIdentifier(sid);
            Require(owner.IsAccountSid() && sid == owner.Value, "Недопустимый SID профиля");
            var home = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" +
                sid, "ProfileImagePath", null) as string;
            Require(!String.IsNullOrEmpty(home) && Same(Path.GetFullPath(path),
                Path.Combine(home, @"AppData\Local\DistControl\allow.json")), "Путь allow.json не соответствует SID");
            for (var dir = new DirectoryInfo(Path.GetDirectoryName(path)); dir != null; dir = dir.Parent)
                Require((dir.Attributes & FileAttributes.ReparsePoint) == 0, "Переадресованный каталог профиля");
            return owner;
        }

        internal static string Filter(string text, string sid, string path, bool remote, string usage = null)
        {
            var owner = Verify(sid, path);
            string account = owner.Translate(typeof(NTAccount)).Value;
            Require(owner.Equals(new NTAccount(account).Translate(typeof(SecurityIdentifier))),
                "Неоднозначное имя владельца");
            var cache = new Dictionary<string,bool>(StringComparer.OrdinalIgnoreCase);
            return Project(text, sid, account, delegate(string group) {
                if (!cache.ContainsKey(group)) cache[group] = Member(owner, group);
                return cache[group];
            }, remote, usage);
        }

        private static void ProtectDirectory(string path, SecurityIdentifier owner)
        {
            string directory = Path.GetDirectoryName(path);
            var acl = new DirectorySecurity();
            acl.SetAccessRuleProtection(true, false);
            var inherit = InheritanceFlags.ObjectInherit | InheritanceFlags.ContainerInherit;
            foreach (var principal in new[] { new SecurityIdentifier("S-1-5-18"),
                new SecurityIdentifier("S-1-5-32-544"), owner })
                acl.AddAccessRule(new FileSystemAccessRule(principal, principal.Equals(owner) ?
                    FileSystemRights.ReadAndExecute : FileSystemRights.FullControl, inherit,
                    PropagationFlags.None, AccessControlType.Allow));
            Directory.SetAccessControl(directory, acl);
            foreach (var file in Directory.GetFiles(directory, "allow.json.*"))
            {
                if (file.EndsWith(".lock", StringComparison.OrdinalIgnoreCase)) continue;
                Require((File.GetAttributes(file) & FileAttributes.ReparsePoint) == 0, "Ссылка вместо резервной копии");
                File.SetAccessControl(file, Permissions(null));
            }
        }

        private static FileSecurity Permissions(SecurityIdentifier owner)
        {
            var acl = new FileSecurity();
            acl.SetAccessRuleProtection(true, false);
            foreach (string sid in new[] { "S-1-5-18", "S-1-5-32-544" })
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl, AccessControlType.Allow));
            if (owner != null) acl.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.Read, AccessControlType.Allow));
            return acl;
        }

        private static void Create(string path, byte[] data, SecurityIdentifier reader)
        {
            using (var stream = new FileStream(path, FileMode.CreateNew, FileSystemRights.Write,
                FileShare.None, 4096, FileOptions.WriteThrough, Permissions(reader)))
            {
                stream.Write(data, 0, data.Length);
                stream.Flush(true);
            }
        }

        internal static string Apply(string sid, string path, string remote, string usage = null, bool backupCurrent = false)
        {
            var owner = Verify(sid, path);
            if (usage != null) ProtectDirectory(path, owner);
            return Commit(path, raw => Filter(remote ?? raw, sid, path, remote != null, usage),
                remote == null || backupCurrent, () => File.SetAccessControl(path, Permissions(owner)),
                (file, data, backup) => Create(file, data, backup ? null : owner),
                backupCurrent && remote != null);
        }

        internal static string Commit(string path, Func<string,string> transform, bool backup,
            Action protect, Action<string,byte[],bool> create, bool replaceUnreadable = false)
        {
            using (var gate = new FileStream(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
            {
                bool exists = File.Exists(path);
                if (exists) Require((File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0, "Ссылка вместо allow.json");
                byte[] original = exists ? File.ReadAllBytes(path) : null;
                // An administrator can replace a corrupt file only with its bytes backed up.
                string raw = exists ? new UTF8Encoding(false,!(backup && replaceUnreadable)).GetString(original).TrimStart('\uFEFF')
                    : "{\"pipeName\":\"dkclient\",\"refreshSeconds\":5,\"vpnProfiles\":[],\"userAssignments\":[]}";
                string result = transform(raw);
                if (exists && (backup || raw != result)) protect();
                if (exists && raw == result) return result;
                string temp = path + "." + Guid.NewGuid().ToString("N");
                try
                {
                    create(temp, new UTF8Encoding(false,true).GetBytes(result), false);
                    if (exists)
                    {
                        Require(File.ReadAllBytes(path).SequenceEqual(original), "Конфигурация изменилась");
                        if (backup) create(temp + ".before-owner", original, true);
                        File.Replace(temp, path, null);
                    }
                    else File.Move(temp, path);
                }
                finally { if (File.Exists(temp)) File.Delete(temp); }
                return result;
            }
        }
    }
}

// JavaScriptSerializer accepts duplicate properties and some non-JSON syntax.
// Check structure and decoded keys before it can silently discard a grant.
namespace DistControl.Agent
{
    internal sealed class StrictJson
    {
        private static readonly System.Text.RegularExpressions.Regex Token =
            new System.Text.RegularExpressions.Regex(@"\G(?:[{}\[\],:]|true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|""(?:[^""\\\x00-\x1F]|\\(?:[""\\/bfnrt]|u[0-9A-Fa-f]{4}))*"")");
        private string text;
        private int pos;
        private JavaScriptSerializer json;

        internal static void Check(string raw, JavaScriptSerializer parser)
        {
            var reader = new StrictJson { text = raw, json = parser };
            reader.Value(0);
            if (reader.Peek() != -1) throw new InvalidDataException("Лишние данные после JSON");
        }

        private int Peek()
        {
            while (pos < text.Length && " \t\r\n".IndexOf(text[pos]) >= 0) pos++;
            return pos < text.Length ? (int)text[pos] : -1;
        }

        private string Read()
        {
            Peek();
            var match = Token.Match(text, pos);
            if (!match.Success) throw new InvalidDataException("Повреждён JSON в позиции " + pos);
            pos += match.Length;
            return match.Value;
        }

        private void Value(int depth)
        {
            if (depth > 64) throw new InvalidDataException("Слишком глубокий JSON");
            string first = Read();
            if (first == "}" || first == "]" || first == "," || first == ":")
                throw new InvalidDataException("Нет значения JSON");
            if (first != "{" && first != "[") return;
            char end = first == "{" ? '}' : ']';
            if (Peek() == end) { pos++; return; }
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            while (true)
            {
                if (first == "{")
                {
                    string key = Read();
                    if (key[0] != '"' || !names.Add(json.Deserialize<string>(key)) || Read() != ":")
                        throw new InvalidDataException("Некорректное или повторное поле JSON");
                }
                Value(depth + 1);
                string separator = Read();
                if (separator == end.ToString()) return;
                if (separator != ",") throw new InvalidDataException("Ошибка разделителя JSON");
            }
        }
    }
}
