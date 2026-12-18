using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;

namespace DistControl.Server
{
    // ServerStore holds its lock across mutation and commit. A second process
    // cannot overwrite a newer generation with a stale in-memory copy.
    internal sealed class StateRepository
    {
        private readonly string path;
        private readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = Int32.MaxValue };
        private string generation;
        private string savedTimer;
        private Dictionary<string, string[]> committed;

        public StateRepository(string directory)
        {
            path = Path.Combine(directory, "DistControl.db");
        }

        public static void RequireLocal(string directory)
        {
            string full = Path.GetFullPath(directory);
            if (full.StartsWith(@"\\") || new DriveInfo(Path.GetPathRoot(full)).DriveType != DriveType.Fixed)
                throw new InvalidDataException("DistControl.db requires a local fixed disk.");
            for (DirectoryInfo dir = new DirectoryInfo(full); dir != null; dir = dir.Parent)
                if (dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("Database directory cannot be a junction or symbolic link.");
        }

        public ServerData Open(string legacy)
        {
            if (!File.Exists(path))
            {
                ServerData initial = new ServerData();
                if (File.Exists(legacy))
                {
                    string text = File.ReadAllText(legacy, new UTF8Encoding(false, true));
                    var root = json.DeserializeObject(text) as Dictionary<string, object>;
                    if (root == null || !root.ContainsKey("SchemaVersion") || !root.ContainsKey("Clients"))
                        throw new InvalidDataException("Invalid server-data.json structure.");
                    initial = json.Deserialize<ServerData>(text);
                    if (initial.SchemaVersion < 1 || initial.SchemaVersion > 4)
                        throw new InvalidDataException("Unsupported server-data.json version.");
                    if (initial.SchemaVersion == 4)
                        foreach (string key in new [] { "Clients", "PendingEnrollments", "Logs", "Updates", "Audit", "Commands", "Hubs" })
                            if (!root.ContainsKey(key)) throw new InvalidDataException("Incomplete server-data.json: " + key);
                    initial.SchemaVersion = 4;
                }
                Create(initial);
            }
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Database file cannot be a symbolic link.");
            using (var db = new LocalDatabase(path))
            {
                db.Execute("BEGIN");
                string version = db.Scalar("PRAGMA user_version");
                if ((version != "1" && version != "2") || db.Scalar("PRAGMA quick_check") != "ok" ||
                    db.Query("PRAGMA foreign_key_check").Any())
                    throw new InvalidDataException("Unsupported or damaged DistControl.db.");
                generation = db.Scalar("SELECT generation FROM state");
                committed = Read(db);
                if (db.Scalar("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='timer_settings'") == "1")
                    savedTimer = db.Query("SELECT payload FROM timer_settings WHERE id=1").Single();
                if (committed.ContainsKey("SessionEvents") != (version == "2"))
                    throw new InvalidDataException("Inconsistent database schema version.");
                var result = Restore();
                Validate(result);
                TrackHistory(result);
                db.Execute("COMMIT");
                return result;
            }
        }

        private static void Validate(ServerData value)
        {
            if (value.Clients == null || value.PendingEnrollments == null || value.Hubs == null ||
                value.SessionEvents == null || value.Commands == null || value.Audit == null || value.Logs == null || value.Updates == null)
                throw new InvalidDataException("Missing server data collection.");
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var client in value.Clients)
                if (client == null || String.IsNullOrWhiteSpace(client.Id) || String.IsNullOrWhiteSpace(client.TokenHash) ||
                    !ids.Add(client.Id)) throw new InvalidDataException("Invalid or duplicate client registration.");
            ids.Clear();
            foreach (var request in value.PendingEnrollments)
                if (request == null || String.IsNullOrWhiteSpace(request.Id) || !ids.Add(request.Id))
                    throw new InvalidDataException("Invalid or duplicate enrollment.");
        }

        private void Create(ServerData initial)
        {
            Validate(initial);
            var rows = Snapshot(initial);
            string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var db = new LocalDatabase(temporary))
                {
                    db.Execute("BEGIN IMMEDIATE");
                    db.Execute("PRAGMA user_version=2");
                    db.Execute("CREATE TABLE state(id INTEGER PRIMARY KEY CHECK(id=1), generation TEXT NOT NULL)");
                    db.Execute("INSERT INTO state VALUES(1,?)", Guid.NewGuid().ToString("N"));
                    db.Execute("CREATE TABLE collections(name TEXT PRIMARY KEY, size INTEGER NOT NULL CHECK(size>=0))");
                    db.Execute("CREATE TABLE records(collection TEXT NOT NULL REFERENCES collections(name), position INTEGER NOT NULL CHECK(position>=0), payload TEXT NOT NULL, PRIMARY KEY(collection,position)) WITHOUT ROWID");
                    foreach (var pair in rows)
                    {
                        db.Execute("INSERT INTO collections VALUES(?,?)", pair.Key, pair.Value.Length.ToString());
                        WriteRows(db, pair.Key, new string[0], pair.Value);
                    }
                    var actual = Read(db);
                    foreach (var pair in rows)
                        if (!actual[pair.Key].SequenceEqual(pair.Value))
                            throw new InvalidDataException("Migration mismatch: " + pair.Key);
                    if (db.Scalar("PRAGMA integrity_check") != "ok" || db.Query("PRAGMA foreign_key_check").Any())
                        throw new InvalidDataException("Migration integrity check failed.");
                    db.Execute("COMMIT");
                }
                File.Move(temporary, path);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
        }

        private Dictionary<string, string[]> Snapshot(ServerData value)
        {
            return new Dictionary<string, string[]> {
                { "Clients", Serialize(value.Clients) }, { "PendingEnrollments", Serialize(value.PendingEnrollments) },
                { "SessionEvents", History("SessionEvents", value.SessionEvents, firstSessionEvent) },
                { "Logs", History("Logs", value.Logs, firstLog) }, { "Updates", Serialize(value.Updates) },
                { "Audit", History("Audit", value.Audit, firstAudit) }, { "Commands", Serialize(value.Commands) },
                { "Hubs", new [] { json.Serialize(value.Hubs) } }
            };
        }

        // Logs and audit are append-only except when the oldest entries
        // are trimmed. Reuse unchanged prefixes on every heartbeat.
        private CentralLogRecord firstLog;
        private AuditRecord firstAudit;
        private SessionEvent firstSessionEvent;

        private void TrackHistory(ServerData data)
        {
            firstLog = data.Logs.FirstOrDefault();
            firstAudit = data.Audit.FirstOrDefault();
            firstSessionEvent = data.SessionEvents.FirstOrDefault();
        }

        private string[] History<T>(string name, List<T> items, T first) where T : class
        {
            if (committed == null || first == null || !Object.ReferenceEquals(first, items.FirstOrDefault()))
                return Serialize(items);
            string[] previous = committed[name];
            if (previous.Length == items.Count) return previous;
            return previous.Concat(items.Skip(previous.Length).Select(item => json.Serialize(item))).ToArray();
        }

        private string[] Serialize<T>(List<T> items) where T : class
        {
            return items.Select(item => {
                if (item == null) throw new InvalidDataException("Null server record.");
                return json.Serialize(item);
            }).ToArray();
        }

        private static Dictionary<string, string[]> Read(LocalDatabase db)
        {
            var rows = new Dictionary<string, string[]>();
            foreach (string name in db.Query("SELECT name FROM collections"))
            {
                var items = db.Query("SELECT payload FROM records WHERE collection=? ORDER BY position", name).ToArray();
                if (items.Length != Int32.Parse(db.Query("SELECT size FROM collections WHERE name=?", name).Single()))
                    throw new InvalidDataException("Collection size mismatch: " + name);
                rows.Add(name, items);
            }
            if (rows.Count != (rows.ContainsKey("SessionEvents") ? 8 : 7)) throw new InvalidDataException("Incomplete database schema.");
            return rows;
        }

        public ServerData Restore()
        {
            return new ServerData {
                Timers = savedTimer == null ? new TimerSettings() : json.Deserialize<TimerSettings>(savedTimer),
                Clients = committed["Clients"].Select(json.Deserialize<ClientRecord>).ToList(),
                PendingEnrollments = committed["PendingEnrollments"].Select(json.Deserialize<PendingEnrollmentRecord>).ToList(),
                SessionEvents = committed.ContainsKey("SessionEvents")
                    ? committed["SessionEvents"].Select(json.Deserialize<SessionEvent>).ToList()
                    : new List<SessionEvent>(),
                Logs = committed["Logs"].Select(json.Deserialize<CentralLogRecord>).ToList(),
                Updates = committed["Updates"].Select(json.Deserialize<UpdateRecord>).ToList(),
                Audit = committed["Audit"].Select(json.Deserialize<AuditRecord>).ToList(),
                Commands = committed["Commands"].Select(json.Deserialize<ClientCommandRecord>).ToList(),
                Hubs = json.Deserialize<HubConfiguration>(committed["Hubs"].Single())
            };
        }

        private static void WriteRows(LocalDatabase db, string name, string[] before, string[] after)
        {
            if (before.Length > after.Length)
                db.Execute("DELETE FROM records WHERE collection=? AND position>=?", name, after.Length.ToString());
            for (int i = 0; i < after.Length; i++)
                if (i >= before.Length || before[i] != after[i])
                    db.Execute("INSERT OR REPLACE INTO records VALUES(?,?,?)", name, i.ToString(), after[i]);
        }

        public void Save(ServerData value)
        {
            var next = Snapshot(value);
            string revision = Guid.NewGuid().ToString("N");
            using (var db = new LocalDatabase(path))
            {
                db.Execute("BEGIN IMMEDIATE");
                if (db.Scalar("SELECT generation FROM state") != generation)
                    throw new IOException("DistControl.db was changed by another writer. Restart the service.");
                foreach (var pair in next)
                {
                    string[] previous;
                    if (!committed.TryGetValue(pair.Key, out previous))
                    {
                        db.Execute("INSERT INTO collections VALUES(?,0)", pair.Key);
                        db.Execute("PRAGMA user_version=2");
                        previous = new string[0];
                    }
                    if (Object.ReferenceEquals(previous, pair.Value)) continue;
                    WriteRows(db, pair.Key, previous, pair.Value);
                    if (previous.Length != pair.Value.Length)
                        db.Execute("UPDATE collections SET size=? WHERE name=?", pair.Value.Length.ToString(), pair.Key);
                }
                string timer = json.Serialize(value.Timers);
                if (timer != savedTimer && value.Timers.Revision != "default")
                {
                    db.Execute("CREATE TABLE IF NOT EXISTS timer_settings(id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)");
                    db.Execute("INSERT OR REPLACE INTO timer_settings VALUES(1,?)", timer);
                }
                db.Execute("UPDATE state SET generation=?", revision);
                db.Execute("COMMIT");
                savedTimer = timer;
                committed = next;
                generation = revision;
                TrackHistory(value);
            }
        }
    }
}
