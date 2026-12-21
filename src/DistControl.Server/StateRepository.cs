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

        // Only the service owns a long-lived connection. Standalone maintenance
        // tools must release the database between calls (including restore).
        private LocalDatabase writer;

        public void StartWriter()
        {
            writer = new LocalDatabase(path);
            try
            {
                if (writer.Scalar("PRAGMA journal_mode=WAL") != "wal")
                    throw new IOException("SQLite WAL unavailable.");
                writer.Execute("PRAGMA synchronous=FULL");
            }
            catch { CloseWriter(); throw; }
        }

        public void CloseWriter()
        {
            if (writer != null) writer.Dispose();
            writer = null;
        }

        private T ReadSql<T>(Func<LocalDatabase,T> read)
        {
            if (writer != null) return read(writer);
            using (var db = new LocalDatabase(path)) return read(db);
        }

        private void MigrateEvents(LocalDatabase db, string version)
        {
            if (version == "3") return;
            db.Execute(@"CREATE TABLE IF NOT EXISTS events(
                id TEXT NOT NULL UNIQUE, session TEXT NOT NULL, seq INTEGER NOT NULL,
                client TEXT NOT NULL, sid TEXT NOT NULL, hub TEXT NOT NULL, port INTEGER NOT NULL,
                op TEXT NOT NULL, received TEXT NOT NULL, digest TEXT NOT NULL, payload TEXT NOT NULL,
                UNIQUE(session,seq))");
            db.Execute(@"CREATE TABLE IF NOT EXISTS event_receipts(
                id TEXT PRIMARY KEY,session TEXT NOT NULL,received TEXT NOT NULL,digest TEXT NOT NULL) WITHOUT ROWID");
            db.Execute("CREATE INDEX IF NOT EXISTS closed_sessions ON event_receipts(session)");
            db.Execute("CREATE INDEX IF NOT EXISTS by_operation ON events(session,op,seq)");
            db.Execute("CREATE INDEX IF NOT EXISTS retention ON events(op,received)");
            db.Execute(@"CREATE TABLE IF NOT EXISTS heads(client TEXT,hub TEXT,port INTEGER,
                started TEXT NOT NULL,session TEXT NOT NULL, PRIMARY KEY(client,hub,port))");
            db.Execute("CREATE INDEX IF NOT EXISTS by_session ON heads(session)");
            db.Execute(@"CREATE TABLE IF NOT EXISTS policy_versions(
                client TEXT NOT NULL,sid TEXT NOT NULL,revision TEXT NOT NULL,created TEXT NOT NULL,
                payload TEXT NOT NULL, UNIQUE(client,sid,revision))");
            if (version == "2")
            {
                int migrated = 0;
                foreach (var raw in db.Query("SELECT payload FROM records WHERE collection='SessionEvents' ORDER BY position"))
                {
                    InsertEvent(db, json.Deserialize<SessionEvent>(raw));
                    migrated++;
                }
                if (migrated.ToString() != db.Scalar("SELECT size FROM collections WHERE name='SessionEvents'"))
                    throw new InvalidDataException("Session event migration mismatch");
                db.Execute("DELETE FROM records WHERE collection='SessionEvents'");
                db.Execute("DELETE FROM collections WHERE name='SessionEvents'");
            }
            db.Execute("PRAGMA user_version=3");
            db.Execute("UPDATE state SET generation=?", Guid.NewGuid().ToString("N"));
        }

        private void InsertEvent(LocalDatabase db, SessionEvent e)
        {
            string payload = json.Serialize(e);
            db.Execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?)", e.EventId, e.SessionId,
                e.Sequence.ToString(), e.ClientId, e.ProfileSid, e.HubId, e.UsbPort.ToString(),
                e.Operation, e.ReceivedUtc, ServerStore.Hash(payload), payload);
            if (e.Operation == "start")
                db.Execute(@"INSERT OR REPLACE INTO heads SELECT ?,?,?,?,? WHERE NOT EXISTS
                    (SELECT 1 FROM heads WHERE client=? AND hub=? AND port=? AND started>?)",
                    e.ClientId,e.HubId,e.UsbPort.ToString(),e.EventUtc,e.SessionId,
                    e.ClientId,e.HubId,e.UsbPort.ToString(),e.EventUtc);
        }

        public bool IsReplay(SessionEvent e)
        {
            return ReadSql(db => {
                string duplicate = db.Query(@"SELECT received || '|' || digest FROM events WHERE id=?
                    UNION ALL SELECT received || '|' || digest FROM event_receipts WHERE id=?", e.EventId,e.EventId).SingleOrDefault();
                if (duplicate != null)
                {
                    var fields = duplicate.Split('|');
                    e.ReceivedUtc = fields[0];
                    if (ServerStore.Hash(json.Serialize(e)) != fields[1])
                        throw new InvalidOperationException("Идентификатор события уже использован.");
                    return true;
                }
                if (db.Query("SELECT 1 FROM event_receipts WHERE session=? LIMIT 1",e.SessionId).Any())
                    throw new InvalidOperationException("Сеанс уже архивирован.");
                if (db.Query(@"SELECT 1 FROM events WHERE session=? AND
                    (client<>? OR sid<>? OR hub<>? OR port<>? OR seq=?) LIMIT 1",
                    e.SessionId,e.ClientId,e.ProfileSid,e.HubId,e.UsbPort.ToString(),e.Sequence.ToString()).Any())
                    throw new InvalidOperationException("Конфликт события с сохранённым сеансом.");
                return false;
            });
        }

        public List<SessionEvent> Page(int offset, int count)
        {
            return ReadSql(db => db.Query("SELECT payload FROM events ORDER BY rowid LIMIT ? OFFSET ?",
                count.ToString(),offset.ToString()).Select(json.Deserialize<SessionEvent>).ToList());
        }

        public List<SessionEvent> Current()
        {
            return ReadSql(db => db.Query(@"SELECT e.payload FROM heads h CROSS JOIN events e
                WHERE e.session=h.session AND
                (e.op='start' OR e.seq=(SELECT max(seq) FROM events WHERE session=h.session AND op='extend'))
                AND NOT EXISTS(SELECT 1 FROM events WHERE session=h.session AND op='stop')")
                .Select(json.Deserialize<SessionEvent>).ToList());
        }

        // The verified snapshot contains all payloads. Only compact replay receipts
        // survive for archived sessions. Keep the latest port head to prevent revival.
        public void Rotate()
        {
            string cutoff = DateTime.UtcNow.AddDays(-365).ToString("o");
            ReadSql(db => {
                db.Execute("BEGIN IMMEDIATE");
                try
                {
                    if (db.Scalar("SELECT generation FROM state") != generation)
                        throw new IOException("Stale event writer.");
                    db.Execute(@"CREATE TEMP TABLE IF NOT EXISTS retiring(session TEXT PRIMARY KEY)");
                    db.Execute(@"INSERT INTO retiring SELECT DISTINCT e.session FROM events e
                        WHERE e.op='stop' AND e.received < ? AND NOT EXISTS(
                            SELECT 1 FROM events recent WHERE recent.session=e.session AND recent.received>=?)
                        LIMIT 5000", cutoff, cutoff);
                    db.Execute(@"INSERT INTO event_receipts SELECT id,session,received,digest FROM events
                        WHERE session IN (SELECT session FROM retiring)");
                    db.Execute("DELETE FROM events WHERE session IN (SELECT session FROM retiring)");
                    db.Execute("DELETE FROM retiring");
                    db.Execute("COMMIT");
                }
                catch { db.Execute("ROLLBACK"); throw; }
                return true;
            });
        }

        public void SaveVersion(ClientRecord client, string payload)
        {
            string revision = ServerStore.Hash(payload);
            ReadSql(db => {
                db.Execute("BEGIN IMMEDIATE");
                try
                {
                    if (db.Scalar("SELECT generation FROM state") != generation)
                        throw new IOException("Stale policy writer.");
                    string newest = db.Query(@"SELECT revision FROM policy_versions WHERE client=? AND sid=?
                        ORDER BY rowid DESC LIMIT 1",client.Id,client.ProfileSid).SingleOrDefault();
                    if (newest == revision)
                    {
                        db.Execute("COMMIT");
                        return true;
                    }
                    db.Execute("INSERT OR REPLACE INTO policy_versions VALUES(?,?,?,?,?)",
                        client.Id, client.ProfileSid, revision, DateTime.UtcNow.ToString("o"), payload);
                    db.Execute(@"DELETE FROM policy_versions WHERE rowid IN
                        (SELECT rowid FROM policy_versions WHERE client=? AND sid=? ORDER BY rowid DESC LIMIT -1 OFFSET 50)",
                        client.Id,client.ProfileSid);
                    db.Execute("COMMIT");
                }
                catch { db.Execute("ROLLBACK"); throw; }
                return true;
            });
        }

        public List<PolicyVersion> Versions(ClientRecord client)
        {
            return ReadSql(db => db.Query(@"SELECT created || '|' || revision FROM policy_versions
                WHERE client=? AND sid=? ORDER BY rowid DESC",client.Id,client.ProfileSid)
                .Select(line => new PolicyVersion { CreatedUtc=line.Split('|')[0], Revision=line.Split('|')[1],
                    ProfileSid=client.ProfileSid }).ToList());
        }

        public string Version(ClientRecord client, string revision)
        {
            return ReadSql(db => db.Query(@"SELECT payload FROM policy_versions
                WHERE client=? AND sid=? AND revision=?",client.Id,client.ProfileSid,revision).SingleOrDefault());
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
                db.Execute("BEGIN IMMEDIATE");
                string version = db.Scalar("PRAGMA user_version");
                if ((version != "1" && version != "2" && version != "3") || db.Scalar("PRAGMA quick_check") != "ok" ||
                    db.Query("PRAGMA foreign_key_check").Any())
                    throw new InvalidDataException("Unsupported or damaged DistControl.db.");
                MigrateEvents(db,version);
                if (db.Scalar("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('heads','events','policy_versions','event_receipts')") != "4")
                    throw new InvalidDataException("Incomplete event or policy version schema.");
                generation = db.Scalar("SELECT generation FROM state");
                committed = Read(db);
                if (db.Scalar("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='timer_settings'") == "1")
                    savedTimer = db.Query("SELECT payload FROM timer_settings WHERE id=1").Single();
                if (committed.ContainsKey("SessionEvents"))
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
            rows.Add("SessionEvents", Serialize(initial.SessionEvents));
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
                { "Logs", History("Logs", value.Logs, firstLog) }, { "Updates", Serialize(value.Updates) },
                { "Audit", History("Audit", value.Audit, firstAudit) }, { "Commands", Serialize(value.Commands) },
                { "Hubs", new [] { json.Serialize(value.Hubs) } }
            };
        }

        // Logs and audit are append-only except when the oldest entries
        // are trimmed. Reuse unchanged prefixes on every heartbeat.
        private CentralLogRecord firstLog;
        private AuditRecord firstAudit;

        private void TrackHistory(ServerData data)
        {
            firstLog = data.Logs.FirstOrDefault();
            firstAudit = data.Audit.FirstOrDefault();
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

        public void Save(ServerData value, SessionEvent entry = null, int heartbeatIndex = -1)
        {
            var next = committed;
            if (heartbeatIndex >= 0)
            {
                // A heartbeat changes a single registration. Copy only the array
                // of references so a failed commit still restores the old row.
                next = new Dictionary<string,string[]>(committed);
                var clients = (string[])committed["Clients"].Clone();
                clients[heartbeatIndex] = json.Serialize(value.Clients[heartbeatIndex]);
                next["Clients"] = clients;
            }
            else if (value != null) next = Snapshot(value);
            string revision = Guid.NewGuid().ToString("N");
            var db = writer ?? new LocalDatabase(path);
            try
            {
                db.Execute("BEGIN IMMEDIATE");
                if (db.Scalar("SELECT generation FROM state") != generation)
                    throw new IOException("DistControl.db was changed by another writer. Restart the service.");
                if (entry != null) InsertEvent(db, entry);
                foreach (var pair in next)
                {
                    string[] previous = committed[pair.Key];
                    if (Object.ReferenceEquals(previous, pair.Value)) continue;
                    WriteRows(db, pair.Key, previous, pair.Value);
                    if (previous.Length != pair.Value.Length)
                        db.Execute("UPDATE collections SET size=? WHERE name=?", pair.Value.Length.ToString(), pair.Key);
                }
                string timer = value == null ? savedTimer : json.Serialize(value.Timers);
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
                if (value != null) TrackHistory(value);
            }
            catch
            {
                try { db.Execute("ROLLBACK"); } catch { CloseWriter(); }
                throw;
            }
            finally { if (db != writer) db.Dispose(); }
        }
    }
}
