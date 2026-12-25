using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using DistControl.Server;

internal static class ServerScenarios
{
    private const string Admin = @"LAB\admin";
    private static void Check(bool condition, string reason)
    {
        if (!condition) throw new Exception(reason);
    }

    private static void Reject<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new Exception("Expected " + typeof(T).Name);
    }

    private static EnrollResponse Register(ServerStore store, string machine, string user, string profileSid = "S-1-5-21-10-20-30-1001")
    {
        var request = new EnrollRequest {
            RequestToken = Guid.NewGuid().ToString("N"), MachineName = machine,
            InstallationId = Guid.NewGuid().ToString("D"),
            ProfileSid = profileSid,
            UserName = user, AppVersion = "0.8.23", AgentVersion = "0.8.23"
        };
        var pending = store.Enroll(request, "192.0.2.1");
        Check(!pending.Approved, "Enrollment bypassed approval");
        store.DecideEnrollment(pending.RequestId, true, Admin);
        var result = store.Enroll(request, "192.0.2.1");
        Check(result.Approved && result.ClientToken.Length > 0, "No registration");
        return result;
    }

    private static void AnonymousAccess(string root, string client)
    {
        var socket = new TcpListener(IPAddress.Loopback, 0);
        socket.Start();
        string prefix = "http://127.0.0.1:" + ((IPEndPoint)socket.LocalEndpoint).Port + "/";
        socket.Stop();
        string prior = new ServerStore(root).GetPolicyForAdmin(client).Revision;
        using (var host = new ServerHost(prefix, root))
        {
            host.Start();
            foreach (string route in new [] { "logs", "clients/" + client + "/policy" })
            {
                var request = (HttpWebRequest)WebRequest.Create(prefix + "api/v1/admin/" + route);
                request.Timeout = 5000;
                request.Proxy = null;
                if (route != "logs")
                {
                    request.Method = "PUT";
                    var payload = new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(
                        new PolicyUpdateRequest { PolicyJson = "{\"vpnProfiles\":[],\"userAssignments\":[]}" });
                    var bytes = System.Text.Encoding.UTF8.GetBytes(payload);
                    request.ContentLength = bytes.Length;
                    using (var output = request.GetRequestStream()) output.Write(bytes, 0, bytes.Length);
                }
                try
                {
                    using (request.GetResponse()) throw new Exception("T003: anonymous request allowed");
                }
                catch (WebException error)
                {
                    using (var response = error.Response as HttpWebResponse)
                        if (response == null || (response.StatusCode != HttpStatusCode.Unauthorized &&
                            response.StatusCode != HttpStatusCode.Forbidden)) throw;
                }
            }
        }
        Check(new ServerStore(root).GetPolicyForAdmin(client).Revision == prior, "T003: policy changed");
        Console.WriteLine("T003: anonymous admin read and write denied");
    }

    private static void Policies(ServerStore store, EnrollResponse a, EnrollResponse b)
    {
        string nonce = Guid.NewGuid().ToString("N");
        using (var mac = new System.Security.Cryptography.HMACSHA256(System.Text.Encoding.UTF8.GetBytes(ServerStore.Hash(a.ClientToken))))
        {
            string proof = Convert.ToBase64String(mac.ComputeHash(System.Text.Encoding.UTF8.GetBytes("DistControl/server/" + nonce)));
            Check(store.ServerProof(a.ClientId, nonce) == proof, "Invalid migration proof");
            Check(store.ServerProof(b.ClientId, nonce) != proof, "Proof accepted for peer");
            Check(store.ServerProof(a.ClientId, Guid.NewGuid().ToString("N")) != proof, "Reused proof");
        }
        Reject<UnauthorizedAccessException>(() => store.ServerProof("missing", nonce));
        var before = store.GetPolicy(a.ClientId, a.ClientToken);
        var peer = store.GetPolicy(b.ClientId, b.ClientToken);
        Check(before.ProfileSid != peer.ProfileSid && before.ProfileSid == "S-1-5-21-10-20-30-1001" && store.GetPolicyForAdmin(a.ClientId).ProfileSid == before.ProfileSid, "Policy SID missing");
        Reject<UnauthorizedAccessException>(() => store.GetPolicy(b.ClientId, a.ClientToken));
        Reject<UnauthorizedAccessException>(() => store.GetPolicy(a.ClientId, b.ClientToken));
        var change = new PolicyUpdateRequest {
            ExpectedRevision = before.Revision, Actor = Admin,
            PolicyJson = "{\"vpnProfiles\":[],\"userAssignments\":[{\"users\":[\"alpha\"],\"allowedDevices\":[{\"endpoint\":\"HUB.1\",\"vpnProfile\":\"office\"}]}]}"
        };
        var after = store.UpdatePolicy(a.ClientId, change);
        var rule = store.ListAssignments().Single();
        Check(rule.Principals == "alpha" && rule.Endpoint == "HUB.1" && rule.Vpn == "office" && rule.ClientId == a.ClientId, "Wrong catalog scope");
        Check(after.Revision != before.Revision && before.Revision.Length > 0, "Policy revision not advanced");
        change.PolicyJson = before.PolicyJson;
        Reject<InvalidOperationException>(() => store.UpdatePolicy(a.ClientId, change));
        Check(store.GetPolicyForAdmin(a.ClientId).PolicyJson == after.PolicyJson &&
              store.GetPolicyForAdmin(b.ClientId).PolicyJson == peer.PolicyJson, "Stale write or peer mutation");
        var audit = store.ListAudit(100).Single(x => x.Action == "POLICY_UPDATED");
        Check(audit.Actor == Admin && audit.Target == a.ClientId && audit.Details.Contains(after.Revision),
              "Audit target, actor or revision missing");
        Console.WriteLine("T015 T031 T040 T041 T042 T061: profile policy isolation, audit and stale write regression");
    }

    private static void Hubs(ServerStore store)
    {
        var request = new HubConfigurationUpdateRequest {
            ManualHubs = "10.14.0.70,10.14.0.71,10.14.0.72,10.14.0.73,10.14.0.74,10.14.0.74:6565"
        };
        var saved = store.UpdateHubConfiguration(request, Admin);
        Check(saved.ManualHubs.Split(',').SequenceEqual(Enumerable.Range(70, 5).Select(n => "10.14.0." + n + ":6565")),
              "T033: Lost address or duplicate");
        foreach (var invalid in new [] { "256.1.2.3", "192.0.2.1:0", "192.0.2.1:65536", "192.0.2.1:abc" })
        {
            request.ManualHubs = invalid;
            Reject<InvalidDataException>(() => store.UpdateHubConfiguration(request, Admin));
            Check(store.GetHubConfiguration().Revision == saved.Revision &&
                  store.GetHubConfiguration().ManualHubs == saved.ManualHubs, "T033: invalid write changed hubs");
        }
        request.ManualHubs = "192.0.2.1:1,192.0.2.1:65535";
        Check(store.UpdateHubConfiguration(request, Admin).ManualHubs == request.ManualHubs,
              "T034: distinct TCP ports collapsed");
        Console.WriteLine("T033 T034: hub validation and port boundaries");
    }

    private static void Logs(ServerStore store, EnrollResponse a, EnrollResponse b)
    {
        var upload = new LogUploadRequest();
        upload.Items.Add(new LogUploadItem { Id = "evt1", FileName = "audit-20261217.csv", Text = "start" });
        upload.Items.Add(upload.Items[0]);
        int[] added = new int[8];
        Parallel.For(0, added.Length, i => added[i] = store.AppendLogs(a.ClientId, a.ClientToken, upload));
        Check(added.Sum() == 1 && store.ListLogs(a.ClientId, 10).Single().Id == "evt1" &&
              store.ListLogs(b.ClientId, 10).Count == 0, "Duplicate delivery or cross-profile history");
        Console.WriteLine("T007 T027 T030: concurrent replay and log filtering");
    }

    private static void Commands(ServerStore store, EnrollResponse a, EnrollResponse b)
    {
        var command = store.QueueForceDisconnect(a.ClientId, Admin);
        Check(!store.GetPendingCommand(b.ClientId, b.ClientToken).Available, "Peer received command");
        Check(store.GetPendingCommand(a.ClientId, a.ClientToken).Id == command.Id, "Wrong command delivered");
        store.CompleteCommand(a.ClientId, a.ClientToken, command.Id,
            new ClientCommandResultRequest { Success = false, Message = "STOP failed" });
        store.CompleteCommand(a.ClientId, a.ClientToken, command.Id,
            new ClientCommandResultRequest { Success = true, Message = "late" });
        Check(store.ListClients().Single(x => x.Id == a.ClientId).CommandResult == "STOP failed" &&
              !store.GetPendingCommand(a.ClientId, a.ClientToken).Available &&
              store.ListAudit(100).Count(x => x.Action == "FORCE_DISCONNECT_FAILED") == 1,
              "Duplicate command acknowledgement overwrote failure");
        Console.WriteLine("T017 T021 T028: command delivery isolation and terminal failure");
    }

    private static void Packages(ServerStore store, EnrollResponse a, EnrollResponse b)
    {
        byte[] bytes = { 1, 2, 3 };
        Reject<InvalidOperationException>(() => store.PublishUpdate("0.9.0", bytes, new string('0',64), Admin));
        var assign = new UpdateAssignmentRequest { Version = "0.9.0", Actor = Admin };
        Reject<System.Collections.Generic.KeyNotFoundException>(() => store.AssignUpdate(a.ClientId, assign));
        store.PublishUpdate(assign.Version, bytes, ServerStore.HashBytes(bytes), Admin);
        store.AssignUpdate(a.ClientId, assign);
        store.AssignUpdate(b.ClientId, assign);
        assign.Version = "";
        store.AssignUpdate(b.ClientId, assign);
        Check(store.GetUpdate(a.ClientId, a.ClientToken).Available && !store.GetUpdate(b.ClientId, b.ClientToken).Available,
              "Cancellation not isolated");
        Console.WriteLine("T043 T044: publication hash and assignment cancellation");
    }

    private static void CheckEnrollmentIdentity(string root)
    {
        var store = new ServerStore(root);
        const string sid = "S-1-5-21-10-20-30-1020";
        var request = new EnrollRequest {
            MachineName = "PC", UserName = @"LAB\alice", ProfileSid = sid,
            InstallationId = Guid.NewGuid().ToString("D"), RequestToken = "first"
        };
        var pending = store.Enroll(request, "192.0.2.1");
        Check(store.ListPendingEnrollments().Single().ProfileSid == sid, "Missing profile SID for approval");
        store.DecideEnrollment(pending.RequestId, true, Admin);
        request.ProfileSid = "S-1-5-21-10-20-30-1021";
        Reject<InvalidDataException>(() => store.Enroll(request, "192.0.2.1"));
        request.ProfileSid = sid;
        request.UserName = @"LAB\different";
        var original = store.Enroll(request, "192.0.2.1");
        Check(original.Approved, "Bound request could not complete");
        store.Heartbeat(original.ClientId, original.ClientToken,
            new HeartbeatRequest { MachineName = "OtherPC", UserName = request.UserName }, "192.0.2.1");
        var client = new ServerStore(root).ListClients().Single();
        Check(client.MachineName == "PC" && client.UserName == @"LAB\alice" &&
              client.InstallationId == request.InstallationId && client.ProfileSid == sid,
              "Agent overwrote approved identity");
        request.RequestToken = "second";
        Reject<InvalidOperationException>(() => store.Enroll(request, "192.0.2.1"));
        request.InstallationId = Guid.NewGuid().ToString("D");
        request.UserName = client.UserName;
        var second = store.Enroll(request, "192.0.2.1");
        store.DecideEnrollment(second.RequestId, true, Admin);
        var other = store.Enroll(request, "192.0.2.1");
        Check(other.Approved && other.ClientId != original.ClientId, "Same display name reused the original registration");
        Reject<UnauthorizedAccessException>(() => store.GetPolicy(original.ClientId, other.ClientToken));
        Check(store.GetPolicy(original.ClientId, original.ClientToken) != null, "Original token was rotated");
        request.InstallationId = Guid.NewGuid().ToString("D");
        request.ProfileSid = "invalid";
        Reject<InvalidDataException>(() => store.Enroll(request, "192.0.2.1"));
        Console.WriteLine("A02: registration identity is bound to the approved installation and profile");
    }

    private static SessionEvent Session(string sid, string session, long sequence, string operation, int seconds)
    {
        return new SessionEvent {
            EventId = Guid.NewGuid().ToString("D"), SessionId = session, ProfileSid = sid,
            HubId = "test-hub", UsbPort = 42, Operation = operation, Sequence = sequence,
            EventUtc = new DateTimeOffset(2026, 1, 1, 0, 0, seconds, TimeSpan.Zero).ToString("o"),
            Nickname = "test-token", Model = "test-model", Vpn = "test-vpn", PublicIp = "unknown"
        };
    }

    private static void UseSchemaBeforeSessionEvents(string root)
    {
        // Exercise the v1 -> v2 migration with registrations already on disk.
        var type = typeof(ServerStore).Assembly.GetType("DistControl.Server.LocalDatabase", true);
        using (var db = (IDisposable)Activator.CreateInstance(type, Path.Combine(root, "DistControl.db")))
        {
            var execute = type.GetMethod("Execute");
            foreach (string statement in new[] { "BEGIN IMMEDIATE", "DELETE FROM collections WHERE name='SessionEvents'",
                                                  "PRAGMA user_version=1", "COMMIT" })
                execute.Invoke(db, new object[] { statement, new string[0] });
        }
    }

    private static void SendSessionEvent(string root, EnrollResponse client, SessionEvent entry)
    {
        var socket = new TcpListener(IPAddress.Loopback, 0);
        socket.Start();
        string prefix = "http://127.0.0.1:" + ((IPEndPoint)socket.LocalEndpoint).Port + "/";
        socket.Stop();
        using (var host = new ServerHost(prefix, root))
        {
            host.Start();
            var request = (HttpWebRequest)WebRequest.Create(prefix + "api/v1/client/session-events");
            request.Proxy = null;
            request.Timeout = 5000;
            request.Method = "POST";
            request.ContentType = "application/json";
            request.Headers["X-DistControl-Client"] = client.ClientId;
            request.Headers[HttpRequestHeader.Authorization] = "Bearer " + client.ClientToken;
            var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
            byte[] body = System.Text.Encoding.UTF8.GetBytes(serializer.Serialize(entry));
            request.ContentLength = body.Length;
            using (var output = request.GetRequestStream()) output.Write(body, 0, body.Length);
            using (var response = request.GetResponse())
            using (var reader = new StreamReader(response.GetResponseStream()))
            {
                var result = serializer.Deserialize<System.Collections.Generic.Dictionary<string, bool>>(reader.ReadToEnd());
                Check(result["accepted"], "HTTP session event did not reach SQLite");
            }
        }
    }

    private static void SessionJournal(string root)
    {
        var store = new ServerStore(root);
        var a = Register(store, "PC1", "alpha");
        var b = Register(store, "PC2", "beta");
        string sid = store.ListClients().Single(c => c.Id == a.ClientId).ProfileSid;
        string previous = Guid.NewGuid().ToString("D");
        string current = Guid.NewGuid().ToString("D");
        var start = Session(sid, previous, 1, "start", 1);
        UseSchemaBeforeSessionEvents(root);
        SendSessionEvent(root, a, start);
        store = new ServerStore(root);
        Check(!store.AppendSessionEvent(a.ClientId, a.ClientToken, start), "Replay persisted twice");
        var next = Session(sid, current, 1, "start", 5);
        next.ClientId = b.ClientId;
        store.AppendSessionEvent(a.ClientId, a.ClientToken, next);
        Reject<InvalidOperationException>(() => store.AppendSessionEvent(b.ClientId, b.ClientToken, next));
        var oldStop = Session(sid, previous, 2, "stop", 10);
        Check(store.AppendSessionEvent(a.ClientId, a.ClientToken, oldStop), "Delayed stop lost");
        store = new ServerStore(root);
        Check(!store.AppendSessionEvent(a.ClientId, a.ClientToken, oldStop), "Replay after restart persisted twice");
        var active = store.ListOpenSessions().Single();
        Check(active.SessionId == current && active.ClientId == a.ClientId &&
              active.ProfileSid == sid && active.ReceivedUtc.Length > 0 && active.EventUtc == next.EventUtc,
              "Delayed stop cleared the current session or event attribution changed");
        var deferred = Guid.NewGuid().ToString("D");
        store.AppendSessionEvent(a.ClientId, a.ClientToken, Session(sid, deferred, 2, "stop", 13));
        Check(store.ListOpenSessions().Single().SessionId == current, "Stop without start created a session");
        store.AppendSessionEvent(a.ClientId, a.ClientToken, Session(sid, deferred, 1, "start", 12));
        Check(store.ListOpenSessions().Count == 0, "Reordered stop revived an old session");
        Console.WriteLine("T007: persistent replay protection and reordered events");
    }

    private static void AgentTimerDelivery(string root)
    {
        var store = new ServerStore(root);
        var agent = Register(store, "PC1", "timer-user");
        const string sid = "S-1-5-21-10-20-30-1001";
        var input = new PolicyUpdateRequest { Actor = Admin,
            ExpectedRevision = store.GetPolicy(agent.ClientId, agent.ClientToken).Revision,
            PolicyJson = "{\"userAssignments\":[],\"vpnProfiles\":[],\"timerLimitMinutes\":7}" };
        var policy = store.UpdatePolicy(agent.ClientId, input);
        input.ExpectedRevision = policy.Revision;
        input.PolicyJson = input.PolicyJson.Replace(":7", ":481");
        Reject<InvalidDataException>(() => store.UpdatePolicy(agent.ClientId, input));
        Check(new ServerStore(root).GetPolicy(agent.ClientId, agent.ClientToken).Revision == policy.Revision,
            "Timer policy not retained or invalid policy overwrote the revision");

        var inherited = Register(store, "PC2", "timer-peer");
        var originalPolicy = store.GetPolicyForAdmin(inherited.ClientId);
        var common = store.GetTimers();
        Check(common.Minutes == 20, "Default timer");
        common.Minutes = 33;
        store.SetTimers(common, Admin);
        Reject<InvalidOperationException>(() => store.SetTimers(common, Admin));
        Reject<InvalidDataException>(() => store.SetTimers(new TimerSettings { Minutes = 481 }, Admin));
        store = new ServerStore(root);
        var effective = store.GetPolicy(inherited.ClientId, inherited.ClientToken);
        Check(effective.PolicyJson.Contains("\"timerLimitMinutes\":33") && effective.Revision == ServerStore.PolicyRevision(effective.PolicyJson), "Inherited timer delivery");
        Check(store.GetPolicyForAdmin(inherited.ClientId).PolicyJson == originalPolicy.PolicyJson, "Inheritance modified profile");
        Check(store.GetPolicy(agent.ClientId, agent.ClientToken).Revision == policy.Revision, "Global timer replaced override");
        var state = Path.Combine(root, "state");
        Directory.CreateDirectory(state);
        var queue = Path.Combine(state, "usage-sync-abcd.json");
        var config = Path.Combine(root, "agent.json");
        var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
        var start = Session(sid, Guid.NewGuid().ToString("D"), 1, "start", 10);
        var extend = Session(sid, start.SessionId, 2, "extend", 15);
        start.TimerLimitMinutes = extend.TimerLimitMinutes = 7;
        var invalid = Session(sid,start.SessionId,0,"invalid",1);
        var conflict = Session(sid,start.SessionId,1,"start",12);
        File.WriteAllText(queue, serializer.Serialize(new { serverEvents = new[] { invalid,start,conflict,extend } }));
        var socket = new TcpListener(IPAddress.Loopback, 0);
        socket.Start();
        string prefix = "http://127.0.0.1:" + ((IPEndPoint)socket.LocalEndpoint).Port + "/";
        socket.Stop();
        using (var host = new ServerHost(prefix, root))
        {
            host.Start();
            var type = typeof(DistControl.Agent.AgentConfig).Assembly.GetType("DistControl.Agent.AgentWorker", true);
            var worker = Activator.CreateInstance(type, config);
            const System.Reflection.BindingFlags flags = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic;
            type.GetField("config", flags).SetValue(worker, new DistControl.Agent.AgentConfig {
                ServerUrl = prefix, ClientId = agent.ClientId, ProfileSid = sid,
                NetworkStatePath = Path.Combine(state, "network-state.json")
            });
            type.GetField("token", flags).SetValue(worker, agent.ClientToken);
            var upload = type.GetMethod("UploadTimerEvents", flags);
            string ack = Path.Combine(root, "usage-sync-abcd.json.ack");
            var cfg = (DistControl.Agent.AgentConfig)type.GetField("config",flags).GetValue(worker);
            cfg.ServerUrl = prefix+"unavailable/";
            upload.Invoke(worker,null);
            Check(!File.Exists(ack) && !Directory.Exists(Path.Combine(root,"dead-letter")), "Transport error consumed queue");
            cfg.ServerUrl = prefix;
            File.WriteAllText(Path.Combine(root,"dead-letter"),"blocked directory");
            upload.Invoke(worker,null);
            Check(!File.Exists(ack), "Skipped event despite quarantine write failure");
            File.Delete(Path.Combine(root,"dead-letter"));
            upload.Invoke(worker, null);
            Check(File.Exists(ack) && File.ReadAllText(ack) == extend.EventId, "Agent did not acknowledge durable events");
            Check(Directory.GetFiles(Path.Combine(root,"dead-letter"),"*.json").Length==2,"400 and 409 must be quarantined");
            File.Delete(ack);
            upload.Invoke(worker, null);
            Check(File.ReadAllText(ack) == extend.EventId, "Agent did not acknowledge replay");
        }
        var reopened = new ServerStore(root);
        Check(reopened.SessionPage(0, 1).Single().Operation == "start" &&
            reopened.SessionPage(1, 1).Single().Operation == "extend" && reopened.SessionPage(2, 1).Count == 0,
            "History pagination omitted or duplicated events");
        Reject<InvalidDataException>(() => reopened.SessionPage(-1, 1));
        string database = Path.Combine(root, "DistControl.db");
        byte[] original = File.ReadAllBytes(database);
        var at = new DateTimeOffset(2026, 1, 1, 0, 0, 15, TimeSpan.Zero);
        for (int tick = 0; tick <= 421; tick++)
            Check(reopened.ListOpenSessionsAt(at.AddSeconds(tick)).Single().TimerRemainingSeconds == Math.Max(0, 420 - tick),
                "Unexpected timer countdown at second " + tick);
        Check(reopened.ListOpenSessionsAt(at.AddMilliseconds(419999)).Single().TimerRemainingSeconds == 1, "Rounded down early");
        Check(reopened.ListOpenSessionsAt(at.AddSeconds(420)).Single().Status=="expired","Missing expired status");
        Check(reopened.ListOpenSessionsAt(at.AddSeconds(720)).Single().Status=="unconfirmed","Orphan remained active");
        Check(original.SequenceEqual(File.ReadAllBytes(database)), "Countdown rewrote SQLite");
        byte[] package = new byte[] { 1, 2, 3 };
        var published = reopened.PublishUpdate("1.2.3", package, "", Admin);
        Check(reopened.BackupHours() == 24, "Fresh server must back up daily");
        reopened.SetBackupHours(4, Admin);
        reopened.BackupIfDue();
        reopened.BackupIfDue();
        Check(Directory.GetDirectories(Path.Combine(root, "backups"), "auto-*").Length == 1, "Duplicate scheduled snapshot");
        reopened.SetBackupHours(0, Admin);
        Check(new ServerStore(root).BackupHours()==0,"Explicitly disabled schedule was reset");
        var snapshot = reopened.CreateBackup(Admin);
        Check(File.ReadAllBytes(Path.Combine(snapshot, "packages", published.FileName)).SequenceEqual(package), "Missing backup package");
        var restored = new ServerStore(snapshot);
        Check(restored.GetTimers().Minutes == 33 && restored.GetPolicy(agent.ClientId, agent.ClientToken).Revision == policy.Revision &&
            restored.ListOpenSessionsAt(at).Single().TimerRemainingSeconds == 420, "Restored timer or registration changed");
        var active = reopened.ListOpenSessions().Single();
        Check(active.TimerLimitMinutes == 7 && active.TimerDeadlineUtc.StartsWith("2026-01-01T00:07:15."),
            "SQLite did not retain the deadline based on the original limit and extension.");
        var fresh = Session(sid, Guid.NewGuid().ToString("D"), 1, "start", 0);
        fresh.EventUtc = DateTimeOffset.UtcNow.ToString("o");
        reopened.AppendSessionEvent(agent.ClientId, agent.ClientToken, fresh);
        Check(reopened.ListOpenSessionsAt(DateTimeOffset.UtcNow.AddSeconds(91)).Single().Status=="offline","Missing heartbeat marked active");
        reopened.Heartbeat(agent.ClientId,agent.ClientToken,new HeartbeatRequest(),"127.0.0.1");
        Check(reopened.ListOpenSessions().Single().Status=="active","Live session marked stale");
        var change = new ClientCommandResponse { SessionId = fresh.SessionId, Type = "SET_TIMER", Minutes = 2, IntervalSequence = 1 };
        var queued = reopened.QueueTimer(agent.ClientId, change, Admin);
        var delivered = reopened.GetPendingCommand(agent.ClientId, agent.ClientToken);
        Check(delivered.Id == queued.Id && delivered.SessionId == fresh.SessionId, "Wrong session delivery");
        var applied = Session(sid, fresh.SessionId, 2, "extend", 1);
        applied.EventUtc = DateTimeOffset.UtcNow.ToString("o");
        applied.CommandId = queued.Id;
        applied.PeriodMs = 120000;
        reopened.AppendSessionEvent(agent.ClientId, agent.ClientToken, applied);
        Check(!reopened.GetPendingCommand(agent.ClientId, agent.ClientToken).Available, "Applied command redelivered");
        Check(reopened.ListOpenSessionsAt(DateTimeOffset.Parse(applied.EventUtc)).Single().TimerRemainingSeconds == 120,
            "Wrong adjusted period");
        Reject<InvalidOperationException>(() => reopened.QueueTimer(agent.ClientId, change, Admin));
        Console.WriteLine("SQLite timer policy, agent delivery, replay and deadline passed.");
    }

    private static void AgentPublishesUsageBeforeCommands(string root)
    {
        Directory.CreateDirectory(root);
        var state = Directory.CreateDirectory(Path.Combine(root, "state")).FullName;
        var logs = Directory.CreateDirectory(Path.Combine(root, "logs")).FullName;
        const string sid = "S-1-5-21-10-20-30-1001";
        var start = Session(sid, Guid.NewGuid().ToString("D"), 1, "start", 0);
        var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
        File.WriteAllText(Path.Combine(state, "usage-sync-fixture.json"),
            serializer.Serialize(new { serverEvents = new[] { start } }));
        File.WriteAllText(Path.Combine(logs, "audit-test.csv"), "2026-12-25 09:00:00,alice,x,USE,hub.1,Token A,model,OK,test");
        int port;
        var socket = new TcpListener(IPAddress.Loopback, 0);
        socket.Start();
        port = ((IPEndPoint)socket.LocalEndpoint).Port;
        socket.Stop();
        string prefix = "http://127.0.0.1:" + port + "/";
        using (var server = new HttpListener())
        {
            server.Prefixes.Add(prefix);
            server.Start();
            var routes = Task.Run(delegate
            {
                var requests = new System.Collections.Generic.List<string>();
                while (requests.Count < 4)
                {
                    var context = server.GetContext();
                    string path = context.Request.Url.AbsolutePath;
                    requests.Add(path);
                    using (var body = context.Request.InputStream) body.CopyTo(Stream.Null);
                    var data = System.Text.Encoding.UTF8.GetBytes(path.EndsWith("/session-events") ? "{\"accepted\":true}" : "{}");
                    bool failedCommand = path.EndsWith("/command");
                    context.Response.StatusCode = failedCommand ? 503 : 200;
                    context.Response.ContentLength64 = data.Length;
                    using (var response = context.Response.OutputStream) response.Write(data, 0, data.Length);
                    if (failedCommand) break;
                }
                return requests;
            });
            var type = typeof(DistControl.Agent.AgentConfig).Assembly.GetType("DistControl.Agent.AgentWorker", true);
            var agent = Activator.CreateInstance(type, Path.Combine(root, "agent.json"));
            const System.Reflection.BindingFlags fields = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic;
            type.GetField("config", fields).SetValue(agent, new DistControl.Agent.AgentConfig {
                ServerUrl = prefix, ClientId = "test", ProfileSid = sid, LogsDirectory = logs,
                NetworkStatePath = Path.Combine(state, "network-state.json"), DkClientDirectory = root, InstallDirectory = root
            });
            type.GetField("token", fields).SetValue(agent, "test-token");
            type.GetMethod("RunOnce").Invoke(agent, null);
            Check(routes.Wait(5000) && routes.Result.SequenceEqual(new[] { "/api/v1/client/heartbeat",
                "/api/v1/client/session-events", "/api/v1/client/logs", "/api/v1/client/command" }),
                "A command API failure must not suppress usage events or the audit journal.");
            Check(File.ReadAllText(Path.Combine(root, "usage-sync-fixture.json.ack")) == start.EventId,
                "The timer event must still be acknowledged after a command failure.");
        }
    }

    private static void PolicyVersions(string root)
    {
        var store = new ServerStore(root);
        var a = Register(store,"pc","alpha");
        var b = Register(store,"pc","beta","S-1-5-21-10-20-30-1002");
        var before = store.GetPolicyForAdmin(a.ClientId);
        var peer = store.GetPolicyForAdmin(b.ClientId);
        string text = "{\"userAssignments\":[{\"users\":[\"alpha\"],\"allowedDevices\":[{\"endpoint\":\"H.1\",\"vpnProfile\":\"v\"}]}],\"vpnProfiles\":[{\"id\":\"v\",\"name\":\"office\"}],\"timerLimitMinutes\":42}";
        var snapshot = new PolicyResponse { ProfileSid=before.ProfileSid, PolicyJson=text, Revision=ServerStore.PolicyRevision(text) };
        Reject<InvalidDataException>(()=>store.BackupPolicy(b.ClientId,b.ClientToken,snapshot));
        Reject<UnauthorizedAccessException>(()=>store.BackupPolicy(a.ClientId,b.ClientToken,snapshot));
        foreach (var bad in new[]{text.Replace("alpha","beta"),text.Replace("name","password")})
            Reject<InvalidDataException>(()=>store.BackupPolicy(a.ClientId,a.ClientToken,new PolicyResponse {
                ProfileSid=before.ProfileSid, PolicyJson=bad, Revision=ServerStore.PolicyRevision(bad) }));
        for (int n=0;n<52;n++)
        {
            snapshot.PolicyJson = text.Replace("H.1","H."+n);
            snapshot.Revision = ServerStore.PolicyRevision(snapshot.PolicyJson);
            store.BackupPolicy(a.ClientId,a.ClientToken,snapshot);
        }
        store.BackupPolicy(a.ClientId,a.ClientToken,snapshot);
        store = new ServerStore(root);
        var history = store.PolicyHistory(a.ClientId);
        Check(history.Count==50 && !store.PolicyHistory(b.ClientId).Any(),"History scope or cap");
        string version = history[0].Revision;
        Reject<System.Collections.Generic.KeyNotFoundException>(()=>store.PreviewVersion(b.ClientId,version));
        var preview = store.PreviewVersion(a.ClientId,version);
        Check(preview.PolicyJson.Contains("H.51") && preview.PolicyJson.Contains("office") &&
            !preview.PolicyJson.Contains("timerLimitMinutes") && store.GetPolicyForAdmin(a.ClientId).Revision==before.Revision,
            "Archive applied automatically or changed timer");
        var request = new PolicyUpdateRequest { RestoreVersion=version,ExpectedRevision=before.Revision,Actor=Admin };
        var restored = store.UpdatePolicy(a.ClientId,request);
        Reject<InvalidOperationException>(()=>store.UpdatePolicy(a.ClientId,request));
        Check(restored.PolicyJson.Contains("H.51") && store.GetPolicyForAdmin(b.ClientId).Revision==peer.Revision &&
            store.ListAudit(100).Any(x=>x.Action=="POLICY_RESTORED" && x.Actor==Admin),"Incorrect restore");
        var dbCopy = new ServerStore(store.CreateBackup(Admin));
        Check(dbCopy.PolicyHistory(a.ClientId).Count==50,"Versions missing from backup");
        Console.WriteLine("Access history: SID, credentials, retention, preview, restore, audit and backup passed.");
    }

    private static void MigrateV2(string root)
    {
        var store = new ServerStore(root);
        var a = Register(store,"pc","alpha");
        var start = Session(store.GetPolicyForAdmin(a.ClientId).ProfileSid,Guid.NewGuid().ToString("D"),1,"start",2);
        start.ClientId=a.ClientId;
        start.ReceivedUtc=DateTime.UtcNow.AddDays(-400).ToString("o");
        var json = new System.Web.Script.Serialization.JavaScriptSerializer();
        var type = typeof(ServerStore).Assembly.GetType("DistControl.Server.LocalDatabase", true);
        using (var db = (IDisposable)Activator.CreateInstance(type, Path.Combine(root,"DistControl.db")))
        {
            var exec = type.GetMethod("Execute");
            foreach (string statement in new[]{"BEGIN IMMEDIATE","DROP TABLE events","DROP TABLE event_receipts","DROP TABLE heads","DROP TABLE policy_versions",
                "INSERT INTO collections VALUES('SessionEvents',1)","PRAGMA user_version=2"})
                exec.Invoke(db,new object[]{statement,new string[0]});
            exec.Invoke(db,new object[]{"INSERT INTO records VALUES('SessionEvents',0,?)",new[]{json.Serialize(start)}});
            exec.Invoke(db,new object[]{"COMMIT",new string[0]});
        }
        store = new ServerStore(root);
        Check(store.SessionPage(0,10).Single().EventId==start.EventId &&
            !store.AppendSessionEvent(a.ClientId,a.ClientToken,start),"v2 migration lost replay key");
        store.CreateBackup(Admin);
        Check(store.ListOpenSessions().Single().SessionId==start.SessionId,"Rotation dropped open session");
        store.AppendSessionEvent(a.ClientId,a.ClientToken,Session(start.ProfileSid,start.SessionId,2,"stop",3));
        using (var db = (IDisposable)Activator.CreateInstance(type, Path.Combine(root,"DistControl.db")))
            type.GetMethod("Execute").Invoke(db,new object[]{"UPDATE events SET received=? WHERE op='stop'",new[]{start.ReceivedUtc}});
        var archive = new ServerStore(store.CreateBackup(Admin));
        Check(archive.SessionPage(0,10).Count==2,"Archive lost payloads");
        store = new ServerStore(root);
        Check(store.SessionPage(0,10).Count==0 && !store.ListOpenSessions().Any() && !store.AppendSessionEvent(a.ClientId,a.ClientToken,start),
            "Rotation resurrected closed session");
        Console.WriteLine("Schema v2 migration and replay after rotation passed.");
    }

    public static void Main()
    {
        var root = Path.Combine(Path.GetTempPath(), "dc-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            PolicyVersions(Path.Combine(root,"versions"));
            MigrateV2(Path.Combine(root,"legacy"));
            CheckEnrollmentIdentity(Path.Combine(root, "identity"));
            SessionJournal(Path.Combine(root, "sessions"));
            AgentTimerDelivery(Path.Combine(root, "timer-delivery"));
            AgentPublishesUsageBeforeCommands(Path.Combine(root, "timer-publication-order"));
            var store = new ServerStore(root);
            var a = Register(store, "PC1", "alpha");
            var b = Register(store, "PC1", "beta", "S-1-5-21-10-20-30-1002");
            Check(a.ClientId != b.ClientId, "Two profiles shared an identity");
            Policies(store, a, b);
            AnonymousAccess(root, a.ClientId);
            Hubs(store);
            Logs(store, a, b);
            Commands(store, a, b);
            Packages(store, a, b);
            var policy = store.GetPolicyForAdmin(a.ClientId);
            store.DeleteClient(b.ClientId, Admin);
            store = new ServerStore(root);
            Reject<UnauthorizedAccessException>(() => store.GetPolicy(b.ClientId, b.ClientToken));
            Check(store.ListClients().Single().Id == a.ClientId &&
                  store.GetPolicy(a.ClientId, a.ClientToken).Revision == policy.Revision &&
                  store.ListLogs(a.ClientId, 10).Single().Id == "evt1", "Peer lost state on restart");
            Console.WriteLine("T004 T050 T065: revocation persisted and peer unaffected");
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }
}
