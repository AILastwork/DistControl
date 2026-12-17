using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using DistControl.Server;

// T051: exercise the production writer. Network, VPN latency and UI are separate measurements.
internal static class StoreLoad
{
    public static void Main(string[] args)
    {
        string root = Path.Combine(Path.GetTempPath(), "dc-load-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var data = new ServerData();
            var json = new JavaScriptSerializer();
            var networks = Enumerable.Range(0, 150).Select(i => new { name = "vpn" + i }).ToArray();
            var devices = Enumerable.Range(0, 160).Select(i => new { endpoint = "hub" + (i % 5) + "." + (i / 5) }).ToArray();
            var policy = json.Serialize(new { vpnProfiles = networks, userAssignments = new[] { new { allowedDevices = devices } } });
            for (int i = 0; i < 200; ++i)
                data.Clients.Add(new ClientRecord {
                    Id = "pc" + i, MachineName = "pc" + i, UserName = "user" + i,
                    TokenHash = ServerStore.Hash("fixture" + i), PolicyJson = policy,
                    PolicyRevision = ServerStore.PolicyRevision(policy)
                });
            json.MaxJsonLength = Int32.MaxValue;
            File.WriteAllText(Path.Combine(root, "server-data.json"), json.Serialize(data));
            var host = new LoadLoopback(root);
            var times = new List<double>();
            var expected = new HashSet<string>();
            bool full = args.Contains("--hour");
            var clock = Stopwatch.StartNew();
            int round = 0;
            using (host)
            {
                do
                {
                    var start = clock.ElapsedMilliseconds;
                    var samples = new double[200];
                    Parallel.For(0, 200, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i => {
                        var timer = Stopwatch.StartNew();
                        if (!host.Post<bool>("heartbeat", i, new HeartbeatRequest {
                            MachineName = "pc" + i, UserName = "user" + i, AppVersion = "0.8.23",
                            AppliedPolicyRevision = data.Clients[i].PolicyRevision
                        })) throw new Exception("Heartbeat not accepted");
                        samples[i] = timer.Elapsed.TotalMilliseconds;
                    });
                    times.AddRange(samples);
                    var batch = new LogUploadRequest();
                    for (int i = 0; i < 10; i++)
                    {
                        string id = round + "-" + i;
                        expected.Add(id);
                        batch.Items.Add(new LogUploadItem { Id = id, FileName = "audit-load.csv", Text = "event" });
                    }
                    if (host.Post<int>("logs", 0, batch) != 10) throw new Exception("Lost batch");
                    if (round++ == 0) host.Interrupt();
                    if (host.Post<int>("logs", 0, batch) != 0) throw new Exception("Replay duplicated");
                    if (full) Thread.Sleep((int)Math.Max(0, 15000 - (clock.ElapsedMilliseconds - start)));
                } while (round < 2 || (full && clock.Elapsed.TotalHours < 1));
            }
            var store = new ServerStore(root);
            var summary = store.ListClients();
            if (summary.Count != 200 || summary.Any(c => c.PolicyRevision != c.AppliedPolicyRevision))
                throw new Exception("Missing heartbeat");
            var logs = new ServerStore(root).ListLogs("pc0", 5000);
            if (logs.Count != expected.Count || !expected.SetEquals(logs.Select(x => x.Id)))
                throw new Exception("Acknowledged events changed after restart");
            times.Sort();
            double p95 = times[(int)Math.Ceiling(times.Count * .95) - 1];
            Console.WriteLine("T051 loopback: {0} heartbeats, {1} events, p95={2:F1} ms", times.Count, logs.Count, p95);
            if (full)
            {
                var observation = new {
                    @case = "T051/hour", build = Environment.GetEnvironmentVariable("DC_TEST_BUILD"),
                    actual = new { agents = summary.Count, devices = devices.Length, networks = networks.Length,
                        seconds = (int)clock.Elapsed.TotalSeconds, reconnect = round >= 2,
                        lost = expected.Count - logs.Count, errors = 0, heartbeatMs = times }
                };
                File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "hour.jsonl"), json.Serialize(observation));
            }
            if (full && p95 > 1000) throw new Exception("Loopback p95 over one second");
        }
        finally { Directory.Delete(root, true); }
    }
}
