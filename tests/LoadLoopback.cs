using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using DistControl.Server;

// Loopback only. A single host owns the data directory at any point.
internal sealed class LoadLoopback : IDisposable
{
    private readonly string root;
    private readonly string prefix;
    private ServerHost host;

    public LoadLoopback(string root)
    {
        this.root = root;
        var socket = new TcpListener(IPAddress.Loopback, 0);
        socket.Start();
        prefix = "http://127.0.0.1:" + ((IPEndPoint)socket.LocalEndpoint).Port + "/";
        socket.Stop();
        ServicePointManager.FindServicePoint(new Uri(prefix), null).ConnectionLimit = 16;
        ThreadPool.SetMinThreads(32, 32);
        Start();
    }

    private void Start()
    {
        host = new ServerHost(prefix, root);
        host.Start();
    }

    public string Snapshot()
    {
        var field = typeof(ServerHost).GetField("store", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
        return ((ServerStore)field.GetValue(host)).CreateBackup("load-test");
    }

    public void Interrupt()
    {
        host.Dispose();
        try
        {
            Post<bool>("heartbeat", 0, new HeartbeatRequest());
            throw new Exception("Expected disconnected endpoint");
        }
        catch (WebException error)
        {
            if (error.Response != null) error.Response.Dispose();
        }
        Start();
    }

    public T Post<T>(string route, int client, object body)
    {
        var json = new JavaScriptSerializer();
        var request = (HttpWebRequest)WebRequest.Create(prefix + "api/v1/client/" + route);
        request.Proxy = null;
        request.Timeout = 60000;
        request.Method = "POST";
        request.ContentType = "application/json";
        request.Headers["X-DistControl-Client"] = "pc" + client;
        request.Headers[HttpRequestHeader.Authorization] = "Bearer fixture" + client;
        byte[] payload = Encoding.UTF8.GetBytes(json.Serialize(body));
        request.ContentLength = payload.Length;
        using (var output = request.GetRequestStream()) output.Write(payload, 0, payload.Length);
        using (var response = request.GetResponse())
        using (var reader = new StreamReader(response.GetResponseStream()))
            return json.Deserialize<System.Collections.Generic.Dictionary<string,T>>(reader.ReadToEnd())["accepted"];
    }

    public void Dispose() { host.Dispose(); }
}
