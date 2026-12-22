using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using DistControl.Agent;

// T005: a local TLS server presents a certificate outside the trust store.
// No real enrollment, credential, DNS dependency or certificate installation.
internal static class AgentTransport
{
    private const BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic;

    private static void Probe(X509Certificate2 certificate)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            string endpoint = "https://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port;
            var server = Task.Run(() => {
                using (TcpClient socket = listener.AcceptTcpClient())
                using (var tls = new SslStream(socket.GetStream()))
                {
                    tls.ReadTimeout = 10000;
                    try
                    {
                        tls.AuthenticateAsServer(certificate, false, SslProtocols.Tls12, false);
                        return tls.ReadByte();
                    }
                    catch (AuthenticationException) { return -1; }
                    catch (IOException) { return -1; }
                }
            });
            Type type = typeof(AgentConfig).Assembly.GetType("DistControl.Agent.AgentWorker", true);
            var worker = Activator.CreateInstance(type, new object[] { "unused-test-path.json" });
            type.GetField("config", Private).SetValue(worker, new AgentConfig { ServerUrl = endpoint });
            var send = type.GetMethod("SendJson", Private).MakeGenericMethod(typeof(object));
            try
            {
                send.Invoke(worker, new object[] { "POST", "/api/v1/enroll", new { MachineName = "TEST" }, false });
                throw new InvalidOperationException("T005: untrusted server accepted");
            }
            catch (TargetInvocationException ex)
            {
                var web = ex.InnerException as WebException;
                if (web == null || web.Status != WebExceptionStatus.TrustFailure) throw;
            }
            if (!server.Wait(15000) || server.Result != -1)
                throw new InvalidOperationException("T005: TLS peer received application data or timed out");
        }
        finally { listener.Stop(); }
    }

    public static int Main()
    {
        var previousProtocols = ServicePointManager.SecurityProtocol;
        var previousProxy = WebRequest.DefaultWebProxy;
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        WebRequest.DefaultWebProxy = null;
        try { Run(); return 0; }
        catch (Exception error) { Console.WriteLine(error.GetBaseException().ToString()); return 1; }
        finally
        {
            WebRequest.DefaultWebProxy = previousProxy;
            ServicePointManager.SecurityProtocol = previousProtocols;
        }
    }

    private static void Run()
    {
        using (var key = new RSACng(2048))
        {
            var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names = new SubjectAlternativeNameBuilder();
            names.AddIpAddress(IPAddress.Loopback);
            request.CertificateExtensions.Add(names.Build());
            var now = DateTimeOffset.UtcNow;
            using (var transient = request.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1)))
            using (var cert = new X509Certificate2(transient.Export(X509ContentType.Pfx))) Probe(cert);
            Console.WriteLine("T005: agent rejected untrusted local TLS server before sending HTTP data");
        }
    }
}
