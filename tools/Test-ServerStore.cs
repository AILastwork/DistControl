using System;
using System.IO;
using System.Linq;
using DistControl.Server;

internal static class TestServerStore
{
    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static int Main()
    {
        string root = Path.Combine(Path.GetTempPath(), "DistControl-store-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            ServerStore store = new ServerStore(root);
            EnrollRequest request = new EnrollRequest
            {
                RequestToken = "request-a",
                InstallationId = Guid.NewGuid().ToString("D"),
                ProfileSid = "S-1-5-21-10-20-30-1001",
                MachineName = "TEST-PC",
                UserName = @"OSNOVA\test.user",
                AppVersion = "0.8.18",
                AgentVersion = "0.8.18"
            };

            store.Enroll(request, "10.0.0.10");
            Require(store.ListPendingEnrollments().Count == 1, "Enrollment was not created.");
            Require(store.ClearPendingEnrollments(@"OSNOVA\admin") == 1, "Enrollment was not cleared.");
            Require(store.ListPendingEnrollments().Count == 0, "Enrollment list is not empty.");

            EnrollResponse pending = store.Enroll(request, "10.0.0.10");
            store.DecideEnrollment(pending.RequestId, true, @"OSNOVA\admin");
            EnrollResponse approved = store.Enroll(request, "10.0.0.10");
            Require(approved.Approved, "Client was not approved.");
            Require(store.ListClients().Count == 1, "Client was not registered.");

            LogUploadRequest upload = new LogUploadRequest();
            upload.Items.Add(new LogUploadItem
            {
                Id = "log-1",
                FileName = "audit-20261118.csv",
                Text = "connected"
            });
            Require(store.AppendLogs(approved.ClientId, approved.ClientToken, upload) == 1,
                "Audit log was not added.");

            store.DeleteClient(approved.ClientId, @"OSNOVA\admin");
            Require(store.ListClients().Count == 0, "Client was not deleted.");
            Require(store.ListLogs(approved.ClientId, 100).Count == 1, "Client logs were not preserved.");

            string[] auditActions = store.ListAudit(100).Select(item => item.Action).ToArray();
            Require(auditActions.Contains("ENROLLMENTS_CLEARED"), "Enrollment cleanup audit is missing.");
            Require(auditActions.Contains("CLIENT_DELETED"), "Client deletion audit is missing.");

            Console.WriteLine("ServerStore tests passed.");
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error);
            return 1;
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }
}
