using System;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using DistControl.Shared;

namespace DistControl.Agent
{
    internal sealed class VpnCredentialsListener : IDisposable
    {
        private readonly object sync = new object();
        private readonly string ownerSid;
        private readonly string pipeName;
        private readonly Thread thread;
        private NamedPipeServerStream current;
        private volatile bool stopped;

        internal VpnCredentialsListener(string ownerSid)
        {
            this.ownerSid = ownerSid;
            pipeName = RemoteVpn.PipeName(ownerSid);
            thread = new Thread(Listen) { IsBackground = true, Name = "DistControl Windows VPN credentials" };
            thread.Start();
        }

        public void Dispose()
        {
            lock (sync)
            {
                stopped = true;
                if (current != null) current.Dispose();
            }
            thread.Join(3000);
        }

        private void Listen()
        {
            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var security = new PipeSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new PipeAccessRule(administrators, PipeAccessRights.ReadWrite, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
            while (!stopped)
            {
                try
                {
                    using (var pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, security))
                    {
                        lock (sync)
                        {
                            if (stopped) return;
                            current = pipe;
                        }
                        pipe.WaitForConnection();
                        using (var channel = new NegotiateStream(pipe))
                        {
                            channel.AuthenticateAsServer(CredentialCache.DefaultNetworkCredentials,
                                ProtectionLevel.EncryptAndSign, TokenImpersonationLevel.Identification);
                            var caller = channel.RemoteIdentity as WindowsIdentity;
                            using (caller)
                            {
                                if (!channel.IsMutuallyAuthenticated || !channel.IsEncrypted || !channel.IsSigned ||
                                    caller == null || !new WindowsPrincipal(caller).IsInRole(administrators))
                                    continue;
                                string[] fields = RemoteVpn.ReadRequest(channel);
                                int result;
                                try { result = SaveForActiveOwner(fields); }
                                catch { result = 31; }
                                finally { Array.Clear(fields, 0, fields.Length); }
                                var writer = new BinaryWriter(channel);
                                writer.Write(result);
                                writer.Flush();
                            }
                        }
                    }
                }
                catch (Exception)
                {
                    if (!stopped) Thread.Sleep(500);
                }
                finally { lock (sync) { current = null; } }
            }
        }

        private int SaveForActiveOwner(string[] fields)
        {
            IntPtr sessions;
            int count;
            if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out sessions, out count)) return Marshal.GetLastWin32Error();
            try
            {
                int stride = Marshal.SizeOf(typeof(Session));
                for (int i = 0; i < count; i++)
                {
                    var session = (Session)Marshal.PtrToStructure(IntPtr.Add(sessions, i * stride), typeof(Session));
                    if (session.State != 0 || session.Id == 0) continue;
                    IntPtr token;
                    if (!WTSQueryUserToken(session.Id, out token)) continue;
                    try
                    {
                        using (var identity = new WindowsIdentity(token))
                        {
                            if (identity.User == null || identity.User.Value != ownerSid) continue;
                            Guid roaming = new Guid("3EB685DB-65F9-4CF6-A03A-E3EF65729F3D");
                            IntPtr directory;
                            int error = SHGetKnownFolderPath(ref roaming, 0, token, out directory);
                            if (error != 0) return error;
                            string book;
                            try
                            {
                                book = Path.Combine(Marshal.PtrToStringUni(directory),
                                    @"Microsoft\Network\Connections\Pbk\rasphone.pbk");
                            }
                            finally { Marshal.FreeCoTaskMem(directory); }
                            using (identity.Impersonate())
                                return SaveCredentials(book, fields);
                        }
                    }
                    finally { CloseHandle(token); }
                }
            }
            finally { WTSFreeMemory(sessions); }
            return RemoteVpn.NoActiveProfile;
        }

        private static int SaveCredentials(string book, string[] fields)
        {
            const int preSharedMask = 16;
            var credentials = new RasCredentials { Size = Marshal.SizeOf(typeof(RasCredentials)) };
            if (fields[1].Length != 0)
            {
                credentials.Mask = preSharedMask;
                credentials.Password = fields[1];
                int error = RasSetCredentials(book, fields[0], ref credentials, false);
                if (error != 0) return error;
            }
            if (fields[2].Length == 0) return 0;

            credentials.Mask = 3;
            credentials.User = fields[2];
            credentials.Password = fields[3];
            int result = RasSetCredentials(book, fields[0], ref credentials, false);
            if (result != 0 && fields[1].Length != 0)
            {
                credentials.Mask = preSharedMask;
                credentials.Password = "";
                credentials.User = "";
                RasSetCredentials(book, fields[0], ref credentials, true);
            }
            return result;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Session
        {
            internal int Id;
            internal IntPtr Station;
            internal int State;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct RasCredentials
        {
            internal int Size;
            internal int Mask;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] internal string User;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] internal string Password;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 16)] internal string Domain;
        }

        [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW", SetLastError = true)]
        private static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr sessions, out int count);
        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr result);
        [DllImport("wtsapi32.dll")]
        private static extern bool WTSQueryUserToken(int session, out IntPtr token);
        [DllImport("shell32.dll")]
        private static extern int SHGetKnownFolderPath(ref Guid id, uint flags, IntPtr token, out IntPtr path);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("rasapi32.dll", EntryPoint = "RasSetCredentialsW", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RasSetCredentials(string book, string entry, ref RasCredentials credentials, bool clear);
    }
}
