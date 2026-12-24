using System;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace DistControl.Shared
{
    internal static class RemoteVpn
    {
        internal const int MaxRequestSize = 8192;
        internal const int NoActiveProfile = 1312;
        internal const int ConfirmationTimeout = 1460;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        internal static string PipeName(string sid)
        {
            var owner = new SecurityIdentifier(sid);
            if (!owner.IsAccountSid()) throw new ArgumentException("A user SID is required.");
            return "DistControl.UserVpn." + owner.Value;
        }

        internal static int Send(string computer, string sid, Stream input)
        {
            if (String.IsNullOrWhiteSpace(computer) || computer.Length > 253 ||
                computer.Split('.').Any(part => part.Length == 0 || part.Length > 63 ||
                    part.Any(c => !Char.IsLetterOrDigit(c) && c != '-')))
                return 87;

            byte[] payload = new byte[MaxRequestSize];
            bool sent = false;
            try
            {
                int length = 0;
                int read;
                while (length < payload.Length && (read = input.Read(payload, length, payload.Length - length)) != 0)
                    length += read;
                if (length == 0 || length == payload.Length) return 87;

                using (var pipe = new NamedPipeClientStream(computer, PipeName(sid),
                    PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, PipeOptions.Asynchronous,
                    TokenImpersonationLevel.Identification, HandleInheritability.None))
                {
                    pipe.Connect(5000);
                    using (var deadline = new Timer(delegate { pipe.Dispose(); }, null, 16000, Timeout.Infinite))
                    using (var channel = new NegotiateStream(pipe))
                    {
                        channel.AuthenticateAsClient(CredentialCache.DefaultNetworkCredentials,
                            "HOST/" + computer, ProtectionLevel.EncryptAndSign, TokenImpersonationLevel.Identification);
                        if (!channel.IsMutuallyAuthenticated || !channel.IsEncrypted || !channel.IsSigned) return 5;
                        var writer = new BinaryWriter(channel);
                        sent = true;
                        writer.Write(length);
                        writer.Write(payload, 0, length);
                        writer.Flush();
                        return new BinaryReader(channel).ReadInt32();
                    }
                }
            }
            catch (UnauthorizedAccessException) { return 5; }
            catch (System.Security.Authentication.AuthenticationException) { return 5; }
            catch (IOException) { return sent ? ConfirmationTimeout : 1722; }
            catch (ObjectDisposedException) { return sent ? ConfirmationTimeout : 1722; }
            catch (TimeoutException) { return sent ? ConfirmationTimeout : 1722; }
            catch (ArgumentException) { return 87; }
            finally { Array.Clear(payload, 0, payload.Length); }
        }

        internal static string[] ReadRequest(Stream channel)
        {
            var reader = new BinaryReader(channel);
            int length = reader.ReadInt32();
            if (length <= 0 || length >= MaxRequestSize) throw new InvalidDataException("Invalid VPN request size.");
            byte[] payload = reader.ReadBytes(length);
            try
            {
                if (payload.Length != length) throw new EndOfStreamException();
                string[] fields = Utf8.GetString(payload).Split('\0');
                if (fields.Length != 4 || fields[0].Length == 0 || fields[0].Length > 256 ||
                    fields[1].Length > 256 || fields[2].Length > 256 || fields[3].Length > 256 ||
                    (fields[1].Length == 0 && fields[2].Length == 0) ||
                    ((fields[2].Length == 0) != (fields[3].Length == 0)))
                    throw new InvalidDataException("Invalid VPN request fields.");
                return fields;
            }
            finally { Array.Clear(payload, 0, payload.Length); }
        }
    }
}
