using System;
using System.IO;
using DistControl;

internal static class ServerAddressTests
{
    static void Main()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, " http://a:8765/\r\ninvalid\nHTTP://A:8765\n\nhttps://b\nhttps://c");
            int errors = 0, calls = 0;
            Action<string> log = message => ++errors;
            var addresses = ServerAddresses.Parse(ServerAddresses.Read(path), log);
            if (addresses.Length != 3 || errors != 1) throw new Exception("parse");
            var result = ServerAddresses.FirstVerified(addresses, "http://a:8765", address => {
                ++calls;
                if (address == "http://a:8765") throw new IOException("offline");
            }, log);
            if (result != "https://b" || calls != 2 || errors != 2) throw new Exception("order");
            calls = 0;
            result = ServerAddresses.FirstVerified(addresses, "https://b", address => {
                ++calls;
                throw new InvalidDataException("proof");
            }, log);
            if (result != null || calls != 2) throw new Exception("downgrade or rejected proof");
            File.WriteAllText(path, "https://new-server");
            addresses = ServerAddresses.Parse(ServerAddresses.Read(path), log);
            if (addresses.Length != 1 || addresses[0] != "https://new-server") throw new Exception("reload");
            Console.WriteLine("DFS list tests passed");
        }
        finally { File.Delete(path); }
    }
}
