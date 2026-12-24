using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace DistControl
{
    internal static class ServerAddresses
    {
        internal const string DefaultFile = @"\\dfs\fs\IT\soft\DistKontrol\ServerConfig\server-url.txt";

        internal static string ResolvePath(string path)
        {
            if (String.IsNullOrWhiteSpace(path)) return DefaultFile;
            path = path.Trim();
            string[] parts = path.StartsWith(@"\\", StringComparison.Ordinal) ? path.Substring(2).Split('\\') : new string[0];
            bool drivePath = path.Length > 3 && Char.IsLetter(path[0]) && path[1] == ':' && path[2] == '\\';
            bool uncPath = parts.Length >= 3 && Array.TrueForAll(parts, part => part.Length != 0 && part != "." && part != "..");
            if ((!drivePath && !uncPath) || path.IndexOfAny(new[] { '/', '*', '?', '"', '<', '>', '|', '\r', '\n' }) >= 0 ||
                path.IndexOf(':', drivePath ? 2 : 0) >= 0 || path.EndsWith("\\", StringComparison.Ordinal))
                throw new InvalidDataException("Укажите полный путь к файлу. Для общей настройки используйте UNC-путь.");
            return path;
        }

        internal static string Read(string path)
        {
            try
            {
                if (new FileInfo(path).Length > 2048)
                    throw new InvalidDataException("Файл адресов DFS больше 2048 байт.");
                return File.ReadAllText(path, new UTF8Encoding(false, true));
            }
            catch (FileNotFoundException) { return null; }
        }

        internal static string[] Parse(string text, Action<string> invalid)
        {
            var result = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int line = 0;
            foreach (string raw in text.Split('\n'))
            {
                ++line;
                string value = raw.Trim();
                if (value.Length == 0) continue;
                Uri uri;
                if (!Uri.TryCreate(value, UriKind.Absolute, out uri) ||
                    (uri.Scheme != "http" && uri.Scheme != "https") || uri.IsLoopback ||
                    uri.UserInfo.Length != 0 || uri.AbsolutePath != "/" ||
                    uri.Query.Length != 0 || uri.Fragment.Length != 0)
                {
                    invalid("Некорректный адрес DFS в строке " + line);
                    continue;
                }
                string address = uri.GetLeftPart(UriPartial.Authority);
                if (seen.Add(address)) result.Add(address);
            }
            if (result.Count == 0 || result.Count > 8)
                throw new InvalidDataException("Укажите от 1 до 8 адресов сервера.");
            return result.ToArray();
        }

        internal static string FirstVerified(string[] addresses, string current,
            Action<string> verify, Action<string> report)
        {
            foreach (string address in addresses)
            {
                if (current.StartsWith("https:", StringComparison.OrdinalIgnoreCase) &&
                    address.StartsWith("http:", StringComparison.OrdinalIgnoreCase))
                {
                    report("Переход с HTTPS на HTTP запрещён.");
                    continue;
                }
                try { verify(address); return address; }
                catch (Exception error) { report(address + " — " + error.GetBaseException().Message); }
            }
            return null;
        }
    }
}
