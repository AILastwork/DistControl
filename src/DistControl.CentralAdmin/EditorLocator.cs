using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32;

namespace DistControl.CentralAdmin
{
    internal static class EditorLocator
    {
        internal static string FindInstalledEditor()
        {
            return Resolve(CandidatePaths(AppDomain.CurrentDomain.BaseDirectory,
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                InstalledClientDirectories()), File.Exists);
        }

        internal static string[] CandidatePaths(string consoleDirectory, string programFiles,
            string localAppData, IEnumerable<string> installedClientDirectories)
        {
            List<string> directories = new List<string> { consoleDirectory };
            if (!String.IsNullOrWhiteSpace(programFiles)) directories.Add(Path.Combine(programFiles, "DistControl Server"));
            directories.AddRange(installedClientDirectories);
            if (!String.IsNullOrWhiteSpace(localAppData)) directories.Add(Path.Combine(localAppData, "Programs", "DistControl"));
            if (!String.IsNullOrWhiteSpace(programFiles))
            {
                directories.Add(Path.Combine(programFiles, "DistControl"));
                directories.Add(Path.Combine(programFiles, "DiskControl"));
            }
            List<string> paths = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string directory in directories)
            {
                if (String.IsNullOrWhiteSpace(directory)) continue;
                try
                {
                    string expanded = Environment.ExpandEnvironmentVariables(directory);
                    if (!Path.IsPathRooted(expanded)) continue;
                    string path = Path.GetFullPath(Path.Combine(expanded, "DistControl.Admin.exe"));
                    if (seen.Add(path)) paths.Add(path);
                }
                catch (ArgumentException) { }
                catch (NotSupportedException) { }
                catch (PathTooLongException) { }
            }
            return paths.ToArray();
        }

        internal static string Resolve(IEnumerable<string> candidatePaths, Func<string, bool> exists)
        {
            List<string> searched = new List<string>();
            foreach (string path in candidatePaths)
            {
                searched.Add(path);
                if (exists(path)) return path;
            }
            throw new FileNotFoundException("Не найден редактор DistControl.Admin.exe. Проверены полные пути:\r\n\r\n" +
                String.Join("\r\n", searched.ToArray()) +
                "\r\n\r\nРаспакуйте ZIP «консоль администратора» целиком: оба EXE должны лежать в одной папке.");
        }

        private static IEnumerable<string> InstalledClientDirectories()
        {
            List<string> directories = new List<string>();
            foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                ReadClientDirectories(directories, view);
                ReadDirectory(directories, RegistryHive.LocalMachine, view, @"SOFTWARE\DistControl\ClientInstall", "InstallDir");
                foreach (RegistryHive hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
                    foreach (string name in new[] { "DistControl", "DiskControl" })
                        ReadDirectory(directories, hive, view,
                            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + name, "InstallLocation");
            }
            return directories;
        }

        private static void ReadClientDirectories(List<string> directories, RegistryView view)
        {
            try
            {
                using (RegistryKey root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                using (RegistryKey clients = root.OpenSubKey(@"SOFTWARE\DistControl\Clients"))
                {
                    if (clients == null) return;
                    foreach (string sid in clients.GetSubKeyNames())
                        using (RegistryKey key = clients.OpenSubKey(sid))
                        {
                            string directory = key == null ? null : key.GetValue("InstallDir") as string;
                            if (!String.IsNullOrWhiteSpace(directory)) directories.Add(directory);
                        }
                }
            }
            catch (System.Security.SecurityException) { }
            catch (UnauthorizedAccessException) { }
            catch (IOException) { }
        }

        private static void ReadDirectory(List<string> directories, RegistryHive hive, RegistryView view,
            string path, string value)
        {
            try
            {
                using (RegistryKey root = RegistryKey.OpenBaseKey(hive, view))
                using (RegistryKey key = root.OpenSubKey(path))
                {
                    string directory = key == null ? null : key.GetValue(value) as string;
                    if (!String.IsNullOrWhiteSpace(directory)) directories.Add(directory);
                }
            }
            catch (System.Security.SecurityException) { }
            catch (UnauthorizedAccessException) { }
            catch (IOException) { }
        }
    }
}
