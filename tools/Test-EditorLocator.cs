using System;
using System.IO;
using DistControl.CentralAdmin;

internal static class EditorLocatorTests
{
    private static void Require(bool value, string message)
    {
        if (!value) throw new Exception(message);
    }

    private static int Main()
    {
        string root = Path.Combine(Path.GetTempPath(), "DistControl-editor-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            string console = Path.Combine(root, "portable console");
            string programFiles = Path.Combine(root, "Program Files");
            string registeredClient = Path.Combine(root, "custom installed client");
            string appData = Path.Combine(root, "Local AppData");
            string[] candidates = EditorLocator.CandidatePaths(console, programFiles, appData,
                new[] { registeredClient, registeredClient.ToUpperInvariant(), "relative-invalid-path", "" });
            Require(candidates.Length == 6, "Candidates must be unique and ignore relative/empty registry paths.");
            Require(candidates[0] == Path.Combine(console, "DistControl.Admin.exe"), "Portable editor must have priority.");
            Require(candidates[1] == Path.Combine(programFiles, "DistControl Server", "DistControl.Admin.exe"),
                "Server install directory must be checked.");
            Require(candidates[2] == Path.Combine(registeredClient, "DistControl.Admin.exe"),
                "Custom registered client install must be checked.");
            Require(candidates[3] == Path.Combine(appData, "Programs", "DistControl", "DistControl.Admin.exe"),
                "Per-user client install must be checked.");

            // Discover each fallback using real files, without executing a fake editor.
            for (int index = candidates.Length - 1; index >= 0; --index)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(candidates[index]));
                File.WriteAllText(candidates[index], "fixture");
                Require(EditorLocator.Resolve(candidates, File.Exists) == candidates[index],
                    "First existing editor must be selected in documented order.");
            }
            foreach (string path in candidates) File.Delete(path);
            bool missingReported = false;
            try { EditorLocator.Resolve(candidates, File.Exists); }
            catch (FileNotFoundException error)
            {
                missingReported = true;
                foreach (string path in candidates) Require(error.Message.Contains(path), "Error must list every full searched path.");
                Require(error.Message.Contains("DistControl.Admin.exe"), "Error must identify the missing editor.");
            }
            Require(missingReported, "Missing editor must produce a useful error.");
            Console.WriteLine("Editor discovery tests passed: portable, server, custom client, per-user, legacy, diagnostics.");
            return 0;
        }
        finally { Directory.Delete(root, true); }
    }
}
