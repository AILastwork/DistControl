using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

namespace DistControl.Server
{
    // x64 Windows SQLite. Only fixed SQL is prepared; all data is bound.
    internal sealed class LocalDatabase : IDisposable
    {
        private const string Library = "winsqlite3.dll";
        private IntPtr db;

        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int sqlite3_open16(string path, out IntPtr db);
        [DllImport(Library)] private static extern int sqlite3_close(IntPtr db);
        [DllImport(Library)] private static extern int sqlite3_busy_timeout(IntPtr db, int ms);
        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int sqlite3_prepare16_v2(IntPtr db, string sql, int length, out IntPtr statement, IntPtr tail);
        [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int sqlite3_bind_text16(IntPtr statement, int index, string text, int length, IntPtr destructor);
        [DllImport(Library)] private static extern int sqlite3_step(IntPtr statement);
        [DllImport(Library)] private static extern IntPtr sqlite3_column_text16(IntPtr statement, int index);
        [DllImport(Library)] private static extern int sqlite3_finalize(IntPtr statement);

        [DllImport(Library, CharSet = CharSet.Ansi, ExactSpelling = true)]
        private static extern IntPtr sqlite3_backup_init(IntPtr destination, string target, IntPtr source, string origin);
        [DllImport(Library)] private static extern int sqlite3_backup_step(IntPtr backup, int pages);
        [DllImport(Library)] private static extern int sqlite3_backup_finish(IntPtr backup);

        public void Snapshot(string destination)
        {
            if (File.Exists(destination)) throw new IOException("Файл копии уже существует.");
            using (var target = new LocalDatabase(destination))
            {
                IntPtr backup = sqlite3_backup_init(target.db, "main", db, "main");
                if (backup == IntPtr.Zero) throw new IOException("SQLite backup initialization failed.");
                int result;
                try { result = sqlite3_backup_step(backup, -1); }
                finally { Check(sqlite3_backup_finish(backup)); }
                if (result != 101 || target.Scalar("PRAGMA integrity_check") != "ok" ||
                    System.Linq.Enumerable.Any(target.Query("PRAGMA foreign_key_check")))
                    throw new InvalidDataException("Не удалось проверить снимок SQLite.");
            }
        }

        public LocalDatabase(string path)
        {
            try
            {
                Check(sqlite3_open16(path, out db));
                Check(sqlite3_busy_timeout(db, 5000));
                Execute("PRAGMA foreign_keys=ON");
                Execute("PRAGMA synchronous=FULL");
                if (Scalar("PRAGMA foreign_keys") != "1")
                    throw new InvalidDataException("SQLite foreign keys unavailable.");
            }
            catch { Dispose(); throw; }
        }

        private static void Check(int result)
        {
            if (result != 0) throw new IOException("DistControl.db: SQLite error " + result);
        }

        public IEnumerable<string> Query(string sql, params string[] values)
        {
            IntPtr statement;
            Check(sqlite3_prepare16_v2(db, sql, -1, out statement, IntPtr.Zero));
            try
            {
                for (int i = 0; i < values.Length; i++)
                    Check(sqlite3_bind_text16(statement, i + 1, values[i], -1, new IntPtr(-1)));
                int result;
                while ((result = sqlite3_step(statement)) == 100)
                    yield return Marshal.PtrToStringUni(sqlite3_column_text16(statement, 0));
                if (result != 101) Check(result);
            }
            finally { sqlite3_finalize(statement); }
        }

        public string Scalar(string sql)
        {
            return System.Linq.Enumerable.Single(Query(sql));
        }

        public void Execute(string sql, params string[] values)
        {
            foreach (string ignored in Query(sql, values)) { }
        }

        public void Dispose()
        {
            // Closing with no live statements rolls back any unfinished transaction.
            if (db != IntPtr.Zero) sqlite3_close(db);
            db = IntPtr.Zero;
        }
    }
}
