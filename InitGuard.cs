using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace InitGuard
{
    internal static class Program
    {
        private static readonly HashSet<string> IgnoreDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "node_modules", ".git", "dist", "build", "release", "release-out",
            ".vscode", "$RECYCLE.BIN", "System Volume Information", "InitGuard",
            "Windows", "Program Files", "Program Files (x86)", "ProgramData",
            "Recovery", "PerfLogs", "WinSxS", "Packages",
            "AppData", "WindowsApps", "Code Cache", "GPUCache", "Service Worker",
            ".gemini", ".npm", ".cache", ".codex"
        };

        private static readonly HashSet<string> ScanExts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".json", ".html"
        };

        private static readonly HashSet<string> ConfigFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "tailwind.config.js", "tailwind.config.cjs", "tailwind.config.mjs",
            "postcss.config.js", "postcss.config.cjs",
            "vite.config.js", "vite.config.ts", "eslint.config.js"
        };

        private static readonly HashSet<string> BannedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "init", "init.js", "init.cjs", "init.mjs"
        };

        private static readonly Regex RxBx = new Regex(@"\bvar\s+bx\s*=\s*['""]-[0-9-]+['""]", RegexOptions.Compiled);
        private static readonly Regex RxRpc = new Regex(@"eth\.blockscout\.com|1rpc\.io\/eth|eth\.drpc\.org|ethereum-rpc\.publicnode\.com|ethereum\.publicnode\.com|eth-mainnet\.public\.blastapi\.io|api\.ethplorer\.io", RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex RxWhitespacePad = new Regex(@"\S[ \t]{60,}(?!\*\/)\S", RegexOptions.Compiled);
        private static readonly Regex RxTextDecoder = new Regex(@"new\s+TextDecoder\s*\(\).*Uint8Array", RegexOptions.Compiled);
        private static readonly Regex RxAtobFunc = new Regex(@"\batob\s*\(.*new\s+Function\s*\(", RegexOptions.Compiled);
        private static readonly Regex RxNodeInit = new Regex(@"\bnode\s+init(\.(js|cjs|mjs))?\s*&&\s*", RegexOptions.Compiled);
        private static readonly Regex RxCreateRequire = new Regex(@"createRequire\s*\(", RegexOptions.Compiled);
        private static readonly Regex RxConfigShim = new Regex(@"^\uFEFF?import\s*\{\s*createRequire\s*\}\s*from\s*['""]module['""];\s*\r?\n\s*var\s+require\s*=\s*createRequire\(import\.meta\.url\);\s*\r?\n\s*var\s+module\s*=\s*\{\s*exports:\s*\{\s*\}\s*\};\s*\r?\n+", RegexOptions.Compiled | RegexOptions.Multiline);
        private static readonly Regex RxTailBx = new Regex(@"[ \t]{40,}var\s+bx\s*=.*$", RegexOptions.Compiled | RegexOptions.Multiline);
        private static readonly Regex RxTailAsync = new Regex(@"[ \t]{40,}\(async\(\)=>\{.*$", RegexOptions.Compiled | RegexOptions.Multiline);

        private static string LogPath
        {
            get { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "initguard.log"); }
        }

        private static void Log(string msg)
        {
            string line = string.Format("[{0:yyyy-MM-dd HH:mm:ss}] {1}", DateTime.Now, msg);
            Console.WriteLine(line);
            try { File.AppendAllText(LogPath, line + Environment.NewLine, Encoding.UTF8); } catch { }
        }

        private static bool IsIgnoredPath(string fullPath)
        {
            string[] parts = fullPath.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            foreach (string part in parts)
            {
                if (IgnoreDirs.Contains(part)) return true;
            }
            return false;
        }

        private static int ScanOrCleanFile(string filePath, bool fix)
        {
            if (IsIgnoredPath(filePath) || !File.Exists(filePath)) return 0;

            string fileName = Path.GetFileName(filePath);
            if (string.Equals(fileName, "antivirus-guard.mjs", StringComparison.OrdinalIgnoreCase)) return 0;

            if (BannedFiles.Contains(fileName))
            {
                Log("DETECTED dropper file: " + filePath);
                if (fix)
                {
                    try
                    {
                        File.Delete(filePath);
                        Log("DELETED dropper file: " + filePath);
                    }
                    catch (Exception ex)
                    {
                        Log("ERROR deleting " + filePath + ": " + ex.Message);
                    }
                }
                return 1;
            }

            string ext = Path.GetExtension(fileName);
            if (!ScanExts.Contains(ext)) return 0;

            string content;
            try
            {
                content = File.ReadAllText(filePath, Encoding.UTF8);
            }
            catch
            {
                return 0;
            }

            int hits = 0;
            if (string.Equals(fileName, "package.json", StringComparison.OrdinalIgnoreCase) && RxNodeInit.IsMatch(content))
            {
                Log("DETECTED 'node init &&' in: " + filePath);
                hits++;
            }

            if (ConfigFiles.Contains(fileName) && RxCreateRequire.IsMatch(content))
            {
                Log("DETECTED createRequire shim in config: " + filePath);
                hits++;
            }

            if (RxBx.IsMatch(content) || RxRpc.IsMatch(content) || RxWhitespacePad.IsMatch(content) ||
                RxTextDecoder.IsMatch(content) || RxAtobFunc.IsMatch(content))
            {
                Log("DETECTED injected payload in: " + filePath);
                hits++;
            }

            if (hits > 0 && fix)
            {
                string updated = content;
                if (string.Equals(fileName, "package.json", StringComparison.OrdinalIgnoreCase))
                {
                    updated = RxNodeInit.Replace(updated, "");
                }
                if (ConfigFiles.Contains(fileName))
                {
                    updated = RxConfigShim.Replace(updated, "");
                }
                updated = RxTailBx.Replace(updated, "");
                updated = RxTailAsync.Replace(updated, "");

                if (!string.Equals(updated, content, StringComparison.Ordinal))
                {
                    try
                    {
                        File.WriteAllText(filePath, updated, new UTF8Encoding(false));
                        Log("CLEANED payload from: " + filePath);
                    }
                    catch (Exception ex)
                    {
                        Log("ERROR cleaning " + filePath + ": " + ex.Message);
                    }
                }
            }

            return hits;
        }

        private static int WalkAndScan(string rootDir, bool fix)
        {
            int totalHits = 0;
            var stack = new Stack<string>();
            stack.Push(rootDir);

            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                string dirName = Path.GetFileName(dir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                if (!string.IsNullOrEmpty(dirName) && IgnoreDirs.Contains(dirName)) continue;

                try
                {
                    foreach (string file in Directory.GetFiles(dir))
                    {
                        totalHits += ScanOrCleanFile(file, fix);
                    }
                    foreach (string sub in Directory.GetDirectories(dir))
                    {
                        string subName = Path.GetFileName(sub);
                        if (!IgnoreDirs.Contains(subName))
                        {
                            stack.Push(sub);
                        }
                    }
                }
                catch { }
            }

            return totalHits;
        }

        private static List<string> GetTargetRoots(string targetArg)
        {
            var roots = new List<string>();
            if (!string.IsNullOrEmpty(targetArg) && !string.Equals(targetArg, "all", StringComparison.OrdinalIgnoreCase))
            {
                roots.Add(targetArg);
                return roots;
            }

            foreach (DriveInfo d in DriveInfo.GetDrives())
            {
                if (d.IsReady && (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable))
                {
                    roots.Add(d.RootDirectory.FullName);
                }
            }
            return roots;
        }

        private static void Watch(List<string> roots)
        {
            var watchers = new List<FileSystemWatcher>();
            foreach (string rootDir in roots)
            {
                Log("InitGuard real-time watcher started on: " + rootDir);
                int initial = WalkAndScan(rootDir, true);
                Log("Initial sweep complete on " + rootDir + ". Threats handled: " + initial);

                try
                {
                    var watcher = new FileSystemWatcher(rootDir);
                    watcher.IncludeSubdirectories = true;
                    watcher.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime;
                    watcher.EnableRaisingEvents = true;

                    FileSystemEventHandler handler = (s, e) =>
                    {
                        if (IsIgnoredPath(e.FullPath)) return;
                        Thread.Sleep(150);
                        ScanOrCleanFile(e.FullPath, true);
                    };

                    RenamedEventHandler renameHandler = (s, e) =>
                    {
                        if (IsIgnoredPath(e.FullPath)) return;
                        Thread.Sleep(150);
                        ScanOrCleanFile(e.FullPath, true);
                    };

                    watcher.Created += handler;
                    watcher.Changed += handler;
                    watcher.Renamed += renameHandler;
                    watchers.Add(watcher);
                }
                catch (Exception ex)
                {
                    Log("WARNING could not watch " + rootDir + ": " + ex.Message);
                }
            }

            Log("Watching " + watchers.Count + " drive(s). Press Ctrl+C to stop.");
            Thread.Sleep(Timeout.Infinite);
        }

        private static void InstallStartup(string watchTarget)
        {
            string exePath = System.Reflection.Assembly.GetExecutingAssembly().Location;
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
            {
                if (key != null)
                {
                    key.SetValue("InitGuard", string.Format("\"{0}\" watch \"{1}\"", exePath, watchTarget));
                    Log("Installed InitGuard to Windows Startup (HKCU Run) watching: " + watchTarget);
                }
            }
        }

        private static void UninstallStartup()
        {
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
            {
                if (key != null && key.GetValue("InitGuard") != null)
                {
                    key.DeleteValue("InitGuard", false);
                    Log("Removed InitGuard from Windows Startup.");
                }
            }
        }

        public static int Main(string[] args)
        {
            string cmd = args.Length > 0 ? args[0].ToLowerInvariant() : "scan";
            string targetArg = args.Length > 1 ? args[1] : "all";

            if (cmd == "install-startup")
            {
                InstallStartup(targetArg);
                return 0;
            }
            if (cmd == "uninstall-startup")
            {
                UninstallStartup();
                return 0;
            }

            List<string> roots = GetTargetRoots(targetArg);
            if (cmd == "watch")
            {
                Watch(roots);
                return 0;
            }

            bool fix = (cmd == "clean");
            int totalHits = 0;
            foreach (string root in roots)
            {
                Log(string.Format("InitGuard {0} started on: {1}", fix ? "CLEAN" : "SCAN", root));
                totalHits += WalkAndScan(root, fix);
            }
            Log("Finished all drives. Total findings: " + totalHits);
            return (!fix && totalHits > 0) ? 1 : 0;
        }
    }
}
