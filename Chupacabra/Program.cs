using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using VaccinationCommon;

/*
 * Chupacabra — Test harness that discovers and terminates decoy ("goat") processes
 * running from the VaccinationService binaries directory to simulate malware anti-analysis
 * tampering and verify kill detection + Toast alerting + auto-respawn.
 */
namespace Chupacabra
{
    internal static class Program
    {
        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassNameW(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        private sealed class RunningGoat
        {
            public int Pid { get; set; }
            public string FileName { get; set; }
            public string FullPath { get; set; }
            public string WindowTitle { get; set; }
            public string WindowClass { get; set; }
            public string FileDescription { get; set; }
            public string CompanyName { get; set; }
            public string FileVersion { get; set; }
        }

        private static int Main(string[] args)
        {
            string binariesDir = VaccinePaths.DefaultBinariesPath;
            string targetName = null;
            bool listOnly = false;
            bool randomOnce = false;
            bool showHelp = false;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (string.Equals(arg, "--help", StringComparison.OrdinalIgnoreCase) || arg == "-h" || arg == "/?")
                {
                    showHelp = true;
                }
                else if (string.Equals(arg, "--list", StringComparison.OrdinalIgnoreCase) || arg == "-l")
                {
                    listOnly = true;
                }
                else if (string.Equals(arg, "--random", StringComparison.OrdinalIgnoreCase) || arg == "-r")
                {
                    randomOnce = true;
                }
                else if ((string.Equals(arg, "--target", StringComparison.OrdinalIgnoreCase) || arg == "-t") && i + 1 < args.Length)
                {
                    targetName = args[++i];
                }
                else if ((string.Equals(arg, "--dir", StringComparison.OrdinalIgnoreCase) || arg == "-d") && i + 1 < args.Length)
                {
                    binariesDir = args[++i];
                }
            }

            if (showHelp)
            {
                PrintUsage();
                return 0;
            }

            if (listOnly)
            {
                var goats = FindRunningGoats(binariesDir);
                PrintGoats(goats, binariesDir);
                return 0;
            }

            if (!string.IsNullOrWhiteSpace(targetName))
            {
                var goats = FindRunningGoats(binariesDir);
                var match = goats.FirstOrDefault(g =>
                    string.Equals(g.FileName, targetName, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(Path.GetFileNameWithoutExtension(g.FileName), targetName, StringComparison.OrdinalIgnoreCase));

                if (match == null)
                {
                    Console.WriteLine($"No running decoy matching '{targetName}' found in '{binariesDir}'.");
                    return 1;
                }

                return KillGoat(match) ? 0 : 1;
            }

            if (randomOnce)
            {
                var goats = FindRunningGoats(binariesDir);
                if (goats.Count == 0)
                {
                    Console.WriteLine($"No running decoys found in '{binariesDir}'.");
                    return 1;
                }
                var victim = goats[new Random().Next(goats.Count)];
                return KillGoat(victim) ? 0 : 1;
            }

            // Default interactive mode
            Console.WriteLine("=== Chupacabra — VaccinationService Decoy Killer Test Harness ===");
            Console.WriteLine($"Monitoring directory: {binariesDir}");
            Console.WriteLine("Press [Enter] to kill a random decoy, type a name (e.g. Wireshark.exe), 'list', or 'q' to quit.");

            var rng = new Random();
            while (true)
            {
                Console.Write("\nchupacabra> ");
                string input = Console.ReadLine();
                if (input == null) break;
                input = input.Trim();

                if (string.Equals(input, "q", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(input, "quit", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(input, "exit", StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                var goats = FindRunningGoats(binariesDir);
                if (string.Equals(input, "list", StringComparison.OrdinalIgnoreCase))
                {
                    PrintGoats(goats, binariesDir);
                    continue;
                }

                if (goats.Count == 0)
                {
                    Console.WriteLine("No active decoy processes found. Is VaccinationService running?");
                    continue;
                }

                RunningGoat victim;
                if (string.IsNullOrEmpty(input))
                {
                    victim = goats[rng.Next(goats.Count)];
                }
                else
                {
                    victim = goats.FirstOrDefault(g =>
                        string.Equals(g.FileName, input, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(Path.GetFileNameWithoutExtension(g.FileName), input, StringComparison.OrdinalIgnoreCase));
                    if (victim == null)
                    {
                        Console.WriteLine($"No active decoy matched '{input}'. Type 'list' to see running decoys.");
                        continue;
                    }
                }

                KillGoat(victim);
            }

            return 0;
        }

        private static List<RunningGoat> FindRunningGoats(string binariesDir)
        {
            var results = new List<RunningGoat>();
            string normalizedDir = Path.GetFullPath(binariesDir).TrimEnd('\\') + "\\";

            var windowsByPid = SnapshotWindowsByPid();

            using (var searcher = new ManagementObjectSearcher("SELECT ProcessId, ExecutablePath FROM Win32_Process"))
            using (var collection = searcher.Get())
            {
                foreach (ManagementObject mo in collection)
                {
                    try
                    {
                        string execPath = mo["ExecutablePath"] as string;
                        if (string.IsNullOrEmpty(execPath))
                            continue;

                        if (!execPath.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase))
                            continue;

                        int pid = Convert.ToInt32(mo["ProcessId"]);
                        var goat = new RunningGoat
                        {
                            Pid = pid,
                            FullPath = execPath,
                            FileName = Path.GetFileName(execPath)
                        };

                        if (windowsByPid.TryGetValue((uint)pid, out var winInfo))
                        {
                            goat.WindowTitle = winInfo.Item1;
                            goat.WindowClass = winInfo.Item2;
                        }

                        try
                        {
                            var fvi = FileVersionInfo.GetVersionInfo(execPath);
                            goat.FileDescription = fvi.FileDescription;
                            goat.CompanyName = fvi.CompanyName;
                            goat.FileVersion = fvi.FileVersion;
                        }
                        catch { }

                        results.Add(goat);
                    }
                    catch
                    {
                        // Race condition: process exited during scan
                    }
                }
            }

            return results.OrderBy(g => g.FileName, StringComparer.OrdinalIgnoreCase).ToList();
        }

        private static Dictionary<uint, Tuple<string, string>> SnapshotWindowsByPid()
        {
            var map = new Dictionary<uint, Tuple<string, string>>();
            EnumWindows((hwnd, lParam) =>
            {
                GetWindowThreadProcessId(hwnd, out uint pid);
                if (pid == 0 || map.ContainsKey(pid)) return true;

                var titleBuf = new StringBuilder(256);
                GetWindowTextW(hwnd, titleBuf, titleBuf.Capacity);
                string title = titleBuf.ToString();
                if (string.IsNullOrEmpty(title)) return true;

                var classBuf = new StringBuilder(256);
                GetClassNameW(hwnd, classBuf, classBuf.Capacity);
                map[pid] = Tuple.Create(title, classBuf.ToString());
                return true;
            }, IntPtr.Zero);
            return map;
        }

        private static bool KillGoat(RunningGoat goat)
        {
            try
            {
                Console.WriteLine($"Killing decoy: {goat.FileName} (PID {goat.Pid}, Window='{goat.WindowTitle ?? "(Session 0)"}')...");
                using (var proc = Process.GetProcessById(goat.Pid))
                {
                    proc.Kill();
                    proc.WaitForExit(3000);
                }
                Console.WriteLine($"Terminated {goat.FileName} (PID {goat.Pid}). Watch for a Windows Toast notification!");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Failed to kill {goat.FileName} (PID {goat.Pid}): {ex.Message}");
                return false;
            }
        }

        private static void PrintGoats(List<RunningGoat> goats, string binariesDir)
        {
            if (goats.Count == 0)
            {
                Console.WriteLine($"No active decoy processes found in '{binariesDir}'.");
                return;
            }

            Console.WriteLine($"Found {goats.Count} active decoy process(es) in '{binariesDir}':");
            foreach (var g in goats)
            {
                Console.WriteLine($"  - {g.FileName} (PID {g.Pid})");
                Console.WriteLine($"      Window:  Title=\"{g.WindowTitle ?? "(none / Session 0)"}\"  Class=\"{g.WindowClass ?? "(none)"}\"");
                Console.WriteLine($"      PE Info: Description=\"{g.FileDescription}\"  Company=\"{g.CompanyName}\"  Version=\"{g.FileVersion}\"");
            }
        }

        private static void PrintUsage()
        {
            Console.WriteLine("Chupacabra — Test tool for VaccinationService");
            Console.WriteLine("Usage:");
            Console.WriteLine("  Chupacabra.exe                       Interactive mode");
            Console.WriteLine("  Chupacabra.exe --list                List running decoys and inspect Window/PE metadata");
            Console.WriteLine("  Chupacabra.exe --target <name.exe>   Kill a specific decoy process");
            Console.WriteLine("  Chupacabra.exe --random              Kill one random decoy process and exit");
            Console.WriteLine("  Chupacabra.exe --dir <path>          Override binaries directory");
        }
    }
}
