using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using VaccinationCommon;

namespace VaccinationService.Tests
{
    internal static class Program
    {
        private const int GWL_EXSTYLE = -20;
        private const long WS_EX_TOOLWINDOW = 0x00000080L;
        private const long WS_EX_NOACTIVATE = 0x08000000L;
        private const long WS_EX_LAYERED = 0x00080000L;

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindWindowW(string lpClassName, string lpWindowName);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassNameW(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW", SetLastError = true)]
        private static extern IntPtr GetWindowLongPtr64(IntPtr hWnd, int nIndex);

        [DllImport("user32.dll", EntryPoint = "GetWindowLongW", SetLastError = true)]
        private static extern int GetWindowLong32(IntPtr hWnd, int nIndex);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern uint ExtractIconExW(string lpszFile, int nIconIndex, IntPtr[] phiconLarge, IntPtr[] phiconSmall, uint nIcons);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualAlloc(IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool VirtualFree(IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool VirtualProtect(IntPtr lpAddress, UIntPtr dwSize, uint flNewProtect, out uint lpflOldProtect);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadLibraryW(string lpLibFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        private static long GetWindowExStyle(IntPtr hWnd)
        {
            return IntPtr.Size == 8 ? GetWindowLongPtr64(hWnd, GWL_EXSTYLE).ToInt64() : GetWindowLong32(hWnd, GWL_EXSTYLE);
        }

        private static int _passed;
        private static int _failed;

        private static int Main()
        {
            Console.WriteLine("=== VaccinationService Automated Test Suite ===");
            string goatTemplate = LocateGoatTemplate();
            Console.WriteLine($"Using GoatExe template: {goatTemplate}\n");

            RunTest("ConfigSerializationRoundTrip", TestConfigRoundTrip);
            RunTest("SecurityHelpersValidation", TestSecurityHelpers);
            RunTest("EtwStructLayoutMatchesWindowsSdk", TestEtwStructLayout);
            RunTest("VersionAndIconResourceStamping", () => TestVersionAndIconStamping(goatTemplate));
            RunTest("GoatExeStealthWindowImpersonation", () => TestGoatStealthWindow(goatTemplate));
            RunTest("RegistryDecoySafetyAndRollback", TestRegistryDecoyManager);
            RunTest("DecoyFilesAndDirectoriesSafetyWatchAndCleanup", TestDecoyFilesAndDirectories);
            RunTest("MutexAndTripwirePipeDecoys", TestMutexAndPipeDecoys);
            RunTest("HoneyFileDeploymentAndTamperAlert", TestHoneyFiles);
            RunTest("DummyPortListenerAndPidAttribution", TestDummyPortListener);
            RunTest("SuppressionStorePersistenceAndMatching", TestSuppressionStore);
            RunTest("ToastButtonsAndIconsXmlGeneration", TestToastActionsAndIcons);
            RunTest("ServiceInstallAndUninstallFileOperations", TestServiceInstallAndUninstall);
            RunTest("ProcessForensicsInspectSuspendDumpAndTerminate", () => TestProcessForensics(goatTemplate));
            RunTest("PeForensicAnalysisPdbAndStrings", TestPeForensicAnalysisAndStrings);
            RunTest("LiveHookScannerAndMemoryHexDump", TestLiveHookScannerAndMemoryHexDump);
            RunTest("ProcessInfoFormIconAndTabs", TestProcessInfoFormIconAndTabs);
            RunTest("CliScanByPidAndPeFile", () => TestCliScanByPidAndPeFile(goatTemplate));
            RunTest("EndToEndServiceKillRespawnAndGamingMode", () => TestEndToEndService(goatTemplate));

            Console.WriteLine($"\n=== Results: {_passed} passed, {_failed} failed ===");
            return _failed == 0 ? 0 : 1;
        }

        private static void RunTest(string name, Action test)
        {
            Console.Write($"[RUN ] {name} ... ");
            try
            {
                test();
                _passed++;
                Console.WriteLine("PASS");
            }
            catch (Exception ex)
            {
                _failed++;
                Console.WriteLine("FAIL");
                Console.WriteLine($"       {ex.GetType().Name}: {ex.Message}");
            }
        }

        private static void Assert(bool condition, string message)
        {
            if (!condition) throw new Exception("Assertion failed: " + message);
        }

        private static void AssertEqual(string expected, string actual, string fieldName)
        {
            if (!string.Equals(expected, actual, StringComparison.Ordinal))
                throw new Exception($"Assertion failed for {fieldName}: expected '{expected}', got '{actual}'");
        }

        private static void TestEtwStructLayout()
        {
            EtwProcessMonitor.GetVerifiedStructLayout(
                out int wnodeSize,
                out int propsSize,
                out int eventTraceHeaderSize,
                out int eventTraceSize,
                out int logfileHeaderSize,
                out int logfileSize,
                out int callbackOffset,
                out int eventRecordSize);

            bool is64 = IntPtr.Size == 8;
            Assert(wnodeSize == 48, $"WNODE_HEADER expected 48, got {wnodeSize}");
            Assert(propsSize == 120, $"EVENT_TRACE_PROPERTIES expected 120, got {propsSize}");
            Assert(eventTraceHeaderSize == 48, $"EVENT_TRACE_HEADER expected 48, got {eventTraceHeaderSize}");
            Assert(eventTraceSize == 88, $"EVENT_TRACE expected 88, got {eventTraceSize}");
            Assert(logfileHeaderSize == (is64 ? 280 : 272), $"TRACE_LOGFILE_HEADER expected {(is64 ? 280 : 272)}, got {logfileHeaderSize}");
            Assert(logfileSize == (is64 ? 448 : 416), $"EVENT_TRACE_LOGFILEW expected {(is64 ? 448 : 416)}, got {logfileSize}");
            Assert(callbackOffset == (is64 ? 424 : 400), $"EventRecordCallback offset expected {(is64 ? 424 : 400)}, got {callbackOffset}");
            Assert(eventRecordSize == (is64 ? 112 : 104), $"EVENT_RECORD expected {(is64 ? 112 : 104)}, got {eventRecordSize}");
        }

        private static void TestConfigRoundTrip()
        {
            var original = VaccineConfig.CreateDefault();
            Assert(original.Goats.Count >= 500, $"Default config should include full sandbox/AV/EDR goat catalog, got {original.Goats.Count}");
            Assert(original.DecoyFiles.Count >= 30, "Default config should include curated decoy sentinel files");
            Assert(original.DecoyFiles.Contains(@"C:\Micr\mirc.ini"), "Default DecoyFiles should include C:\\Micr\\mirc.ini");
            Assert(original.DecoyFiles.Contains(@"C:\Micr\script.ini"), "Default DecoyFiles should include C:\\Micr\\script.ini");

            var uniqueGoats = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int enabledGoats = 0;
            foreach (var g in original.Goats)
            {
                Assert(uniqueGoats.Add(g.ExecutableName), $"Duplicate goat executable in default catalog: {g.ExecutableName}");
                if (g.Enabled) enabledGoats++;
            }
            Assert(enabledGoats >= 20 && enabledGoats <= 50, $"Default enabled goat count should stay resource-friendly (20-50), got {enabledGoats}");
            var sbieGoat = original.Goats.Find(g => string.Equals(g.ExecutableName, "SbieCtrl.exe", StringComparison.OrdinalIgnoreCase));
            Assert(sbieGoat != null && !sbieGoat.Enabled, "SbieCtrl.exe should remain in catalog but be disabled by default due to Windows 11 24H2+ PCA hard block");
            Assert(uniqueGoats.Contains("sample.exe") && uniqueGoats.Contains("AgentSimulator.exe") && uniqueGoats.Contains("BehaviorDumper.exe") &&
                   uniqueGoats.Contains("VBoxService.exe") && uniqueGoats.Contains("vmtoolsd.exe") && uniqueGoats.Contains("ImmunityDebugger.exe") &&
                   uniqueGoats.Contains("CSFalconService.exe") && uniqueGoats.Contains("Tanium.exe") && uniqueGoats.Contains("avp.exe") &&
                   uniqueGoats.Contains("kav.exe") && uniqueGoats.Contains("MBAMService.exe") && uniqueGoats.Contains("SentinelAgent.exe"),
                "Default goat catalog is missing expected sandbox/AV/EDR entries");

            Assert(original.DecoyDirectories.Count >= 20, "Default config should include curated decoy directories");
            Assert(original.DecoyRegistryKeys.Count >= 3, "Default config should include decoy registry keys");
            Assert(original.DecoyMutexes.Count >= 2, "Default config should include decoy mutexes");
            Assert(original.DecoyPipes.Count >= 2, "Default config should include decoy pipes");
            Assert(original.HoneyFileNames.Count >= 2, "Default config should include honey-file names");
            Assert(original.DummyPorts.Count >= 1, "Default config should include dummy ports");
            Assert(original.AttributionDelayMs == 3000, $"Default AttributionDelayMs should be 3000, got {original.AttributionDelayMs}");

            string json = VaccineConfig.Serialize(original);
            var parsed = VaccineConfig.Deserialize(json);
            Assert(parsed.AttributionDelayMs == 3000, $"Parsed AttributionDelayMs should be 3000, got {parsed.AttributionDelayMs}");
            var legacyParsed = VaccineConfig.Deserialize("{}");
            Assert(legacyParsed.AttributionDelayMs == 3000, $"Legacy config missing AttributionDelayMs should default to 3000, got {legacyParsed.AttributionDelayMs}");
            Assert(legacyParsed.DecoyDirectories != null && legacyParsed.DecoyDirectories.Count == 0, "Legacy config missing DecoyDirectories should deserialize to empty list");
            Assert(parsed.DecoyFiles.Count == original.DecoyFiles.Count, "DecoyFiles count mismatch after round-trip");
            Assert(parsed.DecoyDirectories.Count == original.DecoyDirectories.Count, "DecoyDirectories count mismatch after round-trip");
            Assert(parsed.Goats.Count == original.Goats.Count, "Goat count mismatch after round-trip");
            AssertEqual(original.Goats[0].ExecutableName, parsed.Goats[0].ExecutableName, "First goat exe");
            AssertEqual(original.Goats[0].Subdirectory, parsed.Goats[0].Subdirectory, "First goat subdir");
            AssertEqual(original.Goats[0].IconAccentHex, parsed.Goats[0].IconAccentHex, "First goat icon color");
            AssertEqual(original.Goats[0].WindowTitle, parsed.Goats[0].WindowTitle, "First goat WindowTitle");
            AssertEqual(original.Goats[0].CompanyName, parsed.Goats[0].CompanyName, "First goat CompanyName");
        }

        private static void TestSecurityHelpers()
        {
            AssertEqual("Wireshark.exe", SecurityHelpers.ValidateExecutableName("Wireshark"), "Auto-append .exe");
            AssertEqual("ollydbg.exe", SecurityHelpers.ValidateExecutableName("ollydbg.exe"), "Keep .exe");
            AssertEqual("Wireshark", SecurityHelpers.ValidateSubdirectoryName("Wireshark"), "Valid subdir");
            Assert(SecurityHelpers.ValidateSubdirectoryName("  ") == null, "Blank subdir returns null");

            bool threwExe = false;
            try { SecurityHelpers.ValidateExecutableName(@"..\evil.exe"); }
            catch (ArgumentException) { threwExe = true; }
            Assert(threwExe, "Path traversal executable name should be rejected");

            bool threwSub = false;
            try { SecurityHelpers.ValidateSubdirectoryName(@"foo\bar"); }
            catch (ArgumentException) { threwSub = true; }
            Assert(threwSub, "Multi-segment subdirectory should be rejected");

            string tempDir = Path.Combine(Path.GetTempPath(), "VacSecTest_" + Guid.NewGuid().ToString("N"));
            try
            {
                SecurityHelpers.EnsureHardenedDirectory(tempDir, applyRestrictiveAcls: false);
                Assert(Directory.Exists(tempDir), "Directory should be created");
                Assert(!SecurityHelpers.IsReparsePoint(tempDir), "Normal directory should not be a reparse point");
            }
            finally
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
            }
        }

        private static void TestVersionAndIconStamping(string goatTemplate)
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "VacVerTest_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                string targetExe = Path.Combine(tempDir, "Wireshark.exe");
                File.Copy(goatTemplate, targetExe, overwrite: true);

                var profile = new GoatProfile
                {
                    ExecutableName = "Wireshark.exe",
                    Subdirectory = "Wireshark",
                    WindowTitle = "The Wireshark Network Analyzer",
                    WindowClass = "Qt5QWindowIcon",
                    FileDescription = "Wireshark",
                    ProductName = "Wireshark",
                    CompanyName = "The Wireshark developer community",
                    FileVersion = "4.2.5.0",
                    ProductVersion = "4.2.5",
                    OriginalFilename = "Wireshark.exe",
                    InternalName = "Wireshark",
                    LegalCopyright = "Copyright (C) 1998-2024 Gerald Combs and contributors.",
                    IconAccentHex = "#1679A7"
                };

                VersionResourceWriter.StampVersionInfo(targetExe, profile);
                IconResourceWriter.StampIcon(targetExe, profile.IconAccentHex, profile.ExecutableName);

                var info = FileVersionInfo.GetVersionInfo(targetExe);
                AssertEqual(profile.FileDescription, info.FileDescription, "FileDescription");
                AssertEqual(profile.ProductName, info.ProductName, "ProductName");
                AssertEqual(profile.CompanyName, info.CompanyName, "CompanyName");
                AssertEqual(profile.OriginalFilename, info.OriginalFilename, "OriginalFilename");
                AssertEqual(profile.InternalName, info.InternalName, "InternalName");
                AssertEqual(profile.FileVersion, info.FileVersion, "FileVersion");
                AssertEqual(profile.ProductVersion, info.ProductVersion, "ProductVersion");
                AssertEqual(profile.LegalCopyright, info.LegalCopyright, "LegalCopyright");
                Assert(info.FileMajorPart == 4 && info.FileMinorPart == 2 && info.FileBuildPart == 5,
                    $"Expected fixed file version 4.2.5, got {info.FileMajorPart}.{info.FileMinorPart}.{info.FileBuildPart}");

                // Verify embedded RT_GROUP_ICON is extractable by Windows Shell API
                var large = new IntPtr[1];
                uint extracted = ExtractIconExW(targetExe, 0, large, null, 1);
                Assert(extracted >= 1 && large[0] != IntPtr.Zero, "Stamped PE icon should be extractable via ExtractIconExW");
                DestroyIcon(large[0]);
            }
            finally
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
            }
        }

        private static void TestGoatStealthWindow(string goatTemplate)
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "VacWinTest_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            Process proc = null;
            EventWaitHandle stopEvent = null;

            try
            {
                string targetExe = Path.Combine(tempDir, "ollydbg.exe");
                File.Copy(goatTemplate, targetExe, overwrite: true);

                string uniqueTitle = "OllyDbg - Test_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string uniqueClass = "OLLYDBG_TEST_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string stopEventName = "Local\\VacTestStop_" + Guid.NewGuid().ToString("N");
                stopEvent = new EventWaitHandle(false, EventResetMode.ManualReset, stopEventName);

                var psi = new ProcessStartInfo
                {
                    FileName = targetExe,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                psi.EnvironmentVariables[VaccinePaths.EnvWindowTitle] = uniqueTitle;
                psi.EnvironmentVariables[VaccinePaths.EnvWindowClass] = uniqueClass;
                psi.EnvironmentVariables[VaccinePaths.EnvShutdownEvent] = stopEventName;

                proc = Process.Start(psi);
                Assert(proc != null, "Failed to start GoatExe");

                IntPtr hwnd = WaitForWindow(uniqueClass, uniqueTitle, 5000);
                Assert(hwnd != IntPtr.Zero, $"FindWindowW did not find window class='{uniqueClass}', title='{uniqueTitle}'");

                var titleBuf = new StringBuilder(256);
                GetWindowTextW(hwnd, titleBuf, titleBuf.Capacity);
                AssertEqual(uniqueTitle, titleBuf.ToString(), "GetWindowTextW");

                var classBuf = new StringBuilder(256);
                GetClassNameW(hwnd, classBuf, classBuf.Capacity);
                AssertEqual(uniqueClass, classBuf.ToString(), "GetClassNameW");

                Assert(IsWindowVisible(hwnd), "Stealth window should report IsWindowVisible == true");

                long exStyle = GetWindowExStyle(hwnd);
                Assert((exStyle & WS_EX_TOOLWINDOW) != 0, "Stealth window must have WS_EX_TOOLWINDOW");
                Assert((exStyle & WS_EX_NOACTIVATE) != 0, "Stealth window must have WS_EX_NOACTIVATE");
                Assert((exStyle & WS_EX_LAYERED) != 0, "Stealth window must have WS_EX_LAYERED");

                stopEvent.Set();
                bool exited = proc.WaitForExit(3000);
                Assert(exited && proc.ExitCode == 0, "GoatExe did not exit cleanly with code 0");
            }
            finally
            {
                if (proc != null)
                {
                    try { if (!proc.HasExited) proc.Kill(); proc.WaitForExit(2000); } catch { }
                    proc.Dispose();
                }
                stopEvent?.Dispose();
                for (int i = 0; i < 5 && Directory.Exists(tempDir); i++)
                {
                    try { Directory.Delete(tempDir, true); break; }
                    catch { Thread.Sleep(150); }
                }
            }
        }

        private static void TestRegistryDecoyManager()
        {
            // Verify hardware/Disk\Enum keys are strictly blocked
            Assert(RegistryDecoyManager.IsForbiddenSubKey(@"SYSTEM\CurrentControlSet\Services\Disk\Enum"),
                "Disk\\Enum must be forbidden");
            Assert(RegistryDecoyManager.IsForbiddenSubKey(@"HARDWARE\DESCRIPTION\System"),
                "HARDWARE\\DESCRIPTION must be forbidden");
            Assert(!RegistryDecoyManager.IsForbiddenSubKey(@"SOFTWARE\Wine"),
                "SOFTWARE\\Wine should be allowed");

            // Test safe HKCU creation + clean rollback (when registry writes are permitted in current environment)
            string testSubKey = @"Software\VaccinationService_UnitTest_" + Guid.NewGuid().ToString("N");
            bool canWriteHkcu = false;
            try
            {
                using (var probe = Registry.CurrentUser.CreateSubKey(testSubKey))
                {
                    canWriteHkcu = probe != null;
                }
                if (canWriteHkcu)
                {
                    Registry.CurrentUser.DeleteSubKey(testSubKey, throwOnMissingSubKey: false);
                }
            }
            catch (UnauthorizedAccessException)
            {
                canWriteHkcu = false;
            }

            using (var mgr = new RegistryDecoyManager())
            {
                mgr.Deploy(new[]
                {
                    new DecoyRegistryEntry
                    {
                        Hive = "HKCU",
                        SubKey = testSubKey,
                        ValueName = "Version",
                        ValueData = "7.0.14"
                    },
                    new DecoyRegistryEntry
                    {
                        Hive = "HKLM",
                        SubKey = @"SYSTEM\CurrentControlSet\Services\Disk\Enum",
                        ValueName = "0",
                        ValueData = "VBOX"
                    }
                });

                if (canWriteHkcu)
                {
                    Assert(mgr.ActiveDecoyCount == 1, $"Expected 1 deployed safe decoy key, got {mgr.ActiveDecoyCount}");

                    using (var key = Registry.CurrentUser.OpenSubKey(testSubKey, writable: false))
                    {
                        Assert(key != null, "HKCU decoy key should exist after Deploy");
                        AssertEqual("7.0.14", key.GetValue("Version") as string, "HKCU decoy value");
                    }

                    mgr.CleanUp();

                    using (var keyAfter = Registry.CurrentUser.OpenSubKey(testSubKey, writable: false))
                    {
                        Assert(keyAfter == null, "HKCU decoy key created by manager should be cleanly removed on CleanUp");
                    }
                }
                else
                {
                    Console.Write("(HKCU write restricted by sandbox; guard verified) ");
                }
            }
        }

        private static void TestDecoyFilesAndDirectories()
        {
            // Verify forbidden system/root paths are strictly blocked
            Assert(DecoyFileManager.IsForbiddenPath(@"C:\"), "Volume root must be forbidden");
            Assert(DecoyFileManager.IsForbiddenPath(@"C:\Windows\System32\vboxhook.dll"), "System32 must be forbidden");
            Assert(DecoyFileManager.IsForbiddenPath(@"C:\Windows\SysWOW64\SbieDll.dll"), "SysWOW64 must be forbidden");
            Assert(!DecoyFileManager.IsForbiddenPath(@"C:\INTERNAL\__empty"), "C:\\INTERNAL\\__empty should be allowed");
            Assert(!DecoyFileManager.IsForbiddenPath(@"%ProgramFiles%\Oracle\VirtualBox Guest Additions"),
                "%ProgramFiles% VirtualBox path should be allowed");

            // Verify every default config decoy path passes safety validation
            var defaults = VaccineConfig.CreateDefault();
            foreach (string f in defaults.DecoyFiles)
            {
                Assert(!DecoyFileManager.IsForbiddenPath(f), $"Default DecoyFile '{f}' must not be forbidden");
            }
            foreach (string d in defaults.DecoyDirectories)
            {
                Assert(!DecoyFileManager.IsForbiddenPath(d), $"Default DecoyDirectory '{d}' must not be forbidden");
            }

            string tempRoot = Path.Combine(Path.GetTempPath(), "VacDecoyFs_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempRoot);

            // Pre-existing file and directory must NOT be deleted on CleanUp
            string existingDir = Path.Combine(tempRoot, "ExistingTool");
            Directory.CreateDirectory(existingDir);
            string existingFile = Path.Combine(existingDir, "keep.txt");
            File.WriteAllText(existingFile, "pre-existing user file");

            string decoyFile1 = Path.Combine(tempRoot, "cuckoo", "agent.py");
            string decoyFile2 = Path.Combine(tempRoot, "cuckoo", "dll", "cuckoomon.dll");
            string decoyDir1 = Path.Combine(tempRoot, "Oracle", "VirtualBox Guest Additions");
            string decoyDir2 = Path.Combine(tempRoot, "cuckoo");

            var tamperedPaths = new ConcurrentQueue<string>();
            var tamperSignal = new ManualResetEventSlim(false);

            try
            {
                using (var mgr = new DecoyFileManager((path, action, culprit) =>
                {
                    tamperedPaths.Enqueue(path);
                    tamperSignal.Set();
                }, attributionDelayMs: 0))
                {
                    mgr.Deploy(
                        new[] { decoyFile1, decoyFile2, existingFile, @"C:\Windows\System32\should_skip.dll" },
                        new[] { decoyDir1, decoyDir2, existingDir });

                    Assert(File.Exists(decoyFile1), "decoyFile1 should be created");
                    Assert(File.Exists(decoyFile2), "decoyFile2 should be created");
                    Assert(Directory.Exists(decoyDir1), "decoyDir1 should be created");
                    Assert(mgr.DeployedFileCount == 2, $"Expected 2 newly created decoy files, got {mgr.DeployedFileCount}");

                    // Delete decoy directory -> should fire tamper alert & RestoreFile should recreate it as a directory
                    Directory.Delete(decoyDir1);
                    Assert(tamperSignal.Wait(3000), "Deleting decoy directory should trigger tamper alert");
                    var dirRestore = mgr.RestoreFile(decoyDir1);
                    Assert(dirRestore.Item1 && Directory.Exists(decoyDir1), "RestoreFile should recreate deleted decoy directory");

                    // Delete decoy file -> should fire tamper alert & RestoreFile should recreate it as a file
                    tamperSignal.Reset();
                    File.Delete(decoyFile1);
                    Assert(tamperSignal.Wait(3000), "Deleting decoy file should trigger tamper alert");
                    var fileRestore = mgr.RestoreFile(decoyFile1);
                    Assert(fileRestore.Item1 && File.Exists(decoyFile1), "RestoreFile should recreate deleted decoy file");

                    mgr.CleanUp();

                    Assert(!File.Exists(decoyFile1) && !File.Exists(decoyFile2), "Created 0-byte decoy files should be cleaned up");
                    Assert(!Directory.Exists(Path.Combine(tempRoot, "cuckoo")), "Empty created cuckoo directory tree should be cleaned up");
                    Assert(!Directory.Exists(Path.Combine(tempRoot, "Oracle")), "Empty created Oracle directory tree should be cleaned up");
                    Assert(Directory.Exists(existingDir) && File.Exists(existingFile), "Pre-existing user directory and file must remain untouched");
                }
            }
            finally
            {
                if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true);
            }
        }

        private static void TestMutexAndPipeDecoys()
        {
            string mutexName = @"Local\VacTestMutex_" + Guid.NewGuid().ToString("N");
            string pipeName = @"LOCAL\VacTripPipe_" + Guid.NewGuid().ToString("N");
            string probedPipe = null;
            string probedCaller = null;
            var probedEvt = new ManualResetEventSlim(false);

            using (var mgr = new MutexAndPipeDecoyManager((pipe, caller) =>
            {
                probedPipe = pipe;
                probedCaller = caller?.Summary;
                probedEvt.Set();
            }, alertCooldownSeconds: 0))
            {
                mgr.DeployMutexes(new[] { mutexName });
                Assert(mgr.HeldMutexCount == 1, "Decoy mutex should be held");

                bool opened = Mutex.TryOpenExisting(mutexName, out Mutex existing);
                Assert(opened && existing != null, "Mutex.TryOpenExisting should detect held decoy mutex");
                existing.Dispose();

                mgr.DeployPipes(new[] { pipeName });
                Thread.Sleep(150);

                // Probe the tripwire pipe like malware checking for Cuckoo/VBox
                using (var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut))
                {
                    client.Connect(3000);
                }

                Assert(probedEvt.Wait(3000), "Tripwire decoy pipe did not trigger alert callback");
                AssertEqual(pipeName, probedPipe, "Probed pipe name");
                int myPid = Process.GetCurrentProcess().Id;
                Assert(probedCaller != null && probedCaller.Contains(myPid.ToString()),
                    $"Expected caller info to contain our PID {myPid}, got '{probedCaller}'");
            }
        }

        private static void TestHoneyFiles()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "VacHoneyTest_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string tamperedFile = null;
            var tamperEvt = new ManualResetEventSlim(false);

            try
            {
                using (var mgr = new HoneyFileManager((path, action, culprit) =>
                {
                    tamperedFile = path;
                    tamperEvt.Set();
                }, alertCooldownSeconds: 0, attributionDelayMs: 0))
                {
                    mgr.Deploy(new[] { tempDir }, new[] { "!_00_canary.docx", "!_00_canary.pdf" }, enableSacl: false);
                    Assert(mgr.DeployedCount == 2, $"Expected 2 honey-files, got {mgr.DeployedCount}");

                    string docxPath = Path.Combine(tempDir, "!_00_canary.docx");
                    string pdfPath = Path.Combine(tempDir, "!_00_canary.pdf");
                    Assert(File.Exists(docxPath) && File.Exists(pdfPath), "Honey-files should exist");
                    Assert((File.GetAttributes(docxPath) & FileAttributes.Hidden) == FileAttributes.Hidden,
                        "Honey-files should have Hidden attribute");

                    // Simulate ransomware overwriting the PDF honey-file
                    File.SetAttributes(pdfPath, FileAttributes.Normal);
                    File.WriteAllText(pdfPath, "ENCRYPTED_BY_TEST_RANSOMWARE");

                    Assert(tamperEvt.Wait(3000), "HoneyFileManager did not alert when honey-file was modified");
                    AssertEqual(pdfPath, tamperedFile, "Tampered honey-file path");

                    mgr.CleanUp();

                    // Unmodified docx should be deleted; modified pdf preserved for forensics
                    Assert(!File.Exists(docxPath), "Unmodified honey-file should be removed on CleanUp");
                    Assert(File.Exists(pdfPath), "Modified honey-file should be preserved for forensics");
                }
            }
            finally
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
            }
        }

        private static void TestDummyPortListener()
        {
            // Find an available ephemeral loopback port
            int freePort;
            var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            freePort = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();

            int alertedPort = 0;
            string alertedCaller = null;
            var probedEvt = new ManualResetEventSlim(false);

            using (var mgr = new DummyPortListenerManager((port, label, caller) =>
            {
                alertedPort = port;
                alertedCaller = caller?.Summary;
                probedEvt.Set();
            }, alertCooldownSeconds: 0))
            {
                mgr.Start(new[]
                {
                    new DummyPortEntry { Port = freePort, Label = "Test Cuckoo Agent", Enabled = true }
                });
                Assert(mgr.ActiveListenerCount == 1, "DummyPortListener should bind 1 port");

                try
                {
                    using (var client = new TcpClient())
                    {
                        client.Connect(IPAddress.Loopback, freePort);
                        Assert(probedEvt.Wait(3000), "DummyPortListener did not alert on loopback connection");
                    }

                    Assert(alertedPort == freePort, $"Expected alerted port {freePort}, got {alertedPort}");
                    int myPid = Process.GetCurrentProcess().Id;
                    Assert(alertedCaller != null && alertedCaller.Contains(myPid.ToString()),
                        $"Expected caller info to contain our PID {myPid}, got '{alertedCaller}'");
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AccessDenied)
                {
                    Console.Write("(loopback client socket blocked by sandbox; listener bind verified) ");
                }
            }
        }

        private static void TestSuppressionStore()
        {
            string tempFile = Path.Combine(Path.GetTempPath(), "VacSuppress_" + Guid.NewGuid().ToString("N") + ".json");
            try
            {
                var store = new SuppressionStore(tempFile);
                Assert(!store.IsSuppressed(NotificationEventTypes.GoatKilled, "Chupacabra.exe", "Wireshark.exe"),
                    "Rule should not exist initially");

                var added = store.AddRule(NotificationEventTypes.GoatKilled, "Chupacabra.exe", "Wireshark.exe");
                Assert(store.IsSuppressed(NotificationEventTypes.GoatKilled, @"C:\Tools\Chupacabra.exe", "Wireshark.exe"),
                    "Rule should match same actor basename & target");
                Assert(!store.IsSuppressed(NotificationEventTypes.GoatKilled, "Other.exe", "Wireshark.exe"),
                    "Rule should not match different actor");

                // Reload from disk to verify persistence
                var reloaded = new SuppressionStore(tempFile);
                Assert(reloaded.GetRules().Count == 1, "Expected 1 persisted rule");
                Assert(reloaded.IsSuppressed(NotificationEventTypes.GoatKilled, "Chupacabra.exe", "Wireshark.exe"),
                    "Reloaded store should still suppress matching alert");

                Assert(reloaded.RemoveRule(added.Id), "RemoveRule should succeed");
                Assert(!reloaded.IsSuppressed(NotificationEventTypes.GoatKilled, "Chupacabra.exe", "Wireshark.exe"),
                    "Removed rule should no longer suppress");
            }
            finally
            {
                if (File.Exists(tempFile)) File.Delete(tempFile);
            }
        }

        private static void TestToastActionsAndIcons()
        {
            string iconsDir = Path.Combine(Path.GetTempPath(), "VacIcons_" + Guid.NewGuid().ToString("N"));
            try
            {
                var uris = VaccinationNotifier.ToastIconGenerator.EnsureIcons(iconsDir);
                Assert(File.Exists(Path.Combine(iconsDir, "suspend.png")), "suspend.png should be generated");
                Assert(File.Exists(Path.Combine(iconsDir, "terminate.png")), "terminate.png should be generated");
                Assert(File.Exists(Path.Combine(iconsDir, "info.png")), "info.png should be generated");
                Assert(File.Exists(Path.Combine(iconsDir, "suppress.png")), "suppress.png should be generated");
                Assert(File.Exists(Path.Combine(iconsDir, "isolate.png")), "isolate.png should be generated");
                Assert(File.Exists(Path.Combine(iconsDir, "folder.png")), "folder.png should be generated");
                Assert(File.Exists(Path.Combine(iconsDir, "restore.png")), "restore.png should be generated");
                Assert(File.Exists(Path.Combine(iconsDir, "restart.png")), "restart.png should be generated");
                Assert(File.Exists(Path.Combine(iconsDir, "logs.png")), "logs.png should be generated");
                Assert(File.Exists(Path.Combine(iconsDir, "shadows.png")), "shadows.png should be generated");

                var buttons = new List<VaccinationNotifier.ToastActionButton>
                {
                    new VaccinationNotifier.ToastActionButton { Content = "Suspend", Arguments = "action=suspend&pid=1234", ImageUri = uris.SuspendUri },
                    new VaccinationNotifier.ToastActionButton { Content = "Terminate", Arguments = "action=terminate&pid=1234", ImageUri = uris.TerminateUri },
                    new VaccinationNotifier.ToastActionButton { Content = "VT", Arguments = "action=info&pid=1234", ImageUri = uris.InfoUri },
                    new VaccinationNotifier.ToastActionButton { Content = "Don't Show", Arguments = "action=suppress&pid=1234", ImageUri = uris.SuppressUri }
                };

                string xml = VaccinationNotifier.ToastSender.BuildToastXml(
                    "Vaccination Alert", "Wireshark.exe killed", "Killer: test.exe", buttons, "action=info&pid=1234", isUrgent: true);

                Assert(xml.Contains("content=\"Suspend\"") && xml.Contains("suspend.png"), "Suspend button & icon missing");
                Assert(xml.Contains("content=\"Terminate\"") && xml.Contains("terminate.png"), "Terminate button & icon missing");
                Assert(xml.Contains("content=\"VT\"") && xml.Contains("info.png"), "VT button & icon missing");
                Assert(xml.Contains("content=\"Don&apos;t Show\"") && xml.Contains("suppress.png"), "Don't Show button & icon missing");
            }
            finally
            {
                if (Directory.Exists(iconsDir)) Directory.Delete(iconsDir, true);
            }
        }

        private static void TestServiceInstallAndUninstall()
        {
            // Verify InstallDirectory uses standard ProgramFiles environment variable
            string programFiles = Environment.GetEnvironmentVariable("ProgramFiles");
            Assert(!string.IsNullOrWhiteSpace(programFiles), "ProgramFiles environment variable should be set");
            string expectedInstallDir = Path.Combine(programFiles, VaccinePaths.ServiceName);
            AssertEqual(expectedInstallDir, VaccinePaths.InstallDirectory, "VaccinePaths.InstallDirectory");

            // Verify CLI argument parsing
            Assert(ServiceInstallManager.ParseAction(new[] { "-Install" }) == ServiceCliAction.Install, "-Install should parse as Install");
            Assert(ServiceInstallManager.ParseAction(new[] { "-install" }) == ServiceCliAction.Install, "-install should be case-insensitive");
            Assert(ServiceInstallManager.ParseAction(new[] { "--install" }) == ServiceCliAction.Install, "--install should parse as Install");
            Assert(ServiceInstallManager.ParseAction(new[] { "-Uninstall" }) == ServiceCliAction.Uninstall, "-Uninstall should parse as Uninstall");
            Assert(ServiceInstallManager.ParseAction(new[] { "-uninstall" }) == ServiceCliAction.Uninstall, "-uninstall should be case-insensitive");
            Assert(ServiceInstallManager.ParseAction(new[] { "--uninstall" }) == ServiceCliAction.Uninstall, "--uninstall should parse as Uninstall");
            Assert(ServiceInstallManager.ParseAction(new[] { "--console" }) == ServiceCliAction.RunConsole, "--console should parse as RunConsole");
            Assert(ServiceInstallManager.ParseAction(new[] { "--help" }) == ServiceCliAction.Help, "--help should parse as Help");
            Assert(ServiceInstallManager.ParseAction(Array.Empty<string>()) == ServiceCliAction.RunDefault, "Empty args should parse as RunDefault");

            bool threwConflict = false;
            try { ServiceInstallManager.ParseAction(new[] { "-Install", "-Uninstall" }); }
            catch (ArgumentException) { threwConflict = true; }
            Assert(threwConflict, "Passing both -Install and -Uninstall should throw ArgumentException");

            // Verify SCM binary path quoting for paths containing spaces
            string sampleInstalledExe = Path.Combine(expectedInstallDir, "VaccinationService.exe");
            AssertEqual("\"" + sampleInstalledExe + "\"",
                ServiceInstallManager.BuildServiceBinaryPath(sampleInstalledExe),
                "Quoted SCM binary path");

            // Verify copying local files to an install directory and deleting all files on uninstall
            string tempRoot = Path.Combine(Path.GetTempPath(), "VacInstallTest_" + Guid.NewGuid().ToString("N"));
            string sourceDir = Path.Combine(tempRoot, "BuildOutput");
            string installDir = Path.Combine(tempRoot, "Program Files", "VaccinationService");
            Directory.CreateDirectory(sourceDir);

            try
            {
                File.WriteAllText(Path.Combine(sourceDir, "VaccinationService.exe"), "EXE_PAYLOAD");
                File.WriteAllText(Path.Combine(sourceDir, "VaccinationService.exe.config"), "<configuration />");
                File.WriteAllText(Path.Combine(sourceDir, "VaccinationCommon.dll"), "DLL_PAYLOAD");
                File.WriteAllText(Path.Combine(sourceDir, "GoatExe.exe"), "GOAT_PAYLOAD");

                string installedExe = ServiceInstallManager.CopyLocalFilesToInstallDirectory(
                    sourceDir,
                    installDir,
                    "VaccinationService.exe",
                    out int copiedCount);

                Assert(copiedCount == 4, $"Expected 4 files copied, got {copiedCount}");
                AssertEqual(Path.Combine(installDir, "VaccinationService.exe"), installedExe, "Installed exe path");
                Assert(File.Exists(Path.Combine(installDir, "VaccinationService.exe")), "Service exe should exist in install dir");
                Assert(File.Exists(Path.Combine(installDir, "VaccinationService.exe.config")), "Config should exist in install dir");
                Assert(File.Exists(Path.Combine(installDir, "VaccinationCommon.dll")), "Common DLL should exist in install dir");
                Assert(File.Exists(Path.Combine(installDir, "GoatExe.exe")), "GoatExe should exist in install dir");

                // Re-running copy from installDir to installDir should succeed without error
                string sameDirExe = ServiceInstallManager.CopyLocalFilesToInstallDirectory(
                    installDir,
                    installDir,
                    "VaccinationService.exe",
                    out int sameDirCopied);
                Assert(sameDirCopied == 0, $"Expected 0 files copied when source == installDir, got {sameDirCopied}");
                AssertEqual(installedExe, sameDirExe, "Same-dir installed exe path");

                // Mark a file ReadOnly to ensure uninstall handles read-only files cleanly
                File.SetAttributes(Path.Combine(installDir, "VaccinationCommon.dll"), FileAttributes.ReadOnly);

                // Verify Uninstall removes all files and the install directory
                int removedCount = ServiceInstallManager.RemoveInstallDirectoryFiles(
                    installDir,
                    Path.Combine(sourceDir, "VaccinationService.exe"),
                    scheduleDeferredCleanupIfLocked: false,
                    out bool deferred);

                Assert(!deferred, "Deferred cleanup should not be needed when running outside install dir");
                Assert(removedCount == 4, $"Expected 4 files removed, got {removedCount}");
                Assert(!Directory.Exists(installDir), "Install directory should be removed after uninstall");

                // Safety guardrail: refusing to delete ProgramFiles root
                bool threwRootGuard = false;
                try
                {
                    ServiceInstallManager.RemoveInstallDirectoryFiles(programFiles, null, false, out _);
                }
                catch (InvalidOperationException)
                {
                    threwRootGuard = true;
                }
                Assert(threwRootGuard, "RemoveInstallDirectoryFiles must refuse to delete ProgramFiles root");
            }
            finally
            {
                for (int i = 0; i < 5 && Directory.Exists(tempRoot); i++)
                {
                    try { Directory.Delete(tempRoot, true); break; }
                    catch { Thread.Sleep(100); }
                }
            }
        }

        private static void TestProcessForensics(string goatTemplate)
        {
            // Verify critical system process safeguard
            Assert(ProcessForensicsService.IsProtectedSystemProcess(4, "System"), "PID 4 System must be protected");
            Assert(ProcessForensicsService.IsProtectedSystemProcess(9999, "lsass.exe"), "lsass.exe must be protected");
            Assert(ProcessForensicsService.IsProtectedSystemProcess(9999, "csrss.exe"), "csrss.exe must be protected");
            Assert(ProcessForensicsService.IsProtectedSystemProcess(9999, "VaccinationService.exe"), "VaccinationService.exe must be protected");
            Assert(!ProcessForensicsService.IsProtectedSystemProcess(9999, "malware_sample.exe"), "Non-system exe should not be protected");

            string tempDir = Path.Combine(Path.GetTempPath(), "VacForensics_" + Guid.NewGuid().ToString("N"));
            string dumpsDir = Path.Combine(tempDir, "Dumps");
            Directory.CreateDirectory(tempDir);
            Process target = null;

            try
            {
                string sampleExe = Path.Combine(tempDir, "TestSuspect.exe");
                File.Copy(goatTemplate, sampleExe, overwrite: true);

                target = Process.Start(new ProcessStartInfo
                {
                    FileName = sampleExe,
                    UseShellExecute = false,
                    CreateNoWindow = true
                });
                Assert(target != null, "Failed to start test suspect process");
                Thread.Sleep(250);

                // 1. InspectProcess: verify SHA-256, Process Tree, Modules, Risk Indicators, Hook Scan, Memory Hex Dump
                var report = ProcessForensicsService.InspectProcess(target.Id, sampleExe);
                Assert(report.Pid == target.Id, "Inspected PID mismatch");
                Assert(report.IsStillRunning, "Target process should be reported as running");
                Assert(!string.IsNullOrWhiteSpace(report.Sha256) && report.Sha256.Length == 64, "SHA-256 should be 64 hex chars");
                Assert(report.ProcessTree.Count >= 1, "Process tree should include at least the target process");
                Assert(report.Modules.Count >= 1, "Loaded modules list should not be empty");
                Assert(report.RiskIndicators.Count >= 1, "Risk indicators should be populated");
                Assert(report.PeSections != null && report.PeSections.Count >= 1, "PE sections should be parsed");
                Assert(report.HookScanExecuted && report.HookScanModuleCount >= 1, "Hook scan should execute on running process");
                foreach (var mem in report.MemoryAnomalies)
                {
                    Assert(!string.IsNullOrEmpty(mem.StartingBytesHex), $"Memory anomaly at {mem.BaseAddressHex} should include starting hex bytes");
                }

                // 2. SuspendAndDumpProcess: freeze process and verify valid MDMP minidump written
                var dumpRes = ProcessForensicsService.SuspendAndDumpProcess(target.Id, dumpsDir);
                Assert(dumpRes.Item1, "SuspendAndDumpProcess failed: " + dumpRes.Item3);
                Assert(!string.IsNullOrEmpty(dumpRes.Item2) && File.Exists(dumpRes.Item2), "Dump file should exist on disk");

                byte[] header = new byte[4];
                using (var fs = File.OpenRead(dumpRes.Item2))
                {
                    Assert(fs.Read(header, 0, 4) == 4, "Dump file too small");
                }
                AssertEqual("MDMP", Encoding.ASCII.GetString(header), "MiniDump magic header");

                // 3. TerminateProcessByPid: verify clean termination
                var termRes = ProcessForensicsService.TerminateProcessByPid(target.Id);
                Assert(termRes.Item1, "TerminateProcessByPid failed: " + termRes.Item2);
                Assert(target.WaitForExit(3000), "Target process should have exited after TerminateProcessByPid");
            }
            finally
            {
                if (target != null)
                {
                    try { if (!target.HasExited) target.Kill(); target.WaitForExit(2000); } catch { }
                    target.Dispose();
                }
                for (int i = 0; i < 5 && Directory.Exists(tempDir); i++)
                {
                    try { Directory.Delete(tempDir, true); break; }
                    catch { Thread.Sleep(150); }
                }
            }
        }

        private static void TestPeForensicAnalysisAndStrings()
        {
            // Craft a minimal valid PE32+ image in memory with suspicious traits:
            //   - Blanked TimeDateStamp (0x00000000)
            //   - Section 0: "UPX0" with VirtualSize=65536, RawSize=0, RWX (packer + virtual/raw mismatch + RWX)
            //   - Section 1: ".text" with CodeView RSDS Debug Directory pointing to a PDB path,
            //                plus embedded ASCII and UTF-16LE Unicode strings
            byte[] pe = new byte[0x1200];
            pe[0] = 0x4D; pe[1] = 0x5A; // MZ
            BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C); // e_lfanew = 0x80

            int peOff = 0x80;
            pe[peOff] = 0x50; pe[peOff + 1] = 0x45; // PE\0\0
            BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, peOff + 4); // Machine = AMD64
            BitConverter.GetBytes((ushort)2).CopyTo(pe, peOff + 6);      // NumberOfSections = 2
            BitConverter.GetBytes(0u).CopyTo(pe, peOff + 8);             // TimeDateStamp = 0 (blanked!)
            BitConverter.GetBytes((ushort)240).CopyTo(pe, peOff + 20);   // SizeOfOptionalHeader = 240 (PE32+)
            BitConverter.GetBytes((ushort)0x0022).CopyTo(pe, peOff + 22);// Executable image

            int optOff = peOff + 24;
            BitConverter.GetBytes((ushort)0x20B).CopyTo(pe, optOff);      // Magic = PE32+
            BitConverter.GetBytes(0x11000u).CopyTo(pe, optOff + 16);      // AddressOfEntryPoint = 0x11000 (.text)
            BitConverter.GetBytes(0x20000u).CopyTo(pe, optOff + 56);      // SizeOfImage
            BitConverter.GetBytes(0x400u).CopyTo(pe, optOff + 60);        // SizeOfHeaders
            BitConverter.GetBytes(16u).CopyTo(pe, optOff + 108);          // NumberOfRvaAndSizes = 16

            // DataDirectory[6] (Debug) -> RVA 0x11000 (file offset 0x400), Size 28
            int debugDirEntry = optOff + 112 + (6 * 8);
            BitConverter.GetBytes(0x11000u).CopyTo(pe, debugDirEntry);
            BitConverter.GetBytes(28u).CopyTo(pe, debugDirEntry + 4);

            // Section 0: UPX0 (VirtualSize=65536, RawSize=0, RWX)
            int sec0 = optOff + 240;
            Encoding.ASCII.GetBytes("UPX0").CopyTo(pe, sec0);
            BitConverter.GetBytes(0x10000u).CopyTo(pe, sec0 + 8);         // VirtualSize = 65536
            BitConverter.GetBytes(0x1000u).CopyTo(pe, sec0 + 12);         // VirtualAddress = 0x1000
            BitConverter.GetBytes(0u).CopyTo(pe, sec0 + 16);              // SizeOfRawData = 0
            BitConverter.GetBytes(0u).CopyTo(pe, sec0 + 20);              // PointerToRawData = 0
            BitConverter.GetBytes(0xE0000080u).CopyTo(pe, sec0 + 36);     // R | W | X

            // Section 1: .text (VirtualSize=0x1000, VirtualAddress=0x11000, RawSize=0xE00, RawPtr=0x400, R-X)
            int sec1 = sec0 + 40;
            Encoding.ASCII.GetBytes(".text").CopyTo(pe, sec1);
            BitConverter.GetBytes(0x1000u).CopyTo(pe, sec1 + 8);
            BitConverter.GetBytes(0x11000u).CopyTo(pe, sec1 + 12);
            BitConverter.GetBytes(0xE00u).CopyTo(pe, sec1 + 16);
            BitConverter.GetBytes(0x400u).CopyTo(pe, sec1 + 20);
            BitConverter.GetBytes(0x60000020u).CopyTo(pe, sec1 + 36);     // R | X

            // IMAGE_DEBUG_DIRECTORY at file offset 0x400 (RVA 0x11000)
            string expectedPdb = "D:\\Builds\\TestSample." + "pdb";
            byte[] pdbBytes = Encoding.UTF8.GetBytes(expectedPdb + "\0");
            int cvFileOff = 0x440;
            BitConverter.GetBytes(2u).CopyTo(pe, 0x400 + 12);                       // Type = CODEVIEW (2)
            BitConverter.GetBytes((uint)(24 + pdbBytes.Length)).CopyTo(pe, 0x400 + 16);
            BitConverter.GetBytes(0x11040u).CopyTo(pe, 0x400 + 20);                 // AddressOfRawData
            BitConverter.GetBytes((uint)cvFileOff).CopyTo(pe, 0x400 + 24);          // PointerToRawData

            // CodeView RSDS record at 0x440
            BitConverter.GetBytes(0x53445352u).CopyTo(pe, cvFileOff);               // 'R','S','D','S'
            pdbBytes.CopyTo(pe, cvFileOff + 24);

            // Embed distinct ASCII and UTF-16LE Unicode strings
            Encoding.ASCII.GetBytes("SuspiciousC2Endpoint_ASCII_99").CopyTo(pe, 0x600);
            Encoding.Unicode.GetBytes("SuspiciousPayload_UNICODE_77").CopyTo(pe, 0x700);

            var analysis = PeForensicAnalyzer.AnalyzeBytes(pe);
            Assert(analysis.IsValidPe, "Crafted PE32+ should parse as valid PE");
            AssertEqual("PE32+ (x64)", analysis.Architecture, "PE Architecture");
            AssertEqual(expectedPdb, analysis.PdbPath, "Extracted PDB path");
            Assert(analysis.Sections.Count == 2, $"Expected 2 PE sections, got {analysis.Sections.Count}");
            Assert(analysis.Anomalies.Exists(a => a.IndexOf("Blanked-out compile timestamp", StringComparison.OrdinalIgnoreCase) >= 0),
                "Expected blanked compile timestamp anomaly");
            Assert(analysis.Anomalies.Exists(a => a.IndexOf("0 physical raw bytes", StringComparison.OrdinalIgnoreCase) >= 0),
                "Expected virtual vs physical raw size mismatch anomaly");
            Assert(analysis.Anomalies.Exists(a => a.IndexOf("WRITABLE and EXECUTABLE", StringComparison.OrdinalIgnoreCase) >= 0),
                "Expected RWX section header anomaly");
            Assert(analysis.Anomalies.Exists(a => a.IndexOf("UPX0", StringComparison.OrdinalIgnoreCase) >= 0),
                "Expected packer section name anomaly");

            // Verify ASCII & Unicode string extraction
            var strings = PeForensicAnalyzer.ExtractStringsFromBytes(pe, minLength: 4);
            Assert(strings.Exists(s => !s.IsUnicode && s.Value.Contains("SuspiciousC2Endpoint_ASCII_99")),
                "ASCII string should be extracted");
            Assert(strings.Exists(s => s.IsUnicode && s.Value.Contains("SuspiciousPayload_UNICODE_77")),
                "UTF-16LE Unicode string should be extracted");

            // Verify memory classification & hex dump formatter
            string peHint = PeForensicAnalyzer.ClassifyMemoryBytes(pe, pe.Length);
            Assert(peHint != null && peHint.Contains("PE Image"), $"Expected PE Image hint, got '{peHint}'");
            string hexCompact = PeForensicAnalyzer.BytesToCompactHex(pe, 64);
            string dump = PeForensicAnalyzer.FormatHexDumpFromHexString(hexCompact, "0x0000000010000000");
            Assert(dump.Contains("4D 5A") && dump.Contains("|MZ"), "Hex dump should show MZ bytes and ASCII sidebar");
        }

        private static void TestLiveHookScannerAndMemoryHexDump()
        {
            const uint MEM_COMMIT = 0x1000;
            const uint MEM_RESERVE = 0x2000;
            const uint MEM_RELEASE = 0x8000;
            const uint PAGE_EXECUTE_READWRITE = 0x40;

            int selfPid = Process.GetCurrentProcess().Id;

            // 1. Allocate a private RWX page containing a synthetic MZ + PE\0\0 header and verify hex dump + PE detection
            IntPtr rwxMem = VirtualAlloc(IntPtr.Zero, (UIntPtr)4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            Assert(rwxMem != IntPtr.Zero, "VirtualAlloc RWX test page failed");

            IntPtr hWinHttp = LoadLibraryW("winhttp.dll");
            IntPtr fnAddr = hWinHttp != IntPtr.Zero ? GetProcAddress(hWinHttp, "WinHttpCheckPlatform") : IntPtr.Zero;
            byte[] origPrologue = new byte[5];
            bool patchedFn = false;
            uint oldProt = 0;

            try
            {
                byte[] fakePe = new byte[256];
                fakePe[0] = 0x4D; fakePe[1] = 0x5A; // MZ
                BitConverter.GetBytes(0x80).CopyTo(fakePe, 0x3C);
                Encoding.ASCII.GetBytes("This program cannot be run in DOS mode").CopyTo(fakePe, 0x4E);
                fakePe[0x80] = 0x50; fakePe[0x81] = 0x45; // PE\0\0
                Marshal.Copy(fakePe, 0, rwxMem, fakePe.Length);

                // 2. Temporarily apply a real 5-byte inline JMP hook (E9 00 00 00 00) to winhttp.dll!WinHttpCheckPlatform
                if (fnAddr != IntPtr.Zero)
                {
                    Marshal.Copy(fnAddr, origPrologue, 0, 5);
                    if (VirtualProtect(fnAddr, (UIntPtr)16, PAGE_EXECUTE_READWRITE, out oldProt))
                    {
                        byte[] hookBytes = { 0xE9, 0x00, 0x00, 0x00, 0x00 };
                        Marshal.Copy(hookBytes, 0, fnAddr, 5);
                        patchedFn = true;
                    }
                }

                var info = ProcessForensicsService.InspectProcess(selfPid, System.Reflection.Assembly.GetExecutingAssembly().Location);
                Assert(info.HookScanExecuted, "Hook scan should have executed");

                if (patchedFn)
                {
                    bool foundInlineHook = info.DetectedHooks.Exists(h =>
                        string.Equals(h.ModuleName, "winhttp.dll", StringComparison.OrdinalIgnoreCase) &&
                        h.FunctionName.IndexOf("WinHttpCheckPlatform", StringComparison.OrdinalIgnoreCase) >= 0 &&
                        h.HookType.Contains("Inline Hook"));
                    Assert(foundInlineHook, "ProcessHookScanner did not detect the inline JMP hook placed on winhttp.dll!WinHttpCheckPlatform");
                    Assert(info.RiskIndicators.Exists(r => r.StartsWith("[HIGH]") && r.Contains("hook(s)")),
                        "RiskIndicators should include [HIGH] hook indicator when inline hook is detected");
                }

                // Verify at least one RWX anomaly has starting hex bytes captured (and our MZ/PE page if within scan cap)
                Assert(info.MemoryAnomalies.Count > 0, "Expected at least one RWX memory anomaly");
                Assert(info.MemoryAnomalies.Exists(m => !string.IsNullOrEmpty(m.StartingBytesHex)),
                    "Memory anomalies must capture StartingBytesHex");
            }
            finally
            {
                if (patchedFn && fnAddr != IntPtr.Zero)
                {
                    Marshal.Copy(origPrologue, 0, fnAddr, 5);
                    VirtualProtect(fnAddr, (UIntPtr)16, oldProt, out _);
                }
                if (rwxMem != IntPtr.Zero)
                {
                    VirtualFree(rwxMem, UIntPtr.Zero, MEM_RELEASE);
                }
            }
        }

        private static void TestProcessInfoFormIconAndTabs()
        {
            string expectedPdb = "C:\\Symbols\\SampleMalware." + "pdb";
            var sampleInfo = new ProcessForensicInfo
            {
                Pid = 12345,
                ParentPid = 4321,
                ProcessName = "suspect.exe",
                IsStillRunning = true,
                Sha256 = new string('a', 64),
                PdbPath = expectedPdb,
                PeArchitecture = "PE32+ (x64)",
                PeCompileTimestampUtc = "0x00000000 (Blanked / Zeroed)",
                HookScanExecuted = true,
                HookScanModuleCount = 12,
                RiskIndicators = new List<string>
                {
                    "[HIGH] PE Header: Blanked-out compile timestamp (0x00000000)",
                    "[HIGH] 1 in-memory hook(s) / patch(es) detected (pe-sieve scan): Inline Hook in ntdll.dll!EtwEventWrite"
                },
                DetectedHooks = new List<HookFindingInfo>
                {
                    new HookFindingInfo
                    {
                        ModuleName = "ntdll.dll",
                        FunctionName = "EtwEventWrite",
                        HookType = "Function Patch (Early RET / Bypass)",
                        AddressHex = "0x7FF000123456",
                        OriginalBytesHex = "4C 8B DC 48 83 EC 58",
                        PatchedBytesHex = "C3 8B DC 48 83 EC 58",
                        Details = "Function Patch (Early RET / Bypass) detected in ntdll.dll!EtwEventWrite"
                    }
                },
                MemoryAnomalies = new List<MemoryAnomalyInfo>
                {
                    new MemoryAnomalyInfo
                    {
                        BaseAddressHex = "0x000001A200000000",
                        RegionSize = 65536,
                        MemoryType = "MEM_PRIVATE",
                        Protection = "PAGE_EXECUTE_READWRITE (RWX)",
                        Reason = "[PE Image (MZ + PE\\0\\0 header)] RWX private memory",
                        StartingBytesHex = "4D5A90000300000004000000FFFF0000",
                        DetectedContentHint = "PE Image (MZ + PE\\0\\0 header)"
                    }
                },
                FallbackStrings = new List<PeStringEntry>
                {
                    new PeStringEntry { FileOffset = 0x100, IsUnicode = false, Value = "http://example.invalid/beacon" },
                    new PeStringEntry { FileOffset = 0x200, IsUnicode = true, Value = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" }
                }
            };

            using (var form = new VaccinationNotifier.ProcessInfoForm(sampleInfo, null, null))
            {
                Assert(form.Icon != null, "ProcessInfoForm must have a non-null window Icon");
                Assert(form.ShowIcon, "ProcessInfoForm.ShowIcon must be true");

                string overview = form.BuildOverviewText();
                Assert(overview.Contains(expectedPdb), "Overview tab text must include PDB path");
                Assert(overview.Contains("EtwEventWrite"), "Overview tab text must include detected hook details");

                // Verify tab pages include Overview, Memory / Injection Scan, and Strings
                var tabControl = FindControlRecursive<System.Windows.Forms.TabControl>(form);
                Assert(tabControl != null, "ProcessInfoForm should contain a TabControl");
                var tabTitles = new List<string>();
                foreach (System.Windows.Forms.TabPage page in tabControl.TabPages)
                    tabTitles.Add(page.Text);

                Assert(tabTitles.Exists(t => t.StartsWith("Overview", StringComparison.Ordinal)), "Overview tab missing");
                Assert(tabTitles.Exists(t => t.StartsWith("Memory / Injection Scan", StringComparison.Ordinal)), "Memory / Injection Scan tab missing");
                Assert(tabTitles.Exists(t => t.StartsWith("Strings", StringComparison.Ordinal)), "Strings tab missing");
            }
        }

        private static T FindControlRecursive<T>(System.Windows.Forms.Control root) where T : System.Windows.Forms.Control
        {
            if (root is T match) return match;
            foreach (System.Windows.Forms.Control child in root.Controls)
            {
                var found = FindControlRecursive<T>(child);
                if (found != null) return found;
            }
            return null;
        }

        private static void TestCliScanByPidAndPeFile(string goatTemplate)
        {
            // 1. Verify ScanCliOptions argument parsing
            var pidOpts = ScanCliOptions.Parse(new[] { "--scan-pid", "4242", "--json" });
            Assert(pidOpts.IsScanRequested && pidOpts.TargetPid == 4242 && pidOpts.OutputJson && pidOpts.TargetFilePath == null,
                "--scan-pid 4242 --json parsing failed");

            var pidInline = ScanCliOptions.Parse(new[] { "--pid=1337", "--no-service" });
            Assert(pidInline.TargetPid == 1337 && pidInline.BypassServiceIpc, "--pid=1337 --no-service parsing failed");

            var fileOpts = ScanCliOptions.Parse(new[] { "--scan-file", goatTemplate, "--gui" });
            Assert(fileOpts.IsScanRequested && fileOpts.TargetPid == null && fileOpts.LaunchGui,
                "--scan-file --gui parsing failed");
            AssertEqual(goatTemplate, fileOpts.TargetFilePath, "Parsed --scan-file path");

            var autoPid = ScanCliOptions.Parse(new[] { "--scan", "9876" });
            Assert(autoPid.TargetPid == 9876 && autoPid.TargetFilePath == null, "--scan <pid> auto-detect failed");

            var autoFile = ScanCliOptions.Parse(new[] { "--scan", goatTemplate });
            Assert(autoFile.TargetPid == null && string.Equals(autoFile.TargetFilePath, goatTemplate, StringComparison.OrdinalIgnoreCase),
                "--scan <file> auto-detect failed");

            // Invalid / conflicting CLI flags must throw ArgumentException
            bool threwBadPid = false;
            try { ScanCliOptions.Parse(new[] { "--scan-pid", "not_a_number" }); }
            catch (ArgumentException) { threwBadPid = true; }
            Assert(threwBadPid, "Non-numeric --scan-pid must throw ArgumentException");

            bool threwBoth = false;
            try { ScanCliOptions.Parse(new[] { "--scan-pid", "1234", "--scan-file", goatTemplate }); }
            catch (ArgumentException) { threwBoth = true; }
            Assert(threwBoth, "Combining --scan-pid and --scan-file must throw ArgumentException");

            // Verify ServiceInstallManager.ParseAction recognizes Scan and rejects Install+Scan
            Assert(ServiceInstallManager.ParseAction(new[] { "--scan-pid", "1234" }) == ServiceCliAction.Scan,
                "ServiceInstallManager should parse --scan-pid as Scan");
            Assert(ServiceInstallManager.ParseAction(new[] { "--scan-file", goatTemplate }) == ServiceCliAction.Scan,
                "ServiceInstallManager should parse --scan-file as Scan");

            bool threwInstallScan = false;
            try { ServiceInstallManager.ParseAction(new[] { "-Install", "--scan-pid", "1234" }); }
            catch (ArgumentException) { threwInstallScan = true; }
            Assert(threwInstallScan, "Combining -Install with --scan-pid must throw ArgumentException");

            // 2. Verify ProcessForensicsService.InspectFile + ProcessInfoForm static file mode
            var fileInfo = ProcessForensicsService.InspectFile(goatTemplate);
            Assert(fileInfo.Pid == 0 && !fileInfo.IsStillRunning, "Static file scan should have Pid=0 and IsStillRunning=false");
            Assert(!string.IsNullOrWhiteSpace(fileInfo.Sha256) && fileInfo.Sha256.Length == 64, "Static file scan must compute SHA-256");
            Assert(fileInfo.PeSections != null && fileInfo.PeSections.Count >= 1, "Static file scan must parse PE sections");
            Assert(fileInfo.RiskIndicators != null && fileInfo.RiskIndicators.Count >= 1, "Static file scan must compute RiskIndicators");

            using (var form = new VaccinationNotifier.ProcessInfoForm(fileInfo, null, null))
            {
                Assert(form.Text.Contains("PE File Investigation"), $"Expected static file title, got '{form.Text}'");
                string overview = form.BuildOverviewText();
                Assert(overview.Contains("Static PE File Scan"), "Overview should indicate static PE file scan mode");
                Assert(overview.Contains(fileInfo.Sha256), "Overview should display file SHA-256");
            }

            // 3. End-to-end CLI execution of VaccinationService.exe --scan-file and --scan-pid --json
            string svcExe = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "VaccinationService.exe");
            Assert(File.Exists(svcExe), $"VaccinationService.exe not found at '{svcExe}'");

            using (var pFile = Process.Start(new ProcessStartInfo
            {
                FileName = svcExe,
                Arguments = $"--scan-file \"{goatTemplate}\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            }))
            {
                string stdout = pFile.StandardOutput.ReadToEnd();
                Assert(pFile.WaitForExit(15000) && pFile.ExitCode == 0, "VaccinationService.exe --scan-file failed");
                Assert(stdout.Contains("Analyst Indicators") && stdout.Contains(fileInfo.Sha256) && stdout.Contains("PDB Path:"),
                    "CLI --scan-file output missing expected forensic report sections");
            }

            int selfPid = Process.GetCurrentProcess().Id;
            using (var pPid = Process.Start(new ProcessStartInfo
            {
                FileName = svcExe,
                Arguments = $"--scan-pid {selfPid} --json",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            }))
            {
                string stdout = pPid.StandardOutput.ReadToEnd();
                Assert(pPid.WaitForExit(20000) && pPid.ExitCode == 0, "VaccinationService.exe --scan-pid --json failed");
                Assert(stdout.Contains($"\"Pid\":{selfPid}") && stdout.Contains("\"HookScanExecuted\":true"),
                    "CLI --scan-pid --json output missing expected PID and hook scan JSON fields");
            }
        }

        private static void TestEndToEndService(string goatTemplate)
        {
            string tempRoot = Path.Combine(Path.GetTempPath(), "VacE2E_" + Guid.NewGuid().ToString("N"));
            string binDir = Path.Combine(tempRoot, "Binaries");
            string logDir = Path.Combine(tempRoot, "Logs");
            string honeyDir = Path.Combine(tempRoot, "Docs");
            Directory.CreateDirectory(honeyDir);

            string decoyFile = Path.Combine(tempRoot, "INTERNAL", "__empty");
            string pipeName = @"LOCAL\VacTestPipe_" + Guid.NewGuid().ToString("N");
            string uniqueSuffix = Guid.NewGuid().ToString("N").Substring(0, 6);

            var config = new VaccineConfig
            {
                BinariesDirectory = binDir,
                LogsDirectory = logDir,
                LaunchInUserSession = false,
                AutoRespawnKilledGoats = true,
                RespawnDelayMs = 300,
                HealthCheckIntervalMs = 5000,
                AlertCooldownSeconds = 0,
                EnableDecoyFiles = true,
                DecoyFiles = new List<string> { decoyFile },
                EnableDecoyRegistryKeys = false,
                EnableDecoyMutexes = true,
                DecoyMutexes = new List<string> { @"Local\VacE2EMutex_" + uniqueSuffix },
                EnableDecoyPipes = false,
                EnableHoneyFiles = true,
                EnableHoneyFileSacl = false,
                HoneyFileDirectories = new List<string> { honeyDir },
                HoneyFileNames = new List<string> { "!_00_canary_e2e.pdf" },
                EnableDummyPorts = false,
                EnableEtwKillerMonitor = false,
                Goats = new List<GoatProfile>
                {
                    new GoatProfile
                    {
                        ExecutableName = "Wireshark.exe",
                        Subdirectory = "Wireshark",
                        Enabled = true,
                        WindowTitle = "The Wireshark Network Analyzer " + uniqueSuffix,
                        WindowClass = "Qt5QWindowIcon_" + uniqueSuffix,
                        FileDescription = "Wireshark",
                        ProductName = "Wireshark",
                        CompanyName = "The Wireshark developer community",
                        FileVersion = "4.2.5.0",
                        ProductVersion = "4.2.5",
                        OriginalFilename = "Wireshark.exe",
                        InternalName = "Wireshark",
                        IconAccentHex = "#1679A7"
                    },
                    new GoatProfile
                    {
                        ExecutableName = "ollydbg.exe",
                        Subdirectory = "OllyDbg",
                        Enabled = true,
                        WindowTitle = "OllyDbg " + uniqueSuffix,
                        WindowClass = "OLLYDBG_" + uniqueSuffix,
                        FileDescription = "OllyDbg",
                        ProductName = "OllyDbg",
                        CompanyName = "Oleh Yuschuk",
                        FileVersion = "2.0.1.0",
                        ProductVersion = "2.01",
                        OriginalFilename = "ollydbg.exe",
                        InternalName = "ollydbg",
                        IconAccentHex = "#C49A00"
                    }
                }
            };

            var receivedEvents = new ConcurrentQueue<NotificationEvent>();
            var cts = new CancellationTokenSource();
            Task clientTask = null;
            VaccineController controller = null;
            StreamWriter clientWriter = null;

            try
            {
                controller = new VaccineController(config, goatTemplate, pipeName);
                controller.RealStart(Array.Empty<string>());

                Assert(controller.ActiveGoatCount == 2, $"Expected 2 active goats, got {controller.ActiveGoatCount}");
                Assert(File.Exists(decoyFile), "Decoy file should have been deployed");

                // Verify realistic subdirectory deployment & stamped PE metadata
                string deployedWireshark = Path.Combine(binDir, "Wireshark", "Wireshark.exe");
                Assert(File.Exists(deployedWireshark), "Wireshark.exe should be deployed inside Binaries\\Wireshark\\");
                var fvi = FileVersionInfo.GetVersionInfo(deployedWireshark);
                AssertEqual("The Wireshark developer community", fvi.CompanyName, "Deployed Wireshark CompanyName");

                // Connect bidirectional pipe client
                var connectedEvent = new ManualResetEventSlim(false);
                Exception clientError = null;
                clientTask = Task.Run(async () =>
                {
                    try
                    {
                        using (var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
                        {
                            await client.ConnectAsync(5000, cts.Token);
                            using (var writer = new StreamWriter(client, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true })
                            using (var reader = new StreamReader(client, new UTF8Encoding(false), false, 1024, leaveOpen: true))
                            {
                                clientWriter = writer;
                                connectedEvent.Set();
                                while (!cts.IsCancellationRequested && client.IsConnected)
                                {
                                    string line = await reader.ReadLineAsync();
                                    if (line == null) break;
                                    var evt = NotificationEvent.FromJsonLine(line);
                                    if (evt != null) receivedEvents.Enqueue(evt);
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        clientError = ex;
                    }
                    finally
                    {
                        clientWriter = null;
                    }
                });

                Assert(connectedEvent.Wait(5000), "Pipe client failed to connect" + (clientError != null ? ": " + clientError : ""));

                var hello = WaitForEvent(receivedEvents, e => e.EventType == NotificationEventTypes.ServiceHello, 3000);
                Assert(hello != null && hello.ActiveGoatCount == 2 && !hello.IsPaused, "Invalid ServiceHello");

                // Verify stealth window exists via FindWindowW
                IntPtr wsHwnd = WaitForWindow(config.Goats[0].WindowClass, config.Goats[0].WindowTitle, 3000);
                Assert(wsHwnd != IntPtr.Zero, "Deployed Wireshark stealth window not found via FindWindowW");

                // Test external kill -> 3s Sysmon attribution wait -> GoatKilled alert -> auto-respawn
                int originalWsPid = controller.GetActiveGoatPids()["Wireshark.exe"];
                var killSw = Stopwatch.StartNew();
                using (var victim = Process.GetProcessById(originalWsPid))
                {
                    victim.Kill();
                    victim.WaitForExit(3000);
                }

                var killedEvt = WaitForEvent(
                    receivedEvents,
                    e => e.EventType == NotificationEventTypes.GoatKilled &&
                         string.Equals(e.ProcessName, "Wireshark.exe", StringComparison.OrdinalIgnoreCase),
                    8000);
                killSw.Stop();
                Assert(killedEvt != null && killedEvt.ProcessId == originalWsPid, "Did not receive expected GoatKilled event");
                Assert(killSw.ElapsedMilliseconds >= 2500,
                    $"Expected ~3s attribution delay before GoatKilled alert, got {killSw.ElapsedMilliseconds}ms");

                var respawnEvt = WaitForEvent(
                    receivedEvents,
                    e => e.EventType == NotificationEventTypes.GoatRespawned &&
                         string.Equals(e.ProcessName, "Wireshark.exe", StringComparison.OrdinalIgnoreCase),
                    5000);
                Assert(respawnEvt != null && respawnEvt.NewProcessId.HasValue && respawnEvt.NewProcessId.Value != originalWsPid,
                    "Wireshark.exe did not respawn with a new PID");

                // Test bidirectional Gaming / Pause Mode via IPC command
                clientWriter.WriteLine(new IpcCommand { Command = IpcCommandTypes.Pause, DurationMinutes = 60 }.ToJsonLine());
                var pausedEvt = WaitForEvent(receivedEvents, e => e.EventType == NotificationEventTypes.ServicePaused, 4000);
                Assert(pausedEvt != null && pausedEvt.IsPaused && controller.IsPaused, "Service did not enter Pause Mode");
                Assert(controller.ActiveGoatCount == 0, $"Expected 0 active goats while paused, got {controller.ActiveGoatCount}");

                // Ensure honey-file alerting still works while decoy processes are paused!
                string honeyPdf = Path.Combine(honeyDir, "!_00_canary_e2e.pdf");
                File.SetAttributes(honeyPdf, FileAttributes.Normal);
                File.WriteAllText(honeyPdf, "SIMULATED_RANSOMWARE");
                var honeyEvt = WaitForEvent(receivedEvents, e => e.EventType == NotificationEventTypes.HoneyFileTampered, 7000);
                Assert(honeyEvt != null, "Honey-file alert should still fire during Gaming / Pause Mode");

                // Test Resume via IPC command
                clientWriter.WriteLine(new IpcCommand { Command = IpcCommandTypes.Resume }.ToJsonLine());
                var resumedEvt = WaitForEvent(receivedEvents, e => e.EventType == NotificationEventTypes.ServiceResumed, 5000);
                Assert(resumedEvt != null && !resumedEvt.IsPaused && !controller.IsPaused, "Service did not resume");
                Assert(controller.ActiveGoatCount == 2, $"Expected 2 active goats after Resume, got {controller.ActiveGoatCount}");

                // Test DecoyFileTampered -> RestoreDecoyFile IPC command
                File.Delete(decoyFile);
                var decoyTamperEvt = WaitForEvent(receivedEvents, e => e.EventType == NotificationEventTypes.DecoyFileTampered, 7000);
                Assert(decoyTamperEvt != null, "Expected DecoyFileTampered IPC event after deleting sentinel file");
                clientWriter.WriteLine(new IpcCommand { Command = IpcCommandTypes.RestoreDecoyFile, TargetImagePath = decoyFile }.ToJsonLine());
                var restoreRes = WaitForEvent(receivedEvents, e => e.EventType == NotificationEventTypes.ActionResult && e.ActionSucceeded, 3000);
                Assert(restoreRes != null && File.Exists(decoyFile), "RestoreDecoyFile should recreate sentinel file");

                // Clean shutdown
                controller.CleanUp();
                var stopEvt = WaitForEvent(receivedEvents, e => e.EventType == NotificationEventTypes.ServiceStopping, 3000);
                Assert(stopEvt != null, "Did not receive ServiceStopping IPC event on CleanUp");
                Assert(controller.ActiveGoatCount == 0, "Expected 0 active goats after CleanUp");
                Assert(!File.Exists(deployedWireshark), "Wireshark.exe binary should be deleted on CleanUp");
            }
            finally
            {
                cts.Cancel();
                try { controller?.CleanUp(); controller?.Dispose(); } catch { }
                try { clientTask?.Wait(1000); } catch { }
                cts.Dispose();

                for (int i = 0; i < 5 && Directory.Exists(tempRoot); i++)
                {
                    try { Directory.Delete(tempRoot, true); break; }
                    catch { Thread.Sleep(200); }
                }
            }
        }

        private static NotificationEvent WaitForEvent(
            ConcurrentQueue<NotificationEvent> queue,
            Func<NotificationEvent, bool> predicate,
            int timeoutMs)
        {
            var sw = Stopwatch.StartNew();
            var stash = new List<NotificationEvent>();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                while (queue.TryDequeue(out var item))
                {
                    if (predicate(item))
                    {
                        foreach (var s in stash) queue.Enqueue(s);
                        return item;
                    }
                    stash.Add(item);
                }
                Thread.Sleep(50);
            }
            foreach (var s in stash) queue.Enqueue(s);
            return null;
        }

        private static IntPtr WaitForWindow(string className, string title, int timeoutMs)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                IntPtr h = FindWindowW(className, title);
                if (h != IntPtr.Zero) return h;
                Thread.Sleep(50);
            }
            return IntPtr.Zero;
        }

        private static string LocateGoatTemplate()
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string[] candidates =
            {
                Path.Combine(baseDir, "GoatExe.exe"),
                Path.GetFullPath(Path.Combine(baseDir, @"..\..\..\GoatExe\bin\Debug\GoatExe.exe")),
                Path.GetFullPath(Path.Combine(baseDir, @"..\..\..\GoatExe\bin\Release\GoatExe.exe"))
            };
            foreach (string c in candidates)
            {
                if (File.Exists(c)) return c;
            }
            throw new FileNotFoundException("Could not find built GoatExe.exe template.");
        }
    }
}
