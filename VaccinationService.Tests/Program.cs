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

                // 1. InspectProcess: verify SHA-256, Process Tree, Modules, Risk Indicators
                var report = ProcessForensicsService.InspectProcess(target.Id, sampleExe);
                Assert(report.Pid == target.Id, "Inspected PID mismatch");
                Assert(report.IsStillRunning, "Target process should be reported as running");
                Assert(!string.IsNullOrWhiteSpace(report.Sha256) && report.Sha256.Length == 64, "SHA-256 should be 64 hex chars");
                Assert(report.ProcessTree.Count >= 1, "Process tree should include at least the target process");
                Assert(report.Modules.Count >= 1, "Loaded modules list should not be empty");
                Assert(report.RiskIndicators.Count >= 1, "Risk indicators should be populated");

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
