using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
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
            RunTest("VersionResourceStamping", () => TestVersionResourceStamping(goatTemplate));
            RunTest("GoatExeStealthWindowImpersonation", () => TestGoatStealthWindow(goatTemplate));
            RunTest("EndToEndServiceKillAlertAndRespawn", () => TestEndToEndService(goatTemplate));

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

        private static void TestConfigRoundTrip()
        {
            var original = VaccineConfig.CreateDefault();
            Assert(original.Goats.Count >= 5, "Default config should include multiple goat profiles");
            string json = VaccineConfig.Serialize(original);
            var parsed = VaccineConfig.Deserialize(json);
            Assert(parsed.Goats.Count == original.Goats.Count, "Goat count mismatch after round-trip");
            AssertEqual(original.Goats[0].ExecutableName, parsed.Goats[0].ExecutableName, "First goat exe");
            AssertEqual(original.Goats[0].WindowTitle, parsed.Goats[0].WindowTitle, "First goat WindowTitle");
            AssertEqual(original.Goats[0].CompanyName, parsed.Goats[0].CompanyName, "First goat CompanyName");
        }

        private static void TestSecurityHelpers()
        {
            AssertEqual("Wireshark.exe", SecurityHelpers.ValidateExecutableName("Wireshark"), "Auto-append .exe");
            AssertEqual("ollydbg.exe", SecurityHelpers.ValidateExecutableName("ollydbg.exe"), "Keep .exe");

            bool threw = false;
            try { SecurityHelpers.ValidateExecutableName(@"..\evil.exe"); }
            catch (ArgumentException) { threw = true; }
            Assert(threw, "Path traversal executable name should be rejected");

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

        private static void TestVersionResourceStamping(string goatTemplate)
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
                    WindowTitle = "The Wireshark Network Analyzer",
                    WindowClass = "Qt5QWindowIcon",
                    FileDescription = "Wireshark",
                    ProductName = "Wireshark",
                    CompanyName = "The Wireshark developer community",
                    FileVersion = "4.2.5.0",
                    ProductVersion = "4.2.5",
                    OriginalFilename = "Wireshark.exe",
                    InternalName = "Wireshark",
                    LegalCopyright = "Copyright (C) 1998-2024 Gerald Combs and contributors."
                };

                VersionResourceWriter.StampVersionInfo(targetExe, profile);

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

                // Wait up to 5 seconds for the stealth window to appear via FindWindowW
                IntPtr hwnd = IntPtr.Zero;
                var sw = Stopwatch.StartNew();
                while (sw.ElapsedMilliseconds < 5000)
                {
                    hwnd = FindWindowW(uniqueClass, uniqueTitle);
                    if (hwnd != IntPtr.Zero) break;
                    Thread.Sleep(50);
                }

                Assert(hwnd != IntPtr.Zero, $"FindWindowW did not find window class='{uniqueClass}', title='{uniqueTitle}'");

                var titleBuf = new StringBuilder(256);
                GetWindowTextW(hwnd, titleBuf, titleBuf.Capacity);
                AssertEqual(uniqueTitle, titleBuf.ToString(), "GetWindowTextW");

                var classBuf = new StringBuilder(256);
                GetClassNameW(hwnd, classBuf, classBuf.Capacity);
                AssertEqual(uniqueClass, classBuf.ToString(), "GetClassNameW");

                Assert(IsWindowVisible(hwnd), "Stealth window should report IsWindowVisible == true");

                long exStyle = GetWindowExStyle(hwnd);
                Assert((exStyle & WS_EX_TOOLWINDOW) != 0, "Stealth window must have WS_EX_TOOLWINDOW (no taskbar/Alt+Tab)");
                Assert((exStyle & WS_EX_NOACTIVATE) != 0, "Stealth window must have WS_EX_NOACTIVATE (never steals focus)");
                Assert((exStyle & WS_EX_LAYERED) != 0, "Stealth window must have WS_EX_LAYERED (0% opacity)");

                // Signal graceful shutdown event and confirm clean exit with code 0
                stopEvent.Set();
                bool exited = proc.WaitForExit(3000);
                Assert(exited, "GoatExe did not exit cleanly when shutdown event was signaled");
                Assert(proc.ExitCode == 0, $"Expected clean exit code 0, got {proc.ExitCode}");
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

        private static void TestEndToEndService(string goatTemplate)
        {
            string tempRoot = Path.Combine(Path.GetTempPath(), "VacE2E_" + Guid.NewGuid().ToString("N"));
            string binDir = Path.Combine(tempRoot, "Binaries");
            string logDir = Path.Combine(tempRoot, "Logs");
            string decoyFile = Path.Combine(tempRoot, "INTERNAL", "__empty");
            string pipeName = @"LOCAL\VacTestPipe_" + Guid.NewGuid().ToString("N");
            string uniqueSuffix = Guid.NewGuid().ToString("N").Substring(0, 6);

            var config = new VaccineConfig
            {
                BinariesDirectory = binDir,
                LogsDirectory = logDir,
                LaunchInUserSession = false, // Already running in interactive user session during test
                AutoRespawnKilledGoats = true,
                RespawnDelayMs = 300,
                HealthCheckIntervalMs = 5000,
                AlertCooldownSeconds = 0,
                EnableDecoyFiles = true,
                DecoyFiles = new List<string> { decoyFile },
                Goats = new List<GoatProfile>
                {
                    new GoatProfile
                    {
                        ExecutableName = "Wireshark.exe",
                        Enabled = true,
                        WindowTitle = "The Wireshark Network Analyzer " + uniqueSuffix,
                        WindowClass = "Qt5QWindowIcon_" + uniqueSuffix,
                        FileDescription = "Wireshark",
                        ProductName = "Wireshark",
                        CompanyName = "The Wireshark developer community",
                        FileVersion = "4.2.5.0",
                        ProductVersion = "4.2.5",
                        OriginalFilename = "Wireshark.exe",
                        InternalName = "Wireshark"
                    },
                    new GoatProfile
                    {
                        ExecutableName = "ollydbg.exe",
                        Enabled = true,
                        WindowTitle = "OllyDbg " + uniqueSuffix,
                        WindowClass = "OLLYDBG_" + uniqueSuffix,
                        FileDescription = "OllyDbg",
                        ProductName = "OllyDbg",
                        CompanyName = "Oleh Yuschuk",
                        FileVersion = "2.0.1.0",
                        ProductVersion = "2.01",
                        OriginalFilename = "ollydbg.exe",
                        InternalName = "ollydbg"
                    }
                }
            };

            var receivedEvents = new ConcurrentQueue<NotificationEvent>();
            var cts = new CancellationTokenSource();
            Task clientTask = null;
            VaccineController controller = null;

            try
            {
                controller = new VaccineController(config, goatTemplate, pipeName);
                controller.RealStart(Array.Empty<string>());

                Assert(controller.ActiveGoatCount == 2, $"Expected 2 active goats, got {controller.ActiveGoatCount}");
                Assert(File.Exists(decoyFile), "Decoy file should have been deployed");

                // Verify stamped PE metadata on deployed Wireshark.exe
                var fvi = FileVersionInfo.GetVersionInfo(Path.Combine(binDir, "Wireshark.exe"));
                AssertEqual("The Wireshark developer community", fvi.CompanyName, "Deployed Wireshark CompanyName");

                // Connect a pipe client and collect events asynchronously
                var connectedEvent = new ManualResetEventSlim(false);
                Exception clientError = null;
                clientTask = Task.Run(async () =>
                {
                    try
                    {
                        using (var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
                        {
                            await client.ConnectAsync(5000, cts.Token);
                            connectedEvent.Set();
                            using (var reader = new StreamReader(client, new UTF8Encoding(false)))
                            {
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
                });

                Assert(connectedEvent.Wait(5000), "Pipe client failed to connect to VaccinationService" + (clientError != null ? ": " + clientError : ""));

                // Wait for ServiceHello
                var hello = WaitForEvent(receivedEvents, e => e.EventType == NotificationEventTypes.ServiceHello, 3000);
                Assert(hello != null, "Did not receive ServiceHello event");
                Assert(hello.ActiveGoatCount == 2, $"Expected ServiceHello ActiveGoatCount=2, got {hello.ActiveGoatCount}");

                // Verify stealth windows exist via FindWindowW
                IntPtr wsHwnd = WaitForWindow(config.Goats[0].WindowClass, config.Goats[0].WindowTitle, 3000);
                Assert(wsHwnd != IntPtr.Zero, "Deployed Wireshark stealth window not found via FindWindowW");

                // Simulate malware killing Wireshark.exe
                var pidsBefore = controller.GetActiveGoatPids();
                int originalWsPid = pidsBefore["Wireshark.exe"];
                using (var victim = Process.GetProcessById(originalWsPid))
                {
                    victim.Kill();
                    victim.WaitForExit(3000);
                }

                // Assert GoatKilled alert arrived over Named Pipe IPC
                var killedEvt = WaitForEvent(
                    receivedEvents,
                    e => e.EventType == NotificationEventTypes.GoatKilled &&
                         string.Equals(e.ProcessName, "Wireshark.exe", StringComparison.OrdinalIgnoreCase),
                    5000);
                Assert(killedEvt != null, "Did not receive GoatKilled IPC event after killing Wireshark.exe");
                Assert(killedEvt.ProcessId == originalWsPid, $"GoatKilled PID mismatch: expected {originalWsPid}, got {killedEvt.ProcessId}");

                // Assert Wireshark.exe automatically respawned with a new PID
                var respawnEvt = WaitForEvent(
                    receivedEvents,
                    e => e.EventType == NotificationEventTypes.GoatRespawned &&
                         string.Equals(e.ProcessName, "Wireshark.exe", StringComparison.OrdinalIgnoreCase),
                    5000);
                Assert(respawnEvt != null, "Did not receive GoatRespawned IPC event");
                Assert(respawnEvt.NewProcessId.HasValue && respawnEvt.NewProcessId.Value != originalWsPid,
                    "Respawned Wireshark should have a new PID");

                // Simulate tampering with the decoy file (delete it)
                File.Delete(decoyFile);
                var tamperEvt = WaitForEvent(
                    receivedEvents,
                    e => e.EventType == NotificationEventTypes.DecoyFileTampered,
                    3000);
                Assert(tamperEvt != null, "Did not receive DecoyFileTampered IPC event after deleting decoy file");

                // Clean shutdown should broadcast ServiceStopping and clean up all goats & binaries
                controller.CleanUp();
                var stopEvt = WaitForEvent(receivedEvents, e => e.EventType == NotificationEventTypes.ServiceStopping, 3000);
                Assert(stopEvt != null, "Did not receive ServiceStopping IPC event on CleanUp");
                Assert(controller.ActiveGoatCount == 0, "Expected 0 active goats after CleanUp");
                Assert(!File.Exists(Path.Combine(binDir, "Wireshark.exe")), "Wireshark.exe binary should be deleted on CleanUp");
                Assert(!File.Exists(Path.Combine(binDir, "ollydbg.exe")), "ollydbg.exe binary should be deleted on CleanUp");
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
