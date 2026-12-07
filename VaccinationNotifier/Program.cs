using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using VaccinationCommon;

namespace VaccinationNotifier
{
    internal static class Program
    {
        private const int ATTACH_PARENT_PROCESS = -1;

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AttachConsole(int dwProcessId);

        [STAThread]
        private static int Main(string[] args)
        {
            string pipeName = VaccinePaths.PipeName;
            bool showHelp = false;

            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    string arg = args[i];
                    if (string.Equals(arg, "--test-toast", StringComparison.OrdinalIgnoreCase))
                    {
                        var sender = new ToastSender();
                        bool ok = sender.ShowToast(
                            "Vaccination Service — Test Alert",
                            "Native Windows Toast notification succeeded.",
                            "AppUserModelId: " + VaccinePaths.NotifierAppId);
                        Thread.Sleep(500);
                        return ok ? 0 : 1;
                    }
                    if (string.Equals(arg, "--install-autostart", StringComparison.OrdinalIgnoreCase))
                    {
                        AutostartManager.Enable();
                        return 0;
                    }
                    if (string.Equals(arg, "--uninstall-autostart", StringComparison.OrdinalIgnoreCase))
                    {
                        AutostartManager.Disable();
                        return 0;
                    }
                    if (string.Equals(arg, "--pipe", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        pipeName = args[++i];
                    }
                    if (string.Equals(arg, "--help", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(arg, "-h", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(arg, "/?", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(arg, "-?", StringComparison.OrdinalIgnoreCase))
                    {
                        showHelp = true;
                    }
                }
            }

            if (showHelp)
            {
                ShowUsage();
                return 0;
            }

            ScanCliOptions scanOpts;
            try
            {
                scanOpts = ScanCliOptions.Parse(args);
            }
            catch (ArgumentException ex)
            {
                ReportCliError(ex.Message);
                return 1;
            }

            // Standalone CLI forensic scan mode — bypasses tray single-instance mutex so it can
            // open the Process Investigation window even while the tray notifier is already running.
            if (scanOpts.IsScanRequested)
            {
                return RunCliScanGui(scanOpts, pipeName);
            }

            bool createdNew;
            using (var mutex = new Mutex(true, @"Local\VaccinationNotifier_" + pipeName, out createdNew))
            {
                if (!createdNew)
                {
                    return 0; // Already running for this user session
                }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new TrayApplicationContext(pipeName));
            }

            return 0;
        }

        private static int RunCliScanGui(ScanCliOptions opts, string pipeName)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            ProcessForensicInfo info = null;

            try
            {
                if (opts.TargetPid.HasValue)
                {
                    int pid = opts.TargetPid.Value;

                    // Prefer querying LocalSystem VaccinationService over IPC when available so
                    // High-Integrity / SYSTEM processes can be inspected with full privileges.
                    if (!opts.BypassServiceIpc)
                    {
                        info = TryInspectViaServicePipe(pipeName, pid, timeoutMs: 5000);
                    }

                    if (info == null)
                    {
                        info = ProcessForensicsService.InspectProcess(pid);
                    }

                    if (!info.IsStillRunning && string.IsNullOrWhiteSpace(info.ImagePath))
                    {
                        ReportCliError($"Process PID {pid} was not found or could not be inspected.");
                        return 1;
                    }
                }
                else
                {
                    info = ProcessForensicsService.InspectFile(opts.TargetFilePath);
                }
            }
            catch (Exception ex)
            {
                ReportCliError("Scan failed: " + ex.Message);
                return 1;
            }

            Action<int> suspendAction = targetPid =>
            {
                if (!opts.BypassServiceIpc && TrySendOneShotAction(pipeName, IpcCommandTypes.SuspendAndDump, targetPid, out NotificationEvent resp))
                {
                    MessageBox.Show(
                        resp.Message ?? (resp.ActionSucceeded ? "Process suspended and dumped." : "Suspend & dump failed."),
                        VaccinePaths.ServiceDisplayName,
                        MessageBoxButtons.OK,
                        resp.ActionSucceeded ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                    return;
                }

                var localRes = ProcessForensicsService.SuspendAndDumpProcess(targetPid);
                MessageBox.Show(
                    localRes.Item3,
                    VaccinePaths.ServiceDisplayName,
                    MessageBoxButtons.OK,
                    localRes.Item1 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            };

            Action<int> terminateAction = targetPid =>
            {
                if (!opts.BypassServiceIpc && TrySendOneShotAction(pipeName, IpcCommandTypes.TerminateProcess, targetPid, out NotificationEvent resp))
                {
                    MessageBox.Show(
                        resp.Message ?? (resp.ActionSucceeded ? "Process terminated." : "Termination failed."),
                        VaccinePaths.ServiceDisplayName,
                        MessageBoxButtons.OK,
                        resp.ActionSucceeded ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                    return;
                }

                var localRes = ProcessForensicsService.TerminateProcessByPid(targetPid);
                MessageBox.Show(
                    localRes.Item2,
                    VaccinePaths.ServiceDisplayName,
                    MessageBoxButtons.OK,
                    localRes.Item1 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            };

            using (var form = new ProcessInfoForm(info, suspendAction, terminateAction))
            {
                Application.Run(form);
            }

            return 0;
        }

        private static ProcessForensicInfo TryInspectViaServicePipe(string pipeName, int pid, int timeoutMs)
        {
            string reqId = Guid.NewGuid().ToString("N");
            var cmd = new IpcCommand
            {
                Command = IpcCommandTypes.InspectProcess,
                TargetPid = pid,
                RequestId = reqId
            };

            NotificationEvent response = SendOneShotIpcRequest(
                pipeName,
                cmd,
                evt => string.Equals(evt.EventType, NotificationEventTypes.ProcessInfoResult, StringComparison.OrdinalIgnoreCase) &&
                       string.Equals(evt.RequestId, reqId, StringComparison.OrdinalIgnoreCase),
                timeoutMs);

            return response?.ProcessInfo;
        }

        private static bool TrySendOneShotAction(string pipeName, string commandType, int pid, out NotificationEvent response)
        {
            string reqId = Guid.NewGuid().ToString("N");
            var cmd = new IpcCommand
            {
                Command = commandType,
                TargetPid = pid,
                RequestId = reqId
            };

            response = SendOneShotIpcRequest(
                pipeName,
                cmd,
                evt => string.Equals(evt.EventType, NotificationEventTypes.ActionResult, StringComparison.OrdinalIgnoreCase) &&
                       string.Equals(evt.RequestId, reqId, StringComparison.OrdinalIgnoreCase),
                timeoutMs: 10000);

            return response != null;
        }

        private static NotificationEvent SendOneShotIpcRequest(
            string pipeName,
            IpcCommand command,
            Func<NotificationEvent, bool> predicate,
            int timeoutMs)
        {
            try
            {
                using (var cts = new CancellationTokenSource(timeoutMs))
                using (var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
                {
                    var connectTask = pipe.ConnectAsync(Math.Min(1500, timeoutMs), cts.Token);
                    connectTask.Wait(cts.Token);

                    using (var writer = new StreamWriter(pipe, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true })
                    using (var reader = new StreamReader(pipe, new UTF8Encoding(false), false, 1024, leaveOpen: true))
                    {
                        writer.WriteLine(command.ToJsonLine());

                        while (!cts.IsCancellationRequested && pipe.IsConnected)
                        {
                            Task<string> readTask = reader.ReadLineAsync();
                            if (!readTask.Wait(Math.Max(100, timeoutMs), cts.Token))
                                break;

                            string line = readTask.Result;
                            if (line == null) break;

                            NotificationEvent evt = null;
                            try { evt = NotificationEvent.FromJsonLine(line); }
                            catch { continue; }

                            if (evt != null && predicate(evt))
                                return evt;
                        }
                    }
                }
            }
            catch
            {
                // Service not running or pipe unavailable — caller falls back cleanly to local scan
            }

            return null;
        }

        private static void ShowUsage()
        {
            const string usage =
                "VaccinationNotifier — Tray Notifier & Process Investigation UI\n\n" +
                "Usage:\n" +
                "  VaccinationNotifier.exe --scan-pid <pid>     Open Process Investigation window for a running PID\n" +
                "  VaccinationNotifier.exe --scan-file <path>   Open PE File Investigation window for a PE file on disk\n" +
                "  VaccinationNotifier.exe --scan <pid|path>    Auto-detect PID or PE file path and open Investigation UI\n" +
                "  VaccinationNotifier.exe --no-service         Force local inspection without querying VaccinationService\n" +
                "  VaccinationNotifier.exe --test-toast         Send a test Windows Toast notification\n" +
                "  VaccinationNotifier.exe --pipe <name>        Connect to an alternate IPC pipe name\n" +
                "  VaccinationNotifier.exe --help               Show this help message";

            if (AttachConsole(ATTACH_PARENT_PROCESS))
            {
                Console.WriteLine();
                Console.WriteLine(usage);
            }
            else
            {
                MessageBox.Show(usage, VaccinePaths.ServiceDisplayName, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private static void ReportCliError(string message)
        {
            if (AttachConsole(ATTACH_PARENT_PROCESS))
            {
                Console.Error.WriteLine();
                Console.Error.WriteLine("Error: " + message);
            }
            else
            {
                MessageBox.Show(message, VaccinePaths.ServiceDisplayName, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }
}
