using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using VaccinationCommon;

namespace VaccinationService
{
    public enum ServiceCliAction
    {
        RunDefault,
        RunConsole,
        Install,
        Uninstall,
        Scan,
        Help
    }

    public static class ServiceInstallManager
    {
        private const uint SC_MANAGER_CONNECT = 0x0001;
        private const uint SC_MANAGER_CREATE_SERVICE = 0x0002;
        private const uint SC_MANAGER_ALL_ACCESS = 0x000F003F;

        private const uint SERVICE_ALL_ACCESS = 0x000F01FF;
        private const uint DELETE = 0x00010000;

        private const uint SERVICE_WIN32_OWN_PROCESS = 0x00000010;
        private const uint SERVICE_AUTO_START = 0x00000002;
        private const uint SERVICE_ERROR_NORMAL = 0x00000001;
        private const uint SERVICE_NO_CHANGE = 0xFFFFFFFF;

        private const uint SERVICE_CONFIG_DESCRIPTION = 1;
        private const uint SERVICE_CONFIG_FAILURE_ACTIONS = 2;

        private const int SC_ACTION_RESTART = 1;

        private const int ERROR_SERVICE_DOES_NOT_EXIST = 1060;
        private const int ERROR_SERVICE_MARKED_FOR_DELETE = 1072;

        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        [StructLayout(LayoutKind.Sequential)]
        private struct SERVICE_DESCRIPTION_RAW
        {
            public IntPtr lpDescription;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SC_ACTION
        {
            public int Type;
            public uint Delay;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SERVICE_FAILURE_ACTIONS_RAW
        {
            public uint dwResetPeriod;
            public IntPtr lpRebootMsg;
            public IntPtr lpCommand;
            public uint cActions;
            public IntPtr lpsaActions;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManagerW(string lpMachineName, string lpDatabaseName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateServiceW(
            IntPtr hSCManager,
            string lpServiceName,
            string lpDisplayName,
            uint dwDesiredAccess,
            uint dwServiceType,
            uint dwStartType,
            uint dwErrorControl,
            string lpBinaryPathName,
            string lpLoadOrderGroup,
            IntPtr lpdwTagId,
            string lpDependencies,
            string lpServiceStartName,
            string lpPassword);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ChangeServiceConfigW(
            IntPtr hService,
            uint dwServiceType,
            uint dwStartType,
            uint dwErrorControl,
            string lpBinaryPathName,
            string lpLoadOrderGroup,
            IntPtr lpdwTagId,
            string lpDependencies,
            string lpServiceStartName,
            string lpPassword,
            string lpDisplayName);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ChangeServiceConfig2W(IntPtr hService, uint dwInfoLevel, IntPtr lpInfo);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeleteService(IntPtr hService);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseServiceHandle(IntPtr hSCObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static ServiceCliAction ParseAction(string[] args)
        {
            if (args == null || args.Length == 0)
            {
                return ServiceCliAction.RunDefault;
            }

            bool install = false;
            bool uninstall = false;
            bool console = false;
            bool help = false;

            foreach (string arg in args)
            {
                if (string.IsNullOrWhiteSpace(arg))
                    continue;

                if (string.Equals(arg, "-Install", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(arg, "--install", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(arg, "/install", StringComparison.OrdinalIgnoreCase))
                {
                    install = true;
                }
                else if (string.Equals(arg, "-Uninstall", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(arg, "--uninstall", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(arg, "/uninstall", StringComparison.OrdinalIgnoreCase))
                {
                    uninstall = true;
                }
                else if (string.Equals(arg, "--console", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(arg, "-console", StringComparison.OrdinalIgnoreCase))
                {
                    console = true;
                }
                else if (string.Equals(arg, "--help", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(arg, "-h", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(arg, "/?", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(arg, "-?", StringComparison.OrdinalIgnoreCase))
                {
                    help = true;
                }
            }

            if (install && uninstall)
            {
                throw new ArgumentException("Cannot specify both -Install and -Uninstall at the same time.");
            }

            if (help) return ServiceCliAction.Help;

            var scanOpts = ScanCliOptions.Parse(args);
            if (scanOpts.IsScanRequested)
            {
                if (install || uninstall)
                    throw new ArgumentException("Cannot combine --scan options with -Install or -Uninstall.");
                return ServiceCliAction.Scan;
            }

            if (install) return ServiceCliAction.Install;
            if (uninstall) return ServiceCliAction.Uninstall;
            if (console) return ServiceCliAction.RunConsole;

            return ServiceCliAction.RunDefault;
        }

        public static bool IsAdministrator()
        {
            try
            {
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    var principal = new WindowsPrincipal(identity);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }

        public static string BuildServiceBinaryPath(string executablePath)
        {
            if (string.IsNullOrWhiteSpace(executablePath))
                throw new ArgumentException("Executable path cannot be empty.", nameof(executablePath));

            string fullPath = Path.GetFullPath(executablePath);
            return "\"" + fullPath + "\"";
        }

        /// <summary>
        /// Creates the installation directory in Program Files (if needed) and copies the service binary
        /// and all local files from the source directory into it. Returns the full path to the installed binary.
        /// </summary>
        public static string CopyLocalFilesToInstallDirectory(
            string sourceDirectory,
            string installDirectory,
            string executableFileName,
            out int copiedFileCount)
        {
            if (string.IsNullOrWhiteSpace(sourceDirectory))
                throw new ArgumentException("Source directory cannot be empty.", nameof(sourceDirectory));
            if (string.IsNullOrWhiteSpace(installDirectory))
                throw new ArgumentException("Install directory cannot be empty.", nameof(installDirectory));
            if (string.IsNullOrWhiteSpace(executableFileName))
                throw new ArgumentException("Executable file name cannot be empty.", nameof(executableFileName));

            string normalizedSource = Path.GetFullPath(sourceDirectory).TrimEnd('\\');
            string normalizedInstall = Path.GetFullPath(installDirectory).TrimEnd('\\');

            if (!Directory.Exists(normalizedSource))
                throw new DirectoryNotFoundException($"Source directory not found: '{normalizedSource}'.");

            string sourceExePath = Path.Combine(normalizedSource, executableFileName);
            if (!File.Exists(sourceExePath))
                throw new FileNotFoundException($"Service binary '{executableFileName}' not found in '{normalizedSource}'.", sourceExePath);

            SecurityHelpers.EnsureNoReparsePointsInPath(normalizedInstall);
            if (!Directory.Exists(normalizedInstall))
            {
                Directory.CreateDirectory(normalizedInstall);
            }
            SecurityHelpers.EnsureNoReparsePointsInPath(normalizedInstall);

            copiedFileCount = 0;

            if (!string.Equals(normalizedSource, normalizedInstall, StringComparison.OrdinalIgnoreCase))
            {
                foreach (string srcFile in Directory.EnumerateFiles(normalizedSource, "*", SearchOption.TopDirectoryOnly))
                {
                    if (SecurityHelpers.IsReparsePoint(srcFile))
                        continue;

                    string fileName = Path.GetFileName(srcFile);
                    if (string.IsNullOrEmpty(fileName))
                        continue;

                    string destFile = Path.Combine(normalizedInstall, fileName);
                    SecurityHelpers.EnsureNoReparsePointsInPath(destFile);

                    CopyFileWithRetry(srcFile, destFile);
                    copiedFileCount++;
                }
            }

            string installedExePath = Path.Combine(normalizedInstall, executableFileName);
            if (!File.Exists(installedExePath))
            {
                throw new FileNotFoundException($"Installed binary was not found at '{installedExePath}' after copying.", installedExePath);
            }

            return installedExePath;
        }

        public static bool HasFlag(string[] args, params string[] flagNames)
        {
            if (args == null || flagNames == null) return false;
            foreach (string arg in args)
            {
                if (string.IsNullOrWhiteSpace(arg)) continue;
                foreach (string name in flagNames)
                {
                    if (string.Equals(arg, name, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }
            return false;
        }

        public static void Install(string sourceDirectory = null, string installDirectory = null, bool enableRussianKeyboard = true)
        {
            if (!IsAdministrator())
            {
                throw new UnauthorizedAccessException(
                    "Administrator privileges are required to install VaccinationService. Please run from an elevated prompt.");
            }

            string currentExePath = GetCurrentExecutablePath();
            string resolvedSourceDir = string.IsNullOrWhiteSpace(sourceDirectory)
                ? Path.GetDirectoryName(currentExePath)
                : sourceDirectory;
            string exeFileName = Path.GetFileName(currentExePath);
            string resolvedInstallDir = string.IsNullOrWhiteSpace(installDirectory)
                ? VaccinePaths.InstallDirectory
                : installDirectory;

            Console.WriteLine($"Installing {VaccinePaths.ServiceDisplayName}...");
            Console.WriteLine($"  Source directory:  {resolvedSourceDir}");
            Console.WriteLine($"  Install directory: {resolvedInstallDir}");

            // Stop any existing running instance of the service so binaries in the install directory can be overwritten cleanly
            bool serviceExisted = StopServiceIfRunning(VaccinePaths.ServiceName);
            if (serviceExisted)
            {
                WaitForOtherProcessesInDirectoryToExit(resolvedInstallDir, TimeSpan.FromSeconds(10));
            }

            string installedExePath = CopyLocalFilesToInstallDirectory(
                resolvedSourceDir,
                resolvedInstallDir,
                exeFileName,
                out int copiedCount);

            if (copiedCount > 0)
            {
                Console.WriteLine($"  Copied {copiedCount} file(s) to '{resolvedInstallDir}'.");
            }
            else
            {
                Console.WriteLine("  Binary is already running from the install directory; skipping file copy.");
            }

            string binaryPathArg = BuildServiceBinaryPath(installedExePath);
            InstallOrUpdateWindowsService(
                VaccinePaths.ServiceName,
                VaccinePaths.ServiceDisplayName,
                VaccinePaths.ServiceDescription,
                binaryPathArg);

            if (enableRussianKeyboard)
            {
                TryEnableRussianKeyboardLayout();
            }

            Console.WriteLine($"Windows service '{VaccinePaths.ServiceName}' installed successfully.");
            Console.WriteLine($"  Service binary path: {binaryPathArg}");
            Console.WriteLine($"  Start the service with: sc start {VaccinePaths.ServiceName}");
        }

        public static void Uninstall(string installDirectory = null)
        {
            if (!IsAdministrator())
            {
                throw new UnauthorizedAccessException(
                    "Administrator privileges are required to uninstall VaccinationService. Please run from an elevated prompt.");
            }

            string currentExePath = GetCurrentExecutablePath();
            string resolvedInstallDir = string.IsNullOrWhiteSpace(installDirectory)
                ? VaccinePaths.InstallDirectory
                : installDirectory;

            Console.WriteLine($"Uninstalling {VaccinePaths.ServiceDisplayName}...");

            // Remove VaccinationNotifier autostart entry if present in the install directory
            TryUninstallNotifierAutostart(resolvedInstallDir);

            StopServiceIfRunning(VaccinePaths.ServiceName);

            bool deletedService = DeleteWindowsService(VaccinePaths.ServiceName);
            if (deletedService)
            {
                Console.WriteLine($"  Removed Windows service '{VaccinePaths.ServiceName}'.");
            }
            else
            {
                Console.WriteLine($"  Windows service '{VaccinePaths.ServiceName}' was not installed.");
            }

            StopNotifierProcessesInDirectory(resolvedInstallDir);
            WaitForOtherProcessesInDirectoryToExit(resolvedInstallDir, TimeSpan.FromSeconds(8));
            TerminateRemainingProcessesInDirectory(resolvedInstallDir);

            // Clean up any orphaned decoy processes/binaries left in %ProgramData%\VaccinationService\Binaries
            CleanupOrphanedDecoyBinaries(VaccinePaths.DefaultBinariesPath);

            bool deferredSelfCleanup;
            int removedFiles = RemoveInstallDirectoryFiles(
                resolvedInstallDir,
                currentExePath,
                scheduleDeferredCleanupIfLocked: true,
                out deferredSelfCleanup);

            if (Directory.Exists(resolvedInstallDir) && deferredSelfCleanup)
            {
                Console.WriteLine($"  Removed {removedFiles} file(s); scheduled immediate post-exit removal of remaining active files in '{resolvedInstallDir}'.");
            }
            else if (removedFiles > 0)
            {
                Console.WriteLine($"  Removed {removedFiles} file(s) and deleted '{resolvedInstallDir}'.");
            }
            else
            {
                Console.WriteLine($"  Install directory '{resolvedInstallDir}' is already clean.");
            }

            Console.WriteLine($"Uninstall of '{VaccinePaths.ServiceName}' complete.");
        }

        /// <summary>
        /// Deletes all files inside the installation directory and removes the directory itself.
        /// If the currently running process is executing from inside the installation directory,
        /// schedules a brief post-exit cleanup for any locked self-files.
        /// </summary>
        public static int RemoveInstallDirectoryFiles(
            string installDirectory,
            string currentProcessPath,
            bool scheduleDeferredCleanupIfLocked,
            out bool deferredCleanupScheduled)
        {
            deferredCleanupScheduled = false;

            if (string.IsNullOrWhiteSpace(installDirectory))
                throw new ArgumentException("Install directory cannot be empty.", nameof(installDirectory));

            string fullInstallDir = Path.GetFullPath(installDirectory).TrimEnd('\\');
            ValidateSafeRemovableDirectory(fullInstallDir);

            if (!Directory.Exists(fullInstallDir))
                return 0;

            SecurityHelpers.EnsureNoReparsePointsInPath(fullInstallDir);

            bool runningFromInstallDir = false;
            if (!string.IsNullOrWhiteSpace(currentProcessPath))
            {
                string fullProcPath = Path.GetFullPath(currentProcessPath);
                string prefix = fullInstallDir + "\\";
                runningFromInstallDir = fullProcPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
            }

            int deletedCount = 0;
            var failedFiles = new List<string>();

            // Delete all files in the installation directory (and any nested subdirectories)
            foreach (string file in Directory.EnumerateFiles(fullInstallDir, "*", SearchOption.AllDirectories))
            {
                if (SecurityHelpers.IsReparsePoint(file))
                {
                    // Never follow symlinks; remove the reparse point entry itself if possible
                    TryDeleteFileWithRetry(file, maxAttempts: 3, out _);
                    continue;
                }

                if (TryDeleteFileWithRetry(file, maxAttempts: runningFromInstallDir ? 2 : 10, out _))
                {
                    deletedCount++;
                }
                else
                {
                    failedFiles.Add(file);
                }
            }

            // Delete subdirectories bottom-up
            var subDirs = new List<string>(Directory.EnumerateDirectories(fullInstallDir, "*", SearchOption.AllDirectories));
            subDirs.Sort((a, b) => b.Length.CompareTo(a.Length));
            foreach (string subDir in subDirs)
            {
                if (SecurityHelpers.IsReparsePoint(subDir))
                    continue;

                try
                {
                    if (Directory.Exists(subDir) && Directory.GetFileSystemEntries(subDir).Length == 0)
                    {
                        Directory.Delete(subDir, recursive: false);
                    }
                }
                catch
                {
                    // Handled below if directory remains non-empty
                }
            }

            // Attempt to delete the installation directory itself
            if (failedFiles.Count == 0)
            {
                TryDeleteEmptyDirectoryWithRetry(fullInstallDir, maxAttempts: 5);
                return deletedCount;
            }

            if (runningFromInstallDir && scheduleDeferredCleanupIfLocked)
            {
                ScheduleDeferredDirectoryRemoval(fullInstallDir);
                deferredCleanupScheduled = true;
                return deletedCount;
            }

            throw new IOException(
                $"Failed to delete {failedFiles.Count} file(s) from '{fullInstallDir}': {string.Join(", ", failedFiles)}");
        }

        private static void ValidateSafeRemovableDirectory(string fullDirPath)
        {
            string root = Path.GetPathRoot(fullDirPath);
            if (string.IsNullOrEmpty(root) ||
                string.Equals(fullDirPath.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"Refusing to delete root directory '{fullDirPath}'.");
            }

            string programFiles = Environment.GetEnvironmentVariable("ProgramFiles");
            if (!string.IsNullOrWhiteSpace(programFiles) &&
                string.Equals(fullDirPath.TrimEnd('\\'), Path.GetFullPath(programFiles).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"Refusing to delete Program Files root '{fullDirPath}'.");
            }

            string programFilesX86 = Environment.GetEnvironmentVariable("ProgramFiles(x86)");
            if (!string.IsNullOrWhiteSpace(programFilesX86) &&
                string.Equals(fullDirPath.TrimEnd('\\'), Path.GetFullPath(programFilesX86).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"Refusing to delete Program Files (x86) root '{fullDirPath}'.");
            }
        }

        private static void ScheduleDeferredDirectoryRemoval(string fullInstallDir)
        {
            // Spawn a short-lived detached cmd.exe loop that retries removing the directory
            // once the current VaccinationService.exe -Uninstall process exits.
            string escapedDir = fullInstallDir.Replace("\"", string.Empty);
            string cmdArgs = $"/c for /l %i in (1,1,15) do (ping -n 2 127.0.0.1 >nul & rmdir /s /q \"{escapedDir}\" 2>nul & if not exist \"{escapedDir}\" exit /b 0)";

            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                Arguments = cmdArgs,
                WorkingDirectory = Path.GetTempPath(),
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };

            using (Process.Start(psi))
            {
            }
        }

        private static void InstallOrUpdateWindowsService(
            string serviceName,
            string displayName,
            string description,
            string quotedBinaryPath)
        {
            IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_ALL_ACCESS);
            if (scm == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to open Windows Service Control Manager.");
            }

            IntPtr service = IntPtr.Zero;
            try
            {
                service = OpenServiceW(scm, serviceName, SERVICE_ALL_ACCESS);
                if (service != IntPtr.Zero)
                {
                    bool updated = ChangeServiceConfigW(
                        service,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        quotedBinaryPath,
                        null,
                        IntPtr.Zero,
                        null,
                        "LocalSystem",
                        "",
                        displayName);

                    if (!updated)
                    {
                        throw new Win32Exception(
                            Marshal.GetLastWin32Error(),
                            $"Failed to update existing Windows service '{serviceName}'.");
                    }
                }
                else
                {
                    int openErr = Marshal.GetLastWin32Error();
                    if (openErr != ERROR_SERVICE_DOES_NOT_EXIST)
                    {
                        throw new Win32Exception(openErr, $"Failed to query Windows service '{serviceName}'.");
                    }

                    service = CreateServiceW(
                        scm,
                        serviceName,
                        displayName,
                        SERVICE_ALL_ACCESS,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        quotedBinaryPath,
                        null,
                        IntPtr.Zero,
                        null,
                        null,
                        null);

                    if (service == IntPtr.Zero)
                    {
                        throw new Win32Exception(
                            Marshal.GetLastWin32Error(),
                            $"Failed to create Windows service '{serviceName}'.");
                    }
                }

                SetServiceDescription(service, description);
                SetServiceFailureActions(service);
            }
            finally
            {
                if (service != IntPtr.Zero) CloseServiceHandle(service);
                CloseServiceHandle(scm);
            }
        }

        private static bool DeleteWindowsService(string serviceName)
        {
            IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
            if (scm == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to open Windows Service Control Manager.");
            }

            IntPtr service = IntPtr.Zero;
            try
            {
                service = OpenServiceW(scm, serviceName, DELETE);
                if (service == IntPtr.Zero)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == ERROR_SERVICE_DOES_NOT_EXIST)
                        return false;

                    throw new Win32Exception(err, $"Failed to open Windows service '{serviceName}' for deletion.");
                }

                if (!DeleteService(service))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == ERROR_SERVICE_MARKED_FOR_DELETE)
                    {
                        Console.WriteLine($"  Warning: Service '{serviceName}' is marked for deletion and will finish removing when all handles (e.g. Services MMC) close.");
                        return true;
                    }

                    throw new Win32Exception(err, $"Failed to delete Windows service '{serviceName}'.");
                }

                return true;
            }
            finally
            {
                if (service != IntPtr.Zero) CloseServiceHandle(service);
                CloseServiceHandle(scm);
            }
        }

        private static void SetServiceDescription(IntPtr hService, string description)
        {
            if (string.IsNullOrEmpty(description))
                return;

            IntPtr descPtr = IntPtr.Zero;
            IntPtr structPtr = IntPtr.Zero;
            try
            {
                descPtr = Marshal.StringToHGlobalUni(description);
                var desc = new SERVICE_DESCRIPTION_RAW { lpDescription = descPtr };
                structPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SERVICE_DESCRIPTION_RAW)));
                Marshal.StructureToPtr(desc, structPtr, false);

                ChangeServiceConfig2W(hService, SERVICE_CONFIG_DESCRIPTION, structPtr);
            }
            finally
            {
                if (structPtr != IntPtr.Zero) Marshal.FreeHGlobal(structPtr);
                if (descPtr != IntPtr.Zero) Marshal.FreeHGlobal(descPtr);
            }
        }

        private static void SetServiceFailureActions(IntPtr hService)
        {
            SC_ACTION[] actions =
            {
                new SC_ACTION { Type = SC_ACTION_RESTART, Delay = 5000 },
                new SC_ACTION { Type = SC_ACTION_RESTART, Delay = 10000 },
                new SC_ACTION { Type = SC_ACTION_RESTART, Delay = 30000 }
            };

            int actionSize = Marshal.SizeOf(typeof(SC_ACTION));
            IntPtr actionsPtr = IntPtr.Zero;
            IntPtr failurePtr = IntPtr.Zero;
            try
            {
                actionsPtr = Marshal.AllocHGlobal(actionSize * actions.Length);
                for (int i = 0; i < actions.Length; i++)
                {
                    Marshal.StructureToPtr(actions[i], IntPtr.Add(actionsPtr, i * actionSize), false);
                }

                var failureActions = new SERVICE_FAILURE_ACTIONS_RAW
                {
                    dwResetPeriod = 86400,
                    lpRebootMsg = IntPtr.Zero,
                    lpCommand = IntPtr.Zero,
                    cActions = (uint)actions.Length,
                    lpsaActions = actionsPtr
                };

                failurePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SERVICE_FAILURE_ACTIONS_RAW)));
                Marshal.StructureToPtr(failureActions, failurePtr, false);

                ChangeServiceConfig2W(hService, SERVICE_CONFIG_FAILURE_ACTIONS, failurePtr);
            }
            finally
            {
                if (failurePtr != IntPtr.Zero) Marshal.FreeHGlobal(failurePtr);
                if (actionsPtr != IntPtr.Zero) Marshal.FreeHGlobal(actionsPtr);
            }
        }

        private static bool StopServiceIfRunning(string serviceName)
        {
            try
            {
                using (var sc = new ServiceController(serviceName))
                {
                    ServiceControllerStatus status = sc.Status;
                    if (status != ServiceControllerStatus.Stopped)
                    {
                        Console.WriteLine($"  Stopping running service '{serviceName}'...");
                        if (status != ServiceControllerStatus.StopPending)
                        {
                            sc.Stop();
                        }
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                    }
                    return true;
                }
            }
            catch (InvalidOperationException)
            {
                // Service does not exist
                return false;
            }
            catch (System.ServiceProcess.TimeoutException)
            {
                Console.WriteLine($"  Warning: Timed out waiting for '{serviceName}' to stop.");
                return true;
            }
        }

        private static void TryEnableRussianKeyboardLayout()
        {
            try
            {
                const string script =
                    "$l = Get-WinUserLanguageList; " +
                    "if ($l -and -not ($l | Where-Object { $_.LanguageTag -ieq 'ru-RU' })) { " +
                    "$l.Add('ru-RU'); Set-WinUserLanguageList -LanguageList $l -Force; Write-Output 'ADDED' " +
                    "} else { Write-Output 'PRESENT' }";

                var psi = new ProcessStartInfo
                {
                    FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                    Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\"",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };

                using (var proc = Process.Start(psi))
                {
                    if (proc != null && proc.WaitForExit(15000) && proc.ExitCode == 0)
                    {
                        string output = (proc.StandardOutput.ReadToEnd() ?? string.Empty).Trim();
                        if (output.IndexOf("ADDED", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            Console.WriteLine("  Enabled Russian (ru-RU) keyboard layout vaccine (primary input language preserved).");
                        }
                        else
                        {
                            Console.WriteLine("  Russian (ru-RU) keyboard layout vaccine is already enabled.");
                        }
                    }
                }
            }
            catch
            {
                // Best effort; non-fatal on headless/Core systems without International module
            }
        }

        private static void TryUninstallNotifierAutostart(string installDirectory)
        {
            if (string.IsNullOrWhiteSpace(installDirectory) || !Directory.Exists(installDirectory))
                return;

            string notifierExe = Path.Combine(installDirectory, "VaccinationNotifier.exe");
            if (!File.Exists(notifierExe))
                return;

            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = notifierExe,
                    Arguments = "--uninstall-autostart",
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using (var proc = Process.Start(psi))
                {
                    proc?.WaitForExit(5000);
                }
            }
            catch
            {
                // Best-effort autostart cleanup
            }
        }

        private static void TerminateRemainingProcessesInDirectory(string directoryPath)
        {
            if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
                return;

            string normalizedDir = Path.GetFullPath(directoryPath).TrimEnd('\\') + "\\";
            int currentPid = Process.GetCurrentProcess().Id;

            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    if (proc.Id == currentPid)
                        continue;

                    string imagePath = TryGetProcessImagePath(proc.Id);
                    if (!string.IsNullOrEmpty(imagePath) &&
                        imagePath.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine($"  Stopping lingering process '{Path.GetFileName(imagePath)}' (PID {proc.Id})...");
                        proc.Kill();
                        proc.WaitForExit(3000);
                    }
                }
                catch
                {
                }
                finally
                {
                    try { proc.Dispose(); } catch { }
                }
            }
        }

        private static void CleanupOrphanedDecoyBinaries(string binariesDir)
        {
            if (string.IsNullOrWhiteSpace(binariesDir) || !Directory.Exists(binariesDir))
                return;

            try
            {
                SecurityHelpers.EnsureNoReparsePointsInPath(binariesDir);
                TerminateRemainingProcessesInDirectory(binariesDir);
                RemoveInstallDirectoryFiles(binariesDir, null, scheduleDeferredCleanupIfLocked: false, out _);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  Warning: Could not fully clean decoy binaries directory '{binariesDir}': {ex.Message}");
            }
        }

        private static void StopNotifierProcessesInDirectory(string directoryPath)
        {
            if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
                return;

            string normalizedDir = Path.GetFullPath(directoryPath).TrimEnd('\\') + "\\";
            int currentPid = Process.GetCurrentProcess().Id;

            foreach (var proc in Process.GetProcessesByName("VaccinationNotifier"))
            {
                try
                {
                    if (proc.Id == currentPid)
                        continue;

                    string imagePath = TryGetProcessImagePath(proc.Id);
                    if (!string.IsNullOrEmpty(imagePath) &&
                        imagePath.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine($"  Stopping installed VaccinationNotifier (PID {proc.Id})...");
                        proc.Kill();
                        proc.WaitForExit(3000);
                    }
                }
                catch
                {
                }
                finally
                {
                    try { proc.Dispose(); } catch { }
                }
            }
        }

        private static void WaitForOtherProcessesInDirectoryToExit(string directoryPath, TimeSpan timeout)
        {
            if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
                return;

            string normalizedDir = Path.GetFullPath(directoryPath).TrimEnd('\\') + "\\";
            int currentPid = Process.GetCurrentProcess().Id;
            var sw = Stopwatch.StartNew();

            while (sw.Elapsed < timeout)
            {
                bool foundOther = false;
                foreach (var proc in Process.GetProcesses())
                {
                    try
                    {
                        if (foundOther || proc.Id == currentPid)
                            continue;

                        string imagePath = TryGetProcessImagePath(proc.Id);
                        if (!string.IsNullOrEmpty(imagePath) &&
                            imagePath.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase))
                        {
                            foundOther = true;
                        }
                    }
                    catch
                    {
                    }
                    finally
                    {
                        try { proc.Dispose(); } catch { }
                    }
                }

                if (!foundOther)
                    return;

                Thread.Sleep(250);
            }
        }

        private static string TryGetProcessImagePath(int pid)
        {
            IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (handle == IntPtr.Zero)
                return null;

            try
            {
                var sb = new StringBuilder(1024);
                uint size = (uint)sb.Capacity;
                return QueryFullProcessImageNameW(handle, 0, sb, ref size) ? sb.ToString() : null;
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        private static void CopyFileWithRetry(string sourceFile, string destFile)
        {
            for (int attempt = 0; attempt < 10; attempt++)
            {
                try
                {
                    if (File.Exists(destFile))
                    {
                        FileAttributes attrs = File.GetAttributes(destFile);
                        if ((attrs & FileAttributes.ReadOnly) == FileAttributes.ReadOnly)
                        {
                            File.SetAttributes(destFile, attrs & ~FileAttributes.ReadOnly);
                        }
                    }

                    File.Copy(sourceFile, destFile, overwrite: true);
                    return;
                }
                catch (IOException) when (attempt < 9)
                {
                    Thread.Sleep(200);
                }
                catch (UnauthorizedAccessException) when (attempt < 9)
                {
                    Thread.Sleep(200);
                }
            }
        }

        private static bool TryDeleteFileWithRetry(string path, int maxAttempts, out Exception lastError)
        {
            lastError = null;
            for (int attempt = 0; attempt < maxAttempts; attempt++)
            {
                try
                {
                    if (!File.Exists(path))
                        return true;

                    FileAttributes attrs = File.GetAttributes(path);
                    if ((attrs & FileAttributes.ReadOnly) == FileAttributes.ReadOnly)
                    {
                        File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
                    }

                    File.Delete(path);
                    return true;
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    lastError = ex;
                    if (attempt + 1 < maxAttempts)
                    {
                        Thread.Sleep(200);
                    }
                }
            }
            return !File.Exists(path);
        }

        private static void TryDeleteEmptyDirectoryWithRetry(string dirPath, int maxAttempts)
        {
            for (int attempt = 0; attempt < maxAttempts; attempt++)
            {
                try
                {
                    if (!Directory.Exists(dirPath))
                        return;

                    if (Directory.GetFileSystemEntries(dirPath).Length == 0)
                    {
                        Directory.Delete(dirPath, recursive: false);
                    }
                    return;
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    if (attempt + 1 < maxAttempts)
                    {
                        Thread.Sleep(200);
                    }
                }
            }
        }

        private static string GetCurrentExecutablePath()
        {
            string location = Assembly.GetExecutingAssembly().Location;
            if (!string.IsNullOrWhiteSpace(location) && File.Exists(location))
            {
                return Path.GetFullPath(location);
            }

            return Path.GetFullPath(Process.GetCurrentProcess().MainModule.FileName);
        }
    }
}
