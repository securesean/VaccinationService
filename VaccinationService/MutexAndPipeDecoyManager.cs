using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using VaccinationCommon;

namespace VaccinationService
{
    /// <summary>
    /// Holds lightweight decoy sandbox/tool Named Mutexes and hosts tripwire Named Pipes
    /// (e.g. \\.\pipe\cuckoo, \\.\pipe\VBoxMiniRdDN). If any process connects to a decoy pipe,
    /// identifies the caller PID via GetNamedPipeClientProcessId and raises a real-time alert.
    /// </summary>
    public sealed class MutexAndPipeDecoyManager : IDisposable
    {
        private readonly List<Mutex> _heldMutexes = new List<Mutex>();
        private readonly List<Task> _pipeTasks = new List<Task>();
        private readonly ConcurrentDictionary<string, DateTime> _lastPipeAlertUtc =
            new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly Action<string, ActorAttribution> _onPipeProbed;
        private readonly int _alertCooldownSeconds;
        private CancellationTokenSource _cts;
        private bool _disposed;

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetNamedPipeClientProcessId(IntPtr Pipe, out uint ClientProcessId);

        public MutexAndPipeDecoyManager(Action<string, ActorAttribution> onPipeProbed, int alertCooldownSeconds = 10)
        {
            _onPipeProbed = onPipeProbed;
            _alertCooldownSeconds = Math.Max(0, alertCooldownSeconds);
        }

        public int HeldMutexCount => _heldMutexes.Count;

        public void DeployMutexes(IEnumerable<string> mutexNames)
        {
            if (mutexNames == null) return;

            foreach (string rawName in mutexNames)
            {
                if (string.IsNullOrWhiteSpace(rawName)) continue;
                string name = rawName.Trim();

                try
                {
                    Mutex m = TryCreateMutex(name);
                    if (m != null)
                    {
                        _heldMutexes.Add(m);
                        Helper.WriteToLog($"Holding decoy mutex: {name}");
                    }
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Could not create decoy mutex '{name}': {ex.Message}", "WARN");
                }
            }
        }

        public void DeployPipes(IEnumerable<string> pipeNames)
        {
            if (pipeNames == null) return;
            if (_cts == null) _cts = new CancellationTokenSource();

            foreach (string rawName in pipeNames)
            {
                if (string.IsNullOrWhiteSpace(rawName)) continue;
                string pipeName = rawName.Trim();

                var task = Task.Run(() => RunDecoyPipeLoopAsync(pipeName, _cts.Token));
                _pipeTasks.Add(task);
                Helper.WriteToLog($"Listening on tripwire decoy pipe: \\\\.\\pipe\\{pipeName}");
            }
        }

        private async Task RunDecoyPipeLoopAsync(string pipeName, CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                NamedPipeServerStream server = null;
                try
                {
                    server = CreateDecoyPipeServer(pipeName);
                    await server.WaitForConnectionAsync(token).ConfigureAwait(false);

                    ActorAttribution caller = IdentifyPipeClient(server);
                    Helper.WriteToLog(
                        $"ALERT: Tripwire decoy pipe '\\\\.\\pipe\\{pipeName}' was probed by {caller.Summary}!",
                        "ALERT");

                    DateTime now = DateTime.UtcNow;
                    DateTime prev = _lastPipeAlertUtc.GetOrAdd(pipeName, DateTime.MinValue);
                    if ((now - prev).TotalSeconds >= _alertCooldownSeconds)
                    {
                        _lastPipeAlertUtc[pipeName] = now;
                        _onPipeProbed?.Invoke(pipeName, caller);
                    }

                    // Briefly acknowledge then close cleanly
                    try { server.Disconnect(); } catch { }
                    server.Dispose();
                    server = null;
                }
                catch (OperationCanceledException)
                {
                    server?.Dispose();
                    break;
                }
                catch (Exception ex)
                {
                    server?.Dispose();
                    if (!token.IsCancellationRequested)
                    {
                        Helper.WriteToLog($"Decoy pipe '{pipeName}' error: {ex.Message}", "WARN");
                        try { await Task.Delay(2000, token).ConfigureAwait(false); } catch { break; }
                    }
                }
            }
        }

        private static ActorAttribution IdentifyPipeClient(NamedPipeServerStream server)
        {
            try
            {
                IntPtr handle = server.SafePipeHandle.DangerousGetHandle();
                if (GetNamedPipeClientProcessId(handle, out uint clientPid) && clientPid > 0)
                {
                    string imgPath = ProcessForensicsService.TryGetProcessImagePath((int)clientPid);
                    string procName = !string.IsNullOrEmpty(imgPath) ? Path.GetFileName(imgPath) : "unknown";
                    if (procName == "unknown")
                    {
                        try
                        {
                            using (var proc = Process.GetProcessById((int)clientPid))
                            {
                                procName = proc.ProcessName + ".exe";
                            }
                        }
                        catch { }
                    }
                    return new ActorAttribution
                    {
                        Pid = (int)clientPid,
                        ProcessName = procName,
                        ImagePath = imgPath,
                        Source = "GetNamedPipeClientProcessId"
                    };
                }
            }
            catch { }
            return new ActorAttribution { ProcessName = "unknown process", Source = "NamedPipe" };
        }

        private static NamedPipeServerStream CreateDecoyPipeServer(string pipeName)
        {
            bool needsCrossSessionAcl = !Environment.UserInteractive || (WindowsIdentity.GetCurrent()?.IsSystem ?? false);

            if (needsCrossSessionAcl)
            {
                try
                {
                    var sec = new PipeSecurity();
                    sec.AddAccessRule(new PipeAccessRule(
                        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                        PipeAccessRights.FullControl,
                        AccessControlType.Allow));
                    sec.AddAccessRule(new PipeAccessRule(
                        new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                        PipeAccessRights.FullControl,
                        AccessControlType.Allow));
                    sec.AddAccessRule(new PipeAccessRule(
                        new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                        PipeAccessRights.ReadWrite,
                        AccessControlType.Allow));

                    return new NamedPipeServerStream(
                        pipeName,
                        PipeDirection.InOut,
                        4,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        1024,
                        1024,
                        sec);
                }
                catch { }
            }

            return new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                4,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);
        }

        private static Mutex TryCreateMutex(string name)
        {
            bool isService = !Environment.UserInteractive || (WindowsIdentity.GetCurrent()?.IsSystem ?? false);

            try
            {
                if (isService)
                {
                    var sec = new MutexSecurity();
                    sec.AddAccessRule(new MutexAccessRule(
                        new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                        MutexRights.Synchronize | MutexRights.ReadPermissions,
                        AccessControlType.Allow));
                    sec.AddAccessRule(new MutexAccessRule(
                        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                        MutexRights.FullControl,
                        AccessControlType.Allow));

                    return new Mutex(initiallyOwned: false, name: name, createdNew: out _, mutexSecurity: sec);
                }

                return new Mutex(initiallyOwned: false, name: name);
            }
            catch (UnauthorizedAccessException) when (name.StartsWith(@"Global\", StringComparison.OrdinalIgnoreCase))
            {
                // Non-elevated interactive fallback: use Local\ namespace
                string localName = @"Local\" + name.Substring(@"Global\".Length);
                return new Mutex(initiallyOwned: false, name: localName);
            }
        }

        public void CleanUp()
        {
            if (_cts != null)
            {
                try { _cts.Cancel(); } catch { }
                try { Task.WaitAll(_pipeTasks.ToArray(), 1000); } catch { }
                _pipeTasks.Clear();
                _cts.Dispose();
                _cts = null;
            }

            foreach (var m in _heldMutexes)
            {
                try { m.Dispose(); } catch { }
            }
            _heldMutexes.Clear();
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            CleanUp();
        }
    }
}
