using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using VaccinationCommon;

namespace VaccinationService
{
    /// <summary>
    /// Bidirectional multi-client Named Pipe server that streams real-time security alerts
    /// from the Session 0 Windows Service to user-land VaccinationNotifier instances AND receives
    /// user commands (Pause / Gaming Mode, Resume, Status).
    /// </summary>
    public sealed class NamedPipeNotificationServer : IDisposable
    {
        private readonly string _pipeName;
        private readonly Func<NotificationEvent> _helloFactory;
        private readonly Action<IpcCommand> _onCommandReceived;
        private readonly object _clientsLock = new object();
        private readonly List<ClientConnection> _clients = new List<ClientConnection>();
        private CancellationTokenSource _cts;
        private Task _acceptTask;
        private bool _disposed;

        private sealed class ClientConnection : IDisposable
        {
            public NamedPipeServerStream Pipe { get; }
            public StreamWriter Writer { get; }
            public object WriteLock { get; } = new object();

            public ClientConnection(NamedPipeServerStream pipe)
            {
                Pipe = pipe;
                Writer = new StreamWriter(pipe, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };
            }

            public void Dispose()
            {
                try { Writer.Dispose(); } catch { }
                try { Pipe.Dispose(); } catch { }
            }
        }

        public NamedPipeNotificationServer(
            string pipeName,
            Func<NotificationEvent> helloFactory,
            Action<IpcCommand> onCommandReceived = null)
        {
            _pipeName = string.IsNullOrWhiteSpace(pipeName) ? VaccinePaths.PipeName : pipeName;
            _helloFactory = helloFactory ?? (() => NotificationEvent.Create(NotificationEventTypes.ServiceHello));
            _onCommandReceived = onCommandReceived;
        }

        public string PipeName => _pipeName;

        public void Start()
        {
            if (_cts != null) return;
            _cts = new CancellationTokenSource();
            _acceptTask = Task.Run(() => AcceptLoopAsync(_cts.Token));
            Helper.WriteToLog($"IPC Named Pipe server listening on \\\\.\\pipe\\{_pipeName}");
        }

        public void Broadcast(NotificationEvent evt)
        {
            if (evt == null) return;
            string line = evt.ToJsonLine();

            List<ClientConnection> snapshot;
            lock (_clientsLock)
            {
                snapshot = new List<ClientConnection>(_clients);
            }

            var dead = new List<ClientConnection>();
            foreach (var client in snapshot)
            {
                try
                {
                    lock (client.WriteLock)
                    {
                        if (!client.Pipe.IsConnected)
                        {
                            dead.Add(client);
                            continue;
                        }
                        client.Writer.WriteLine(line);
                    }
                }
                catch
                {
                    dead.Add(client);
                }
            }

            if (dead.Count > 0)
            {
                lock (_clientsLock)
                {
                    foreach (var d in dead)
                    {
                        _clients.Remove(d);
                        d.Dispose();
                    }
                }
            }
        }

        public void StopAndNotifyShutdown()
        {
            if (_cts == null) return;

            try
            {
                var stoppingEvt = NotificationEvent.Create(
                    NotificationEventTypes.ServiceStopping,
                    "Vaccination Service is shutting down cleanly.");
                Broadcast(stoppingEvt);
            }
            catch { }

            try { _cts.Cancel(); } catch { }

            lock (_clientsLock)
            {
                foreach (var c in _clients)
                {
                    c.Dispose();
                }
                _clients.Clear();
            }

            try { _acceptTask?.Wait(1000); } catch { }
        }

        private async Task AcceptLoopAsync(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                NamedPipeServerStream server = null;
                try
                {
                    server = CreateSecuredPipeServer();
                    await server.WaitForConnectionAsync(token).ConfigureAwait(false);

                    var client = new ClientConnection(server);
                    server = null;

                    lock (_clientsLock)
                    {
                        _clients.Add(client);
                    }

                    Helper.WriteToLog("User-land VaccinationNotifier connected via IPC pipe.");

                    try
                    {
                        NotificationEvent hello = _helloFactory();
                        lock (client.WriteLock)
                        {
                            client.Writer.WriteLine(hello.ToJsonLine());
                        }
                    }
                    catch
                    {
                        RemoveClient(client);
                        continue;
                    }

                    _ = Task.Run(() => ReadClientCommandsAsync(client, token), token);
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
                        Helper.WriteToLog($"IPC pipe accept error: {ex.Message}", "WARN");
                        try { await Task.Delay(500, token).ConfigureAwait(false); } catch { break; }
                    }
                }
            }
        }

        private async Task ReadClientCommandsAsync(ClientConnection client, CancellationToken token)
        {
            try
            {
                using (var reader = new StreamReader(client.Pipe, new UTF8Encoding(false), false, 1024, leaveOpen: true))
                {
                    while (!token.IsCancellationRequested && client.Pipe.IsConnected)
                    {
                        string line = await ReadLineWithCancellationAsync(reader, token).ConfigureAwait(false);
                        if (line == null)
                            break;

                        if (string.IsNullOrWhiteSpace(line))
                            continue;

                        try
                        {
                            var cmd = IpcCommand.FromJsonLine(line);
                            if (cmd != null && !string.IsNullOrWhiteSpace(cmd.Command))
                            {
                                Helper.WriteToLog($"Received IPC command from notifier: {cmd.Command} (DurationMinutes={cmd.DurationMinutes})");
                                _onCommandReceived?.Invoke(cmd);
                            }
                        }
                        catch (Exception ex)
                        {
                            Helper.WriteToLog($"Malformed IPC command ignored: {ex.Message}", "WARN");
                        }
                    }
                }
            }
            catch
            {
                // Client disconnected or server shutting down
            }
            finally
            {
                RemoveClient(client);
            }
        }

        private static async Task<string> ReadLineWithCancellationAsync(StreamReader reader, CancellationToken token)
        {
            var readTask = reader.ReadLineAsync();
            var cancelTcs = new TaskCompletionSource<bool>();
            using (token.Register(() => cancelTcs.TrySetResult(true)))
            {
                Task completed = await Task.WhenAny(readTask, cancelTcs.Task).ConfigureAwait(false);
                if (completed == cancelTcs.Task)
                    throw new OperationCanceledException(token);
                return await readTask.ConfigureAwait(false);
            }
        }

        private void RemoveClient(ClientConnection client)
        {
            lock (_clientsLock)
            {
                if (_clients.Remove(client))
                {
                    client.Dispose();
                }
            }
        }

        private NamedPipeServerStream CreateSecuredPipeServer()
        {
            bool needsCrossSessionAcl = !Environment.UserInteractive || (WindowsIdentity.GetCurrent()?.IsSystem ?? false);

            if (needsCrossSessionAcl)
            {
                try
                {
                    var pipeSecurity = new PipeSecurity();

                    pipeSecurity.AddAccessRule(new PipeAccessRule(
                        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                        PipeAccessRights.FullControl,
                        AccessControlType.Allow));

                    pipeSecurity.AddAccessRule(new PipeAccessRule(
                        new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                        PipeAccessRights.FullControl,
                        AccessControlType.Allow));

                    pipeSecurity.AddAccessRule(new PipeAccessRule(
                        new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                        PipeAccessRights.ReadWrite,
                        AccessControlType.Allow));

                    return new NamedPipeServerStream(
                        _pipeName,
                        PipeDirection.InOut,
                        NamedPipeServerStream.MaxAllowedServerInstances,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        4096,
                        4096,
                        pipeSecurity);
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Could not apply custom PipeSecurity ({ex.Message}); using default DACL.", "WARN");
                }
            }

            return new NamedPipeServerStream(
                _pipeName,
                PipeDirection.InOut,
                NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            StopAndNotifyShutdown();
            _cts?.Dispose();
        }
    }
}
