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
    /// Multi-client Named Pipe server that streams real-time security alerts from the
    /// Session 0 Windows Service to user-land VaccinationNotifier instances in interactive sessions.
    /// </summary>
    public sealed class NamedPipeNotificationServer : IDisposable
    {
        private readonly string _pipeName;
        private readonly Func<int> _activeGoatCountProvider;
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
                Writer = new StreamWriter(pipe, new UTF8Encoding(false)) { AutoFlush = true };
            }

            public void Dispose()
            {
                try { Writer.Dispose(); } catch { }
                try { Pipe.Dispose(); } catch { }
            }
        }

        public NamedPipeNotificationServer(string pipeName, Func<int> activeGoatCountProvider)
        {
            _pipeName = string.IsNullOrWhiteSpace(pipeName) ? VaccinePaths.PipeName : pipeName;
            _activeGoatCountProvider = activeGoatCountProvider ?? (() => 0);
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
            catch
            {
                // Best effort
            }

            try
            {
                _cts.Cancel();
            }
            catch { }

            lock (_clientsLock)
            {
                foreach (var c in _clients)
                {
                    c.Dispose();
                }
                _clients.Clear();
            }

            try
            {
                _acceptTask?.Wait(1000);
            }
            catch { }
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
                    server = null; // Ownership transferred

                    lock (_clientsLock)
                    {
                        _clients.Add(client);
                    }

                    Helper.WriteToLog("User-land VaccinationNotifier connected via IPC pipe.");

                    // Send initial ServiceHello with current active decoy count
                    var hello = NotificationEvent.Create(
                        NotificationEventTypes.ServiceHello,
                        "Connected to Vaccination Service.");
                    hello.ActiveGoatCount = _activeGoatCountProvider();

                    try
                    {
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

                    // Monitor client disconnect asynchronously in the background
                    _ = Task.Run(() => MonitorClientDisconnectAsync(client, token), token);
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

        private async Task MonitorClientDisconnectAsync(ClientConnection client, CancellationToken token)
        {
            var buffer = new byte[256];
            try
            {
                while (!token.IsCancellationRequested && client.Pipe.IsConnected)
                {
                    int bytesRead = await client.Pipe.ReadAsync(buffer, 0, buffer.Length, token).ConfigureAwait(false);
                    if (bytesRead == 0)
                    {
                        break; // Client disconnected cleanly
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
            // Apply cross-session PipeSecurity when running as LocalSystem / non-interactive service
            // so Session 1 user-land VaccinationNotifier instances can connect without Access Denied.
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
