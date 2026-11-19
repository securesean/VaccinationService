using System;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using VaccinationCommon;

namespace VaccinationNotifier
{
    internal sealed class NotificationPipeClient : IDisposable
    {
        private readonly string _pipeName;
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();
        private readonly object _writerLock = new object();
        private StreamWriter _activeWriter;
        private NamedPipeClientStream _activePipe;
        private Task _loopTask;

        public event Action<NotificationEvent> EventReceived;
        public event Action<bool, int, bool, string> ConnectionStateChanged;
        public event Action ServiceDisconnectedUnexpectedly;

        public NotificationPipeClient(string pipeName = null)
        {
            _pipeName = string.IsNullOrWhiteSpace(pipeName) ? VaccinePaths.PipeName : pipeName;
        }

        public void Start()
        {
            if (_loopTask != null) return;
            _loopTask = Task.Run(() => RunLoopAsync(_cts.Token));
        }

        public bool SendCommand(IpcCommand command)
        {
            if (command == null) return false;
            lock (_writerLock)
            {
                try
                {
                    if (_activePipe == null || !_activePipe.IsConnected || _activeWriter == null)
                        return false;
                    _activeWriter.WriteLine(command.ToJsonLine());
                    return true;
                }
                catch
                {
                    return false;
                }
            }
        }

        private async Task RunLoopAsync(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                bool wasConnected = false;
                bool receivedGracefulStop = false;

                try
                {
                    using (var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
                    {
                        await pipe.ConnectAsync(3000, token).ConfigureAwait(false);
                        wasConnected = true;

                        using (var writer = new StreamWriter(pipe, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true })
                        using (var reader = new StreamReader(pipe, new UTF8Encoding(false), false, 1024, leaveOpen: true))
                        {
                            lock (_writerLock)
                            {
                                _activePipe = pipe;
                                _activeWriter = writer;
                            }

                            ConnectionStateChanged?.Invoke(true, 0, false, null);

                            while (!token.IsCancellationRequested && pipe.IsConnected)
                            {
                                string line = await ReadLineWithCancellationAsync(reader, token).ConfigureAwait(false);
                                if (line == null)
                                    break;

                                NotificationEvent evt = null;
                                try
                                {
                                    evt = NotificationEvent.FromJsonLine(line);
                                }
                                catch
                                {
                                    continue;
                                }

                                if (evt == null) continue;

                                if (string.Equals(evt.EventType, NotificationEventTypes.ServiceStopping, StringComparison.OrdinalIgnoreCase))
                                {
                                    receivedGracefulStop = true;
                                }
                                else if (string.Equals(evt.EventType, NotificationEventTypes.ServiceHello, StringComparison.OrdinalIgnoreCase) ||
                                         string.Equals(evt.EventType, NotificationEventTypes.Heartbeat, StringComparison.OrdinalIgnoreCase) ||
                                         string.Equals(evt.EventType, NotificationEventTypes.ServicePaused, StringComparison.OrdinalIgnoreCase) ||
                                         string.Equals(evt.EventType, NotificationEventTypes.ServiceResumed, StringComparison.OrdinalIgnoreCase))
                                {
                                    ConnectionStateChanged?.Invoke(true, evt.ActiveGoatCount, evt.IsPaused, evt.ResumeAtUtc);
                                }

                                EventReceived?.Invoke(evt);
                            }
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                    // Service not running yet or pipe closed
                }
                finally
                {
                    lock (_writerLock)
                    {
                        _activeWriter = null;
                        _activePipe = null;
                    }
                }

                if (wasConnected)
                {
                    ConnectionStateChanged?.Invoke(false, 0, false, null);

                    if (!receivedGracefulStop && !token.IsCancellationRequested)
                    {
                        ServiceDisconnectedUnexpectedly?.Invoke();
                    }
                }

                try
                {
                    await Task.Delay(3000, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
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

        public void Dispose()
        {
            try { _cts.Cancel(); } catch { }
            try { _loopTask?.Wait(1000); } catch { }
            _cts.Dispose();
        }
    }
}
