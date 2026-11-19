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
        private Task _loopTask;

        public event Action<NotificationEvent> EventReceived;
        public event Action<bool, int> ConnectionStateChanged;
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
                        ConnectionStateChanged?.Invoke(true, 0);

                        using (var reader = new StreamReader(pipe, new UTF8Encoding(false)))
                        {
                            while (!token.IsCancellationRequested && pipe.IsConnected)
                            {
                                string line = await ReadLineWithCancellationAsync(reader, token).ConfigureAwait(false);
                                if (line == null)
                                    break; // Server closed pipe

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
                                         string.Equals(evt.EventType, NotificationEventTypes.Heartbeat, StringComparison.OrdinalIgnoreCase))
                                {
                                    ConnectionStateChanged?.Invoke(true, evt.ActiveGoatCount);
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

                if (wasConnected)
                {
                    ConnectionStateChanged?.Invoke(false, 0);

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
                {
                    throw new OperationCanceledException(token);
                }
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
