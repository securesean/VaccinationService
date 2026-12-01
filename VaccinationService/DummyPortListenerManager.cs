using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using VaccinationCommon;

namespace VaccinationService
{
    /// <summary>
    /// Binds loopback-only (127.0.0.1) decoy TCP listeners for common sandbox/proxy ports
    /// (e.g. 2042 = Cuckoo Agent, 8888 = Fiddler). When any local process connects, uses
    /// iphlpapi.dll GetExtendedTcpTable to identify the exact local connecting PID/process
    /// and raises a real-time DecoyPortProbed alert.
    /// </summary>
    public sealed class DummyPortListenerManager : IDisposable
    {
        private const int AF_INET = 2;
        private const int TCP_TABLE_OWNER_PID_CONNECTIONS = 4;

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint state;
            public uint localAddr;
            public byte localPort1;
            public byte localPort2;
            public byte localPort3;
            public byte localPort4;
            public uint remoteAddr;
            public byte remotePort1;
            public byte remotePort2;
            public byte remotePort3;
            public byte remotePort4;
            public int owningPid;

            public ushort LocalPort => (ushort)((localPort1 << 8) + localPort2);
            public ushort RemotePort => (ushort)((remotePort1 << 8) + remotePort2);
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int dwOutBufLen,
            [MarshalAs(UnmanagedType.Bool)] bool sort,
            int ipVersion,
            int tblClass,
            uint reserved);

        private readonly List<TcpListener> _listeners = new List<TcpListener>();
        private readonly List<Task> _acceptTasks = new List<Task>();
        private readonly ConcurrentDictionary<int, DateTime> _lastPortAlertUtc = new ConcurrentDictionary<int, DateTime>();
        private readonly Action<int, string, ActorAttribution> _onPortProbed;
        private readonly int _alertCooldownSeconds;
        private CancellationTokenSource _cts;
        private bool _disposed;

        public DummyPortListenerManager(Action<int, string, ActorAttribution> onPortProbed, int alertCooldownSeconds = 10)
        {
            _onPortProbed = onPortProbed;
            _alertCooldownSeconds = Math.Max(0, alertCooldownSeconds);
        }

        public int ActiveListenerCount => _listeners.Count;

        public void Start(IEnumerable<DummyPortEntry> entries)
        {
            if (entries == null) return;
            _cts = new CancellationTokenSource();

            foreach (var entry in entries)
            {
                if (entry == null || !entry.Enabled || entry.Port <= 0 || entry.Port > 65535)
                    continue;

                try
                {
                    var listener = new TcpListener(IPAddress.Loopback, entry.Port);
                    listener.Start();
                    _listeners.Add(listener);

                    int actualPort = ((IPEndPoint)listener.LocalEndpoint).Port;
                    string label = string.IsNullOrWhiteSpace(entry.Label) ? $"Port {actualPort}" : entry.Label;
                    _acceptTasks.Add(Task.Run(() => AcceptLoopAsync(listener, actualPort, label, _cts.Token)));

                    Helper.WriteToLog($"Started loopback decoy TCP listener on 127.0.0.1:{actualPort} ({label}).");
                }
                catch (SocketException ex)
                {
                    Helper.WriteToLog(
                        $"Skipping decoy port 127.0.0.1:{entry.Port} ({entry.Label}): port already in use or unavailable ({ex.Message}).",
                        "WARN");
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Failed to start decoy port {entry.Port}: {ex.Message}", "WARN");
                }
            }
        }

        private async Task AcceptLoopAsync(TcpListener listener, int decoyPort, string label, CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                TcpClient client = null;
                try
                {
                    client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    var remoteEp = client.Client.RemoteEndPoint as IPEndPoint;
                    int clientLocalPort = remoteEp?.Port ?? 0;

                    // Resolve connecting process before closing the socket so the TCP row is still live
                    ActorAttribution caller = IdentifyLocalTcpClient(clientLocalPort, decoyPort);

                    Helper.WriteToLog(
                        $"ALERT: Loopback decoy port 127.0.0.1:{decoyPort} ({label}) was probed by {caller.Summary}!",
                        "ALERT");

                    DateTime now = DateTime.UtcNow;
                    DateTime prev = _lastPortAlertUtc.GetOrAdd(decoyPort, DateTime.MinValue);
                    if ((now - prev).TotalSeconds >= _alertCooldownSeconds)
                    {
                        _lastPortAlertUtc[decoyPort] = now;
                        _onPortProbed?.Invoke(decoyPort, label, caller);
                    }

                    client.Close();
                    client = null;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    client?.Close();
                    if (!token.IsCancellationRequested)
                    {
                        Helper.WriteToLog($"Decoy port {decoyPort} accept warning: {ex.Message}", "WARN");
                        try { await Task.Delay(500, token).ConfigureAwait(false); } catch { break; }
                    }
                }
            }
        }

        private static ActorAttribution IdentifyLocalTcpClient(int clientEphemeralPort, int decoyPort)
        {
            var fallback = new ActorAttribution
            {
                ProcessName = clientEphemeralPort > 0 ? $"127.0.0.1:{clientEphemeralPort}" : "local process",
                Source = "TCP Loopback"
            };

            if (clientEphemeralPort <= 0)
                return fallback;

            int bufferSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, false, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
            if (bufferSize <= 0)
                return fallback;

            IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint status = GetExtendedTcpTable(buffer, ref bufferSize, false, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
                if (status != 0)
                    return fallback;

                int rowCount = Marshal.ReadInt32(buffer);
                IntPtr rowPtr = IntPtr.Add(buffer, 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));

                for (int i = 0; i < rowCount; i++)
                {
                    var row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));
                    if (row.LocalPort == clientEphemeralPort && row.RemotePort == decoyPort && row.owningPid > 0)
                    {
                        string imgPath = ProcessForensicsService.TryGetProcessImagePath(row.owningPid);
                        string procName = !string.IsNullOrEmpty(imgPath) ? System.IO.Path.GetFileName(imgPath) : "unknown";
                        if (procName == "unknown")
                        {
                            try
                            {
                                using (var proc = Process.GetProcessById(row.owningPid))
                                {
                                    procName = proc.ProcessName + ".exe";
                                }
                            }
                            catch { }
                        }
                        return new ActorAttribution
                        {
                            Pid = row.owningPid,
                            ProcessName = procName,
                            ImagePath = imgPath,
                            Source = "GetExtendedTcpTable"
                        };
                    }
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                }
            }
            catch { }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }

            return fallback;
        }

        public void Stop()
        {
            if (_cts != null)
            {
                try { _cts.Cancel(); } catch { }
            }

            foreach (var listener in _listeners)
            {
                try { listener.Stop(); } catch { }
            }
            _listeners.Clear();

            try { Task.WaitAll(_acceptTasks.ToArray(), 1000); } catch { }
            _acceptTasks.Clear();

            _cts?.Dispose();
            _cts = null;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            Stop();
        }
    }
}
