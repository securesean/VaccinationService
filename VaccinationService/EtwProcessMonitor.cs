using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using VaccinationCommon;

namespace VaccinationService
{
    /// <summary>
    /// Lightweight, zero-dependency real-time ETW consumer for Microsoft-Windows-Kernel-Audit-API-Calls
    /// ({e02a841c-75a3-4fa7-afc8-ae09cf9b7f23}), Event ID 6 (KERNEL_AUDIT_API_TERMINATEPROCESS).
    /// Records exact caller PID + image name whenever any process invokes TerminateProcess, enabling
    /// instant killer attribution without requiring Sysmon or a kernel driver when running elevated.
    /// </summary>
    public sealed class EtwProcessMonitor : IDisposable
    {
        private const string SessionName = "VaccinationService_TerminateAudit";
        private static readonly Guid KernelAuditApiCallsProvider = new Guid("e02a841c-75a3-4fa7-afc8-ae09cf9b7f23");

        private const uint WNODE_FLAG_TRACED_GUID = 0x00020000;
        private const uint EVENT_TRACE_REAL_TIME_MODE = 0x00000100;
        private const uint PROCESS_TRACE_MODE_REAL_TIME = 0x00000100;
        private const uint PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000;
        private const uint EVENT_TRACE_CONTROL_STOP = 1;
        private const uint EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1;
        private const byte TRACE_LEVEL_INFORMATION = 4;
        private const ushort EventIdTerminateProcess = 6;

        public sealed class TerminateAttribution
        {
            public int TargetPid { get; set; }
            public int CallerPid { get; set; }
            public string CallerImage { get; set; }
            public string CallerPath { get; set; }
            public DateTime TimestampUtc { get; set; }
        }

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate void EventRecordCallback(IntPtr eventRecord);

        // Verified byte-for-byte against Windows SDK wmistr.h, evntrace.h, and evntcons.h
        [StructLayout(LayoutKind.Sequential)]
        internal struct WNODE_HEADER
        {
            public uint BufferSize;
            public uint ProviderId;
            public ulong HistoricalContext;
            public long TimeStamp;
            public Guid Guid;
            public uint ClientContext;
            public uint Flags;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct EVENT_TRACE_PROPERTIES
        {
            public WNODE_HEADER Wnode;
            public uint BufferSize;
            public uint MinimumBuffers;
            public uint MaximumBuffers;
            public uint MaximumFileSize;
            public uint LogFileMode;
            public uint FlushTimer;
            public uint EnableFlags;
            public int AgeLimit;
            public uint NumberOfBuffers;
            public uint FreeBuffers;
            public uint EventsLost;
            public uint BuffersWritten;
            public uint LogBuffersLost;
            public uint RealTimeBuffersLost;
            public IntPtr LoggerThreadId;
            public uint LogFileNameOffset;
            public uint LoggerNameOffset;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct EVENT_DESCRIPTOR
        {
            public ushort Id;
            public byte Version;
            public byte Channel;
            public byte Level;
            public byte Opcode;
            public ushort Task;
            public ulong Keyword;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct EVENT_HEADER
        {
            public ushort Size;
            public ushort HeaderType;
            public ushort Flags;
            public ushort EventProperty;
            public uint ThreadId;
            public uint ProcessId;
            public long TimeStamp;
            public Guid ProviderId;
            public EVENT_DESCRIPTOR EventDescriptor;
            public ulong ProcessorTime;
            public Guid ActivityId;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct ETW_BUFFER_CONTEXT
        {
            public byte ProcessorNumber;
            public byte Alignment;
            public ushort LoggerId;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct EVENT_RECORD
        {
            public EVENT_HEADER EventHeader;
            public ETW_BUFFER_CONTEXT BufferContext;
            public ushort ExtendedDataCount;
            public ushort UserDataLength;
            public IntPtr ExtendedData;
            public IntPtr UserData;
            public IntPtr UserContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct EVENT_TRACE_HEADER
        {
            public ushort Size;
            public ushort FieldTypeFlags;
            public uint Version;
            public uint ThreadId;
            public uint ProcessId;
            public long TimeStamp;
            public Guid Guid;
            public ulong ProcessorTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct EVENT_TRACE
        {
            public EVENT_TRACE_HEADER Header;
            public uint InstanceId;
            public uint ParentInstanceId;
            public Guid ParentGuid;
            public IntPtr MofData;
            public uint MofLength;
            public uint ClientContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct SYSTEMTIME
        {
            public ushort wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct TIME_ZONE_INFORMATION
        {
            public int Bias;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string StandardName;
            public SYSTEMTIME StandardDate;
            public int StandardBias;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string DaylightName;
            public SYSTEMTIME DaylightDate;
            public int DaylightBias;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct TRACE_LOGFILE_HEADER
        {
            public uint BufferSize;
            public uint Version;
            public uint ProviderVersion;
            public uint NumberOfProcessors;
            public long EndTime;
            public uint TimerResolution;
            public uint MaximumFileSize;
            public uint LogFileMode;
            public uint BuffersWritten;
            public uint StartBuffers;
            public uint PointerSize;
            public uint EventsLost;
            public uint CpuSpeedInMHz;
            public IntPtr LoggerName;
            public IntPtr LogFileName;
            public TIME_ZONE_INFORMATION TimeZone;
            public long BootTime;
            public long PerfFreq;
            public long StartTime;
            public uint ReservedFlags;
            public uint BuffersLost;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct EVENT_TRACE_LOGFILEW
        {
            [MarshalAs(UnmanagedType.LPWStr)]
            public string LogFileName;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string LoggerName;
            public long CurrentTime;
            public uint BuffersRead;
            public uint ProcessTraceMode;
            public EVENT_TRACE CurrentEvent;
            public TRACE_LOGFILE_HEADER LogfileHeader;
            public IntPtr BufferCallback;
            public uint BufferSize;
            public uint Filled;
            public uint EventsLost;
            public IntPtr EventRecordCallback;
            public uint IsKernelTrace;
            public IntPtr Context;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint StartTraceW(out ulong sessionHandle, string instanceName, IntPtr properties);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint ControlTraceW(ulong sessionHandle, string instanceName, IntPtr properties, uint controlCode);

        [DllImport("advapi32.dll")]
        private static extern uint EnableTraceEx2(
            ulong traceHandle,
            ref Guid providerId,
            uint controlCode,
            byte level,
            ulong matchAnyKeyword,
            ulong matchAllKeyword,
            uint timeout,
            IntPtr enableParameters);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern ulong OpenTraceW(ref EVENT_TRACE_LOGFILEW logfile);

        [DllImport("advapi32.dll")]
        private static extern uint ProcessTrace(ulong[] handleArray, uint handleCount, IntPtr startTime, IntPtr endTime);

        [DllImport("advapi32.dll")]
        private static extern uint CloseTrace(ulong traceHandle);

        private readonly ConcurrentDictionary<int, TerminateAttribution> _recentTerminations =
            new ConcurrentDictionary<int, TerminateAttribution>();

        private ulong _sessionHandle;
        private ulong _traceHandle = ulong.MaxValue;
        private Thread _processThread;
        private EventRecordCallback _callbackDelegate;
        private volatile bool _running;

        public bool IsRunning => _running;

        /// <summary>
        /// Exposes verified marshaled struct sizes for automated layout regression tests.
        /// </summary>
        public static void GetVerifiedStructLayout(
            out int wnodeSize,
            out int propsSize,
            out int eventTraceHeaderSize,
            out int eventTraceSize,
            out int logfileHeaderSize,
            out int logfileSize,
            out int eventRecordCallbackOffset,
            out int eventRecordSize)
        {
            wnodeSize = Marshal.SizeOf(typeof(WNODE_HEADER));
            propsSize = Marshal.SizeOf(typeof(EVENT_TRACE_PROPERTIES));
            eventTraceHeaderSize = Marshal.SizeOf(typeof(EVENT_TRACE_HEADER));
            eventTraceSize = Marshal.SizeOf(typeof(EVENT_TRACE));
            logfileHeaderSize = Marshal.SizeOf(typeof(TRACE_LOGFILE_HEADER));
            logfileSize = Marshal.SizeOf(typeof(EVENT_TRACE_LOGFILEW));
            eventRecordCallbackOffset = Marshal.OffsetOf(typeof(EVENT_TRACE_LOGFILEW), "EventRecordCallback").ToInt32();
            eventRecordSize = Marshal.SizeOf(typeof(EVENT_RECORD));
        }

        public void Start()
        {
            if (_running) return;

            try
            {
                // Stop any stale session left over from a prior crashed service run
                StopSessionByName();

                IntPtr props = AllocateTraceProperties();
                try
                {
                    uint status = StartTraceW(out _sessionHandle, SessionName, props);
                    if (status != 0)
                    {
                        Helper.WriteToLog(
                            $"ETW TerminateProcess monitor unavailable (StartTraceW error {status}; requires LocalSystem/Administrator). Falling back to Sysmon if installed.");
                        return;
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(props);
                }

                Guid provider = KernelAuditApiCallsProvider;
                uint enableStatus = EnableTraceEx2(
                    _sessionHandle,
                    ref provider,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION,
                    ulong.MaxValue,
                    0,
                    0,
                    IntPtr.Zero);

                if (enableStatus != 0)
                {
                    Helper.WriteToLog($"ETW EnableTraceEx2 failed (error {enableStatus}); stopping ETW session.", "WARN");
                    StopSessionByName();
                    return;
                }

                _callbackDelegate = OnEventRecord;
                var logfile = new EVENT_TRACE_LOGFILEW
                {
                    LoggerName = SessionName,
                    ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
                    EventRecordCallback = Marshal.GetFunctionPointerForDelegate(_callbackDelegate)
                };

                _traceHandle = OpenTraceW(ref logfile);
                if (_traceHandle == ulong.MaxValue || _traceHandle == 0)
                {
                    Helper.WriteToLog($"ETW OpenTraceW failed (Win32 error {Marshal.GetLastWin32Error()}); stopping ETW session.", "WARN");
                    StopSessionByName();
                    return;
                }

                _running = true;
                _processThread = new Thread(() =>
                {
                    try
                    {
                        ProcessTrace(new[] { _traceHandle }, 1, IntPtr.Zero, IntPtr.Zero);
                    }
                    catch { }
                    finally
                    {
                        _running = false;
                    }
                })
                {
                    IsBackground = true,
                    Name = "EtwTerminateMonitor"
                };
                _processThread.Start();

                Helper.WriteToLog("Real-time ETW TerminateProcess monitor active (Microsoft-Windows-Kernel-Audit-API-Calls).");
            }
            catch (Exception ex)
            {
                Helper.WriteToLog($"ETW monitor startup skipped: {ex.Message}", "WARN");
                Stop();
            }
        }

        private void OnEventRecord(IntPtr recordPtr)
        {
            if (recordPtr == IntPtr.Zero) return;
            try
            {
                var record = (EVENT_RECORD)Marshal.PtrToStructure(recordPtr, typeof(EVENT_RECORD));
                if (record.EventHeader.EventDescriptor.Id != EventIdTerminateProcess)
                    return;

                if (record.UserData == IntPtr.Zero || record.UserDataLength < 4)
                    return;

                int callerPid = (int)record.EventHeader.ProcessId;
                int targetPid = Marshal.ReadInt32(record.UserData);
                if (targetPid <= 0 || callerPid <= 0 || callerPid == targetPid)
                    return;

                string callerPath = ProcessForensicsService.TryGetProcessImagePath(callerPid);
                string callerImage = !string.IsNullOrEmpty(callerPath)
                    ? System.IO.Path.GetFileName(callerPath)
                    : "unknown";
                if (callerImage == "unknown")
                {
                    try
                    {
                        using (var proc = Process.GetProcessById(callerPid))
                        {
                            callerImage = proc.ProcessName + ".exe";
                        }
                    }
                    catch { }
                }

                _recentTerminations[targetPid] = new TerminateAttribution
                {
                    TargetPid = targetPid,
                    CallerPid = callerPid,
                    CallerImage = callerImage,
                    CallerPath = callerPath,
                    TimestampUtc = DateTime.UtcNow
                };

                if (_recentTerminations.Count > 256)
                {
                    DateTime cutoff = DateTime.UtcNow.AddMinutes(-2);
                    foreach (var kv in _recentTerminations)
                    {
                        if (kv.Value.TimestampUtc < cutoff)
                        {
                            _recentTerminations.TryRemove(kv.Key, out _);
                        }
                    }
                }
            }
            catch { }
        }

        public TerminateAttribution TryGetRecentKiller(int targetPid, int maxAgeSeconds = 30)
        {
            if (_recentTerminations.TryGetValue(targetPid, out var attr))
            {
                if ((DateTime.UtcNow - attr.TimestampUtc).TotalSeconds <= maxAgeSeconds)
                {
                    return attr;
                }
            }
            return null;
        }

        public void Stop()
        {
            _running = false;

            if (_traceHandle != ulong.MaxValue && _traceHandle != 0)
            {
                try { CloseTrace(_traceHandle); } catch { }
                _traceHandle = ulong.MaxValue;
            }

            StopSessionByName();

            if (_processThread != null && _processThread.IsAlive)
            {
                try { _processThread.Join(1000); } catch { }
                _processThread = null;
            }
        }

        private static void StopSessionByName()
        {
            IntPtr props = AllocateTraceProperties();
            try
            {
                ControlTraceW(0, SessionName, props, EVENT_TRACE_CONTROL_STOP);
            }
            catch { }
            finally
            {
                Marshal.FreeHGlobal(props);
            }
        }

        private static IntPtr AllocateTraceProperties()
        {
            int structSize = Marshal.SizeOf(typeof(EVENT_TRACE_PROPERTIES));
            int nameBytes = (SessionName.Length + 1) * 2 + 64;
            int totalSize = structSize + nameBytes;

            IntPtr ptr = Marshal.AllocHGlobal(totalSize);
            for (int i = 0; i < totalSize; i++) Marshal.WriteByte(ptr, i, 0);

            var props = new EVENT_TRACE_PROPERTIES
            {
                Wnode = new WNODE_HEADER
                {
                    BufferSize = (uint)totalSize,
                    Flags = WNODE_FLAG_TRACED_GUID,
                    ClientContext = 1 // QPC
                },
                LogFileMode = EVENT_TRACE_REAL_TIME_MODE,
                BufferSize = 64,
                MinimumBuffers = 2,
                MaximumBuffers = 16,
                FlushTimer = 1,
                LoggerNameOffset = (uint)structSize
            };

            Marshal.StructureToPtr(props, ptr, false);
            return ptr;
        }

        public void Dispose()
        {
            Stop();
        }
    }
}
