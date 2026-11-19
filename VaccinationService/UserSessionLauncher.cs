using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace VaccinationService
{
    /// <summary>
    /// Launches decoy goat processes either inside the active interactive user desktop session
    /// (so user-land malware sees their stealth windows via FindWindow/EnumWindows and can trigger
    /// kill alerts) or in the current session as a fallback (pre-logon boot or interactive console mode).
    /// </summary>
    internal static class UserSessionLauncher
    {
        private const uint INVALID_SESSION_ID = 0xFFFFFFFF;
        private const uint MAXIMUM_ALLOWED = 0x2000000;
        private const int SecurityImpersonation = 2;
        private const int TokenPrimary = 1;
        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint NORMAL_PRIORITY_CLASS = 0x00000020;

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public uint dwX;
            public uint dwY;
            public uint dwXSize;
            public uint dwYSize;
            public uint dwXCountChars;
            public uint dwYCountChars;
            public uint dwFillAttribute;
            public uint dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public uint dwProcessId;
            public uint dwThreadId;
        }

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DuplicateTokenEx(
            IntPtr hExistingToken,
            uint dwDesiredAccess,
            ref SECURITY_ATTRIBUTES lpTokenAttributes,
            int impersonationLevel,
            int tokenType,
            out IntPtr phNewToken);

        [DllImport("userenv.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, [MarshalAs(UnmanagedType.Bool)] bool bInherit);

        [DllImport("userenv.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessAsUserW(
            IntPtr hToken,
            string lpApplicationName,
            StringBuilder lpCommandLine,
            ref SECURITY_ATTRIBUTES lpProcessAttributes,
            ref SECURITY_ATTRIBUTES lpThreadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static int GetActiveConsoleSessionId()
        {
            uint id = WTSGetActiveConsoleSessionId();
            return id == INVALID_SESSION_ID ? -1 : (int)id;
        }

        public static Process LaunchGoat(string exePath, IDictionary<string, string> envOverrides, bool preferUserSession)
        {
            int currentSession = Process.GetCurrentProcess().SessionId;

            // Only need cross-session CreateProcessAsUser when running inside Session 0 as a Windows Service
            if (preferUserSession && currentSession == 0)
            {
                uint activeSession = WTSGetActiveConsoleSessionId();
                if (activeSession != INVALID_SESSION_ID && activeSession != 0)
                {
                    try
                    {
                        Process proc = TryLaunchInSession(activeSession, exePath, envOverrides);
                        if (proc != null)
                        {
                            return proc;
                        }
                    }
                    catch (Exception ex)
                    {
                        Helper.WriteToLog(
                            $"Could not launch '{Path.GetFileName(exePath)}' in user session {activeSession} ({ex.Message}); falling back to Session 0.",
                            "WARN");
                    }
                }
            }

            return LaunchInCurrentSession(exePath, envOverrides);
        }

        private static Process LaunchInCurrentSession(string exePath, IDictionary<string, string> envOverrides)
        {
            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                WorkingDirectory = Path.GetDirectoryName(exePath),
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };

            if (envOverrides != null)
            {
                foreach (var kv in envOverrides)
                {
                    if (!string.IsNullOrEmpty(kv.Key) && kv.Value != null)
                    {
                        psi.EnvironmentVariables[kv.Key] = kv.Value;
                    }
                }
            }

            var process = new Process { StartInfo = psi };
            process.Start();
            return process;
        }

        private static Process TryLaunchInSession(uint sessionId, string exePath, IDictionary<string, string> envOverrides)
        {
            IntPtr userToken = IntPtr.Zero;
            IntPtr primaryToken = IntPtr.Zero;
            IntPtr baseEnvBlock = IntPtr.Zero;
            IntPtr customEnvBlock = IntPtr.Zero;

            try
            {
                if (!WTSQueryUserToken(sessionId, out userToken))
                {
                    return null;
                }

                var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)) };
                if (!DuplicateTokenEx(userToken, MAXIMUM_ALLOWED, ref sa, SecurityImpersonation, TokenPrimary, out primaryToken))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "DuplicateTokenEx failed");
                }

                // Build merged Unicode environment block from user's environment + VAC_* overrides
                var envDict = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (CreateEnvironmentBlock(out baseEnvBlock, primaryToken, false))
                {
                    ParseUnicodeEnvironmentBlock(baseEnvBlock, envDict);
                }

                if (envOverrides != null)
                {
                    foreach (var kv in envOverrides)
                    {
                        if (!string.IsNullOrEmpty(kv.Key) && kv.Value != null)
                        {
                            envDict[kv.Key] = kv.Value;
                        }
                    }
                }

                customEnvBlock = AllocateUnicodeEnvironmentBlock(envDict);

                var si = new STARTUPINFO
                {
                    cb = Marshal.SizeOf(typeof(STARTUPINFO)),
                    lpDesktop = @"winsta0\default"
                };

                var procSa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)) };
                var threadSa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)) };

                var cmdLine = new StringBuilder("\"" + exePath + "\"");
                uint creationFlags = NORMAL_PRIORITY_CLASS | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;

                if (!CreateProcessAsUserW(
                    primaryToken,
                    exePath,
                    cmdLine,
                    ref procSa,
                    ref threadSa,
                    false,
                    creationFlags,
                    customEnvBlock,
                    Path.GetDirectoryName(exePath),
                    ref si,
                    out PROCESS_INFORMATION pi))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessAsUserW failed");
                }

                try
                {
                    return Process.GetProcessById((int)pi.dwProcessId);
                }
                finally
                {
                    if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
                    if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
                }
            }
            finally
            {
                if (customEnvBlock != IntPtr.Zero) Marshal.FreeHGlobal(customEnvBlock);
                if (baseEnvBlock != IntPtr.Zero) DestroyEnvironmentBlock(baseEnvBlock);
                if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
                if (userToken != IntPtr.Zero) CloseHandle(userToken);
            }
        }

        private static void ParseUnicodeEnvironmentBlock(IntPtr envPtr, IDictionary<string, string> target)
        {
            if (envPtr == IntPtr.Zero) return;
            long offset = 0;
            while (true)
            {
                string entry = Marshal.PtrToStringUni(new IntPtr(envPtr.ToInt64() + offset));
                if (string.IsNullOrEmpty(entry))
                    break;

                offset += (entry.Length + 1) * 2;
                int eq = entry.IndexOf('=');
                if (eq > 0)
                {
                    string key = entry.Substring(0, eq);
                    string val = entry.Substring(eq + 1);
                    target[key] = val;
                }
            }
        }

        private static IntPtr AllocateUnicodeEnvironmentBlock(IDictionary<string, string> env)
        {
            var sb = new StringBuilder();
            foreach (var kv in env)
            {
                sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
            }
            sb.Append('\0');

            byte[] bytes = Encoding.Unicode.GetBytes(sb.ToString());
            IntPtr ptr = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
            return ptr;
        }
    }
}
