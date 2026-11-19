using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;

namespace GoatExe
{
    /// <summary>
    /// Lightweight, self-contained decoy ("goat") executable.
    /// Creates an invisible, off-screen top-level Win32 window with the impersonated
    /// Window Title and Window Class Name (passed via environment variables), while
    /// keeping zero taskbar/Alt+Tab presence and 0% idle CPU usage.
    /// </summary>
    internal static class Program
    {
        private const string EnvWindowTitle = "VAC_WINDOW_TITLE";
        private const string EnvWindowClass = "VAC_WINDOW_CLASS";
        private const string EnvProcessLabel = "VAC_PROCESS_LABEL";
        private const string EnvShutdownEvent = "VAC_SHUTDOWN_EVENT";

        private const uint WS_POPUP = 0x80000000;
        private const uint WS_VISIBLE = 0x10000000;

        private const uint WS_EX_TOOLWINDOW = 0x00000080;
        private const uint WS_EX_NOACTIVATE = 0x08000000;
        private const uint WS_EX_TRANSPARENT = 0x00000020;
        private const uint WS_EX_LAYERED = 0x00080000;

        private const uint LWA_ALPHA = 0x00000002;

        private const uint WM_CLOSE = 0x0010;
        private const uint WM_DESTROY = 0x0002;
        private const int ERROR_CLASS_ALREADY_EXISTS = 1410;

        private delegate IntPtr WndProcDelegate(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        // Keep delegate rooted for the lifetime of the process so GC never collects the callback
        private static readonly WndProcDelegate _wndProc = WindowProcedure;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WNDCLASSEX
        {
            public uint cbSize;
            public uint style;
            public IntPtr lpfnWndProc;
            public int cbClsExtra;
            public int cbWndExtra;
            public IntPtr hInstance;
            public IntPtr hIcon;
            public IntPtr hCursor;
            public IntPtr hbrBackground;
            public string lpszMenuName;
            public string lpszClassName;
            public IntPtr hIconSm;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct POINT
        {
            public int x;
            public int y;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MSG
        {
            public IntPtr hwnd;
            public uint message;
            public IntPtr wParam;
            public IntPtr lParam;
            public uint time;
            public POINT pt;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern ushort RegisterClassExW(ref WNDCLASSEX lpwcx);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateWindowExW(
            uint dwExStyle,
            string lpClassName,
            string lpWindowName,
            uint dwStyle,
            int x,
            int y,
            int nWidth,
            int nHeight,
            IntPtr hWndParent,
            IntPtr hMenu,
            IntPtr hInstance,
            IntPtr lpParam);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetLayeredWindowAttributes(IntPtr hwnd, uint crKey, byte bAlpha, uint dwFlags);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint uMsg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int GetMessageW(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TranslateMessage(ref MSG lpMsg);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr DispatchMessageW(ref MSG lpMsg);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern void PostQuitMessage(int nExitCode);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [STAThread]
        private static int Main()
        {
            string windowTitle = Environment.GetEnvironmentVariable(EnvWindowTitle);
            string windowClass = Environment.GetEnvironmentVariable(EnvWindowClass);
            string shutdownEventName = Environment.GetEnvironmentVariable(EnvShutdownEvent);

            // Scrub custom VAC_* environment variables from this process's environment block
            ScrubEnvironmentVariable(EnvWindowTitle);
            ScrubEnvironmentVariable(EnvWindowClass);
            ScrubEnvironmentVariable(EnvProcessLabel);
            ScrubEnvironmentVariable(EnvShutdownEvent);

            // Derive fallback window title from stamped PE FileVersionInfo or executable stem
            if (string.IsNullOrWhiteSpace(windowTitle))
            {
                windowTitle = DeriveDefaultWindowTitle();
            }

            if (string.IsNullOrWhiteSpace(windowClass))
            {
                string stem = Path.GetFileNameWithoutExtension(Assembly.GetExecutingAssembly().Location) ?? "App";
                windowClass = stem + "MainWindowClass";
            }

            IntPtr hwnd = CreateStealthWindow(windowClass, windowTitle);
            if (hwnd == IntPtr.Zero)
            {
                // Fallback if running in a headless/restricted window station where window creation fails
                WaitWithoutWindow(shutdownEventName);
                return 0;
            }

            // Optional graceful shutdown listener (signaled by VaccinationService during clean stop)
            if (!string.IsNullOrWhiteSpace(shutdownEventName))
            {
                StartShutdownWatcher(shutdownEventName, hwnd);
            }

            // Standard Win32 message loop: 0% idle CPU, immediately responds to WM_GETTEXT / WM_CLOSE
            MSG msg;
            while (GetMessageW(out msg, IntPtr.Zero, 0, 0) > 0)
            {
                TranslateMessage(ref msg);
                DispatchMessageW(ref msg);
            }

            return 0;
        }

        private static IntPtr CreateStealthWindow(string preferredClass, string windowTitle)
        {
            IntPtr hInstance = GetModuleHandleW(null);
            string classToUse = RegisterWindowClassWithFallback(hInstance, preferredClass);
            if (string.IsNullOrEmpty(classToUse))
                return IntPtr.Zero;

            uint exStyle = WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT | WS_EX_LAYERED;
            uint style = WS_POPUP | WS_VISIBLE;

            IntPtr hwnd = CreateWindowExW(
                exStyle,
                classToUse,
                windowTitle,
                style,
                -32000, -32000, 1, 1,
                IntPtr.Zero,
                IntPtr.Zero,
                hInstance,
                IntPtr.Zero);

            if (hwnd == IntPtr.Zero && !string.Equals(classToUse, preferredClass + "_Custom", StringComparison.Ordinal))
            {
                // Built-in system class (like ConsoleWindowClass) may reject CreateWindowEx; retry with custom class
                string fallbackClass = RegisterWindowClassWithFallback(hInstance, preferredClass + "_Custom");
                if (!string.IsNullOrEmpty(fallbackClass))
                {
                    hwnd = CreateWindowExW(
                        exStyle,
                        fallbackClass,
                        windowTitle,
                        style,
                        -32000, -32000, 1, 1,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        hInstance,
                        IntPtr.Zero);
                }
            }

            if (hwnd != IntPtr.Zero)
            {
                // Alpha = 0 ensures complete visual invisibility while keeping IsWindowVisible() == true
                SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA);
            }

            return hwnd;
        }

        private static string RegisterWindowClassWithFallback(IntPtr hInstance, string className)
        {
            var wc = new WNDCLASSEX
            {
                cbSize = (uint)Marshal.SizeOf(typeof(WNDCLASSEX)),
                style = 0,
                lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProc),
                cbClsExtra = 0,
                cbWndExtra = 0,
                hInstance = hInstance,
                hIcon = IntPtr.Zero,
                hCursor = IntPtr.Zero,
                hbrBackground = IntPtr.Zero,
                lpszMenuName = null,
                lpszClassName = className,
                hIconSm = IntPtr.Zero
            };

            ushort atom = RegisterClassExW(ref wc);
            if (atom != 0)
                return className;

            int err = Marshal.GetLastWin32Error();
            if (err == ERROR_CLASS_ALREADY_EXISTS)
                return className;

            // Final fallback with a guaranteed-unique custom name
            string uniqueName = "AppWindow_" + Process.GetCurrentProcess().Id;
            wc.lpszClassName = uniqueName;
            atom = RegisterClassExW(ref wc);
            return atom != 0 ? uniqueName : null;
        }

        private static IntPtr WindowProcedure(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
        {
            switch (msg)
            {
                case WM_CLOSE:
                    DestroyWindow(hWnd);
                    return IntPtr.Zero;
                case WM_DESTROY:
                    PostQuitMessage(0);
                    return IntPtr.Zero;
                default:
                    return DefWindowProcW(hWnd, msg, wParam, lParam);
            }
        }

        private static void StartShutdownWatcher(string eventName, IntPtr hwnd)
        {
            var thread = new Thread(() =>
            {
                try
                {
                    using (var evt = EventWaitHandle.OpenExisting(eventName))
                    {
                        evt.WaitOne();
                        PostMessageW(hwnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                    }
                }
                catch
                {
                    // Event may not exist or access denied across sessions; process will still respond to WM_CLOSE / Kill
                }
            })
            {
                IsBackground = true,
                Name = "ShutdownWatcher"
            };
            thread.Start();
        }

        private static void WaitWithoutWindow(string shutdownEventName)
        {
            if (!string.IsNullOrWhiteSpace(shutdownEventName))
            {
                try
                {
                    using (var evt = EventWaitHandle.OpenExisting(shutdownEventName))
                    {
                        evt.WaitOne();
                        return;
                    }
                }
                catch
                {
                    // Fall through to idle wait
                }
            }

            using (var forever = new ManualResetEventSlim(false))
            {
                forever.Wait();
            }
        }

        private static string DeriveDefaultWindowTitle()
        {
            try
            {
                string exePath = Assembly.GetExecutingAssembly().Location;
                if (!string.IsNullOrEmpty(exePath))
                {
                    var info = FileVersionInfo.GetVersionInfo(exePath);
                    if (!string.IsNullOrWhiteSpace(info.FileDescription))
                        return info.FileDescription;
                    if (!string.IsNullOrWhiteSpace(info.ProductName))
                        return info.ProductName;
                    return Path.GetFileNameWithoutExtension(exePath);
                }
            }
            catch
            {
                // Ignore
            }
            return "Application";
        }

        private static void ScrubEnvironmentVariable(string name)
        {
            try
            {
                Environment.SetEnvironmentVariable(name, null);
            }
            catch
            {
                // Ignore
            }
        }
    }
}
