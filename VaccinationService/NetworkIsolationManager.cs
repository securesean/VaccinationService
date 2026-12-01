using System;
using System.Diagnostics;

namespace VaccinationService
{
    /// <summary>
    /// Reversible emergency network isolation ("kill switch") using named Windows Firewall rules.
    /// Blocks all non-loopback IPv4 and IPv6 inbound/outbound traffic while keeping loopback (127.0.0.1 / ::1)
    /// and Named Pipe IPC intact. Easily reversible via Restore().
    /// </summary>
    public sealed class NetworkIsolationManager
    {
        private const string RuleOutV4 = "VaccinationService_EmergencyIsolate_Out_IPv4";
        private const string RuleInV4 = "VaccinationService_EmergencyIsolate_In_IPv4";
        private const string RuleOutV6 = "VaccinationService_EmergencyIsolate_Out_IPv6";
        private const string RuleInV6 = "VaccinationService_EmergencyIsolate_In_IPv6";

        private const string NonLoopbackV4 = "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255";
        private const string NonLoopbackV6 = "::-::0,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

        private readonly object _lock = new object();
        private volatile bool _isIsolated;

        public bool IsIsolated => _isIsolated;

        public Tuple<bool, string> Isolate()
        {
            lock (_lock)
            {
                try
                {
                    // Remove any stale rules first so we don't duplicate
                    DeleteRulesQuietly();

                    bool ok1 = RunNetsh($"advfirewall firewall add rule name=\"{RuleOutV4}\" dir=out action=block remoteip={NonLoopbackV4} profile=any enable=yes");
                    bool ok2 = RunNetsh($"advfirewall firewall add rule name=\"{RuleInV4}\" dir=in action=block remoteip={NonLoopbackV4} profile=any enable=yes");
                    bool ok3 = RunNetsh($"advfirewall firewall add rule name=\"{RuleOutV6}\" dir=out action=block remoteip={NonLoopbackV6} profile=any enable=yes");
                    bool ok4 = RunNetsh($"advfirewall firewall add rule name=\"{RuleInV6}\" dir=in action=block remoteip={NonLoopbackV6} profile=any enable=yes");

                    if (!ok1 && !ok2)
                    {
                        return Tuple.Create(false, "Failed to apply Windows Firewall isolation rules (requires Administrator/SYSTEM).");
                    }

                    _isIsolated = true;
                    string detail = (ok3 && ok4)
                        ? "Emergency Network Isolation ACTIVE (IPv4 + IPv6 non-loopback blocked via Windows Firewall)."
                        : "Emergency Network Isolation ACTIVE (IPv4 non-loopback blocked via Windows Firewall).";
                    Helper.WriteToLog("ALERT: " + detail, "ALERT");
                    return Tuple.Create(true, detail);
                }
                catch (Exception ex)
                {
                    return Tuple.Create(false, $"Network isolation failed: {ex.Message}");
                }
            }
        }

        public Tuple<bool, string> Restore()
        {
            lock (_lock)
            {
                try
                {
                    DeleteRulesQuietly();
                    _isIsolated = false;
                    string msg = "Network access restored (VaccinationService emergency isolation firewall rules removed).";
                    Helper.WriteToLog(msg);
                    return Tuple.Create(true, msg);
                }
                catch (Exception ex)
                {
                    return Tuple.Create(false, $"Failed to restore network rules: {ex.Message}");
                }
            }
        }

        private static void DeleteRulesQuietly()
        {
            RunNetsh($"advfirewall firewall delete rule name=\"{RuleOutV4}\"");
            RunNetsh($"advfirewall firewall delete rule name=\"{RuleInV4}\"");
            RunNetsh($"advfirewall firewall delete rule name=\"{RuleOutV6}\"");
            RunNetsh($"advfirewall firewall delete rule name=\"{RuleInV6}\"");
        }

        private static bool RunNetsh(string arguments)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "netsh.exe",
                    Arguments = arguments,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                using (var proc = Process.Start(psi))
                {
                    if (proc == null) return false;
                    proc.WaitForExit(5000);
                    return proc.ExitCode == 0;
                }
            }
            catch
            {
                return false;
            }
        }
    }
}
