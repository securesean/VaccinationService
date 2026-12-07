using System;
using System.IO;

namespace VaccinationCommon
{
    public sealed class ScanCliOptions
    {
        public bool IsScanRequested => TargetPid.HasValue || !string.IsNullOrWhiteSpace(TargetFilePath);
        public int? TargetPid { get; set; }
        public string TargetFilePath { get; set; }
        public bool OutputJson { get; set; }
        public bool LaunchGui { get; set; }
        public bool BypassServiceIpc { get; set; }

        /// <summary>
        /// Parses shared forensic scan CLI flags for both VaccinationService.exe and VaccinationNotifier.exe:
        ///   --scan-pid &lt;pid&gt;   (aliases: -ScanPid, --pid, -pid)
        ///   --scan-file &lt;path&gt; (aliases: -ScanFile, --file, -file, --scan-pe)
        ///   --scan &lt;pid|path&gt;  (alias: -Scan; auto-detects PID vs. PE file path)
        ///   --json             (emit JSON report in console mode)
        ///   --gui              (launch Process Investigation UI window from CLI)
        ///   --no-service       (force local scan without querying VaccinationService IPC pipe)
        /// </summary>
        public static ScanCliOptions Parse(string[] args)
        {
            var opts = new ScanCliOptions();
            if (args == null || args.Length == 0)
                return opts;

            for (int i = 0; i < args.Length; i++)
            {
                string raw = args[i];
                if (string.IsNullOrWhiteSpace(raw))
                    continue;

                string key = raw;
                string inlineVal = null;
                int eq = raw.IndexOf('=');
                if (eq > 0 && (raw.StartsWith("-", StringComparison.Ordinal) || raw.StartsWith("/", StringComparison.Ordinal)))
                {
                    key = raw.Substring(0, eq);
                    inlineVal = raw.Substring(eq + 1);
                }

                if (Matches(key, "--scan-pid", "-scan-pid", "-ScanPid", "--pid", "-pid", "/pid"))
                {
                    string val = ConsumeValue(args, ref i, inlineVal, key);
                    if (!int.TryParse(val, out int pid) || pid <= 0)
                        throw new ArgumentException($"Invalid process ID '{val}' supplied to {key}. Expected a positive integer PID.");
                    opts.TargetPid = pid;
                }
                else if (Matches(key, "--scan-file", "-scan-file", "-ScanFile", "--scan-pe", "-ScanPe", "--file", "-file", "/file"))
                {
                    string val = ConsumeValue(args, ref i, inlineVal, key);
                    opts.TargetFilePath = val.Trim().Trim('"');
                }
                else if (Matches(key, "--scan", "-scan", "-Scan", "/scan"))
                {
                    string val = ConsumeValue(args, ref i, inlineVal, key).Trim().Trim('"');
                    // Treat as PID if purely positive integer and not an existing file on disk
                    if (int.TryParse(val, out int pid) && pid > 0 && !File.Exists(val))
                    {
                        opts.TargetPid = pid;
                    }
                    else
                    {
                        opts.TargetFilePath = val;
                    }
                }
                else if (Matches(key, "--json", "-json", "-Json"))
                {
                    opts.OutputJson = true;
                }
                else if (Matches(key, "--gui", "-gui", "-Gui"))
                {
                    opts.LaunchGui = true;
                }
                else if (Matches(key, "--no-service", "-no-service", "-NoService", "--local"))
                {
                    opts.BypassServiceIpc = true;
                }
            }

            if (opts.TargetPid.HasValue && !string.IsNullOrWhiteSpace(opts.TargetFilePath))
            {
                throw new ArgumentException("Specify either a process ID (--scan-pid) or a PE file path (--scan-file), not both.");
            }

            return opts;
        }

        private static string ConsumeValue(string[] args, ref int index, string inlineVal, string flagName)
        {
            if (inlineVal != null)
            {
                if (string.IsNullOrWhiteSpace(inlineVal))
                    throw new ArgumentException($"Flag '{flagName}' requires a non-empty value.");
                return inlineVal;
            }

            if (index + 1 >= args.Length || string.IsNullOrWhiteSpace(args[index + 1]))
                throw new ArgumentException($"Flag '{flagName}' requires a value.");

            return args[++index];
        }

        private static bool Matches(string arg, params string[] candidates)
        {
            for (int i = 0; i < candidates.Length; i++)
            {
                if (string.Equals(arg, candidates[i], StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }
    }
}
