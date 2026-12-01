using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using VaccinationCommon;

namespace VaccinationService
{
    /// <summary>
    /// Deploys and monitors hidden ransomware canary ("honey") files with realistic document
    /// headers and deterministic SHA-256 hashes. Alerts immediately via FileSystemWatcher and
    /// periodic hash checks if modified, encrypted, renamed, or deleted. Optionally applies an
    /// NTFS Audit SACL so Windows Security Event ID 4663 records the exact offending process.
    /// </summary>
    public sealed class HoneyFileManager : IDisposable
    {
        private sealed class TrackedHoneyFile
        {
            public string FullPath { get; set; }
            public string OriginalSha256 { get; set; }
            public DateTime LastAlertUtc { get; set; } = DateTime.MinValue;
            public bool AlreadyFlagged { get; set; }
        }

        private readonly ConcurrentDictionary<string, TrackedHoneyFile> _trackedFiles =
            new ConcurrentDictionary<string, TrackedHoneyFile>(StringComparer.OrdinalIgnoreCase);
        private readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
        private readonly Action<string, string, ActorAttribution> _onTampered;
        private readonly int _alertCooldownSeconds;
        private readonly int _attributionDelayMs;
        private volatile bool _isCleaningUp;

        public HoneyFileManager(Action<string, string, ActorAttribution> onTampered, int alertCooldownSeconds = 10, int attributionDelayMs = 3000)
        {
            _onTampered = onTampered;
            _alertCooldownSeconds = Math.Max(0, alertCooldownSeconds);
            _attributionDelayMs = Math.Max(0, attributionDelayMs);
        }

        public int DeployedCount => _trackedFiles.Count;

        public void Deploy(IEnumerable<string> directories, IEnumerable<string> fileNames, bool enableSacl)
        {
            if (directories == null || fileNames == null) return;

            var resolvedDirs = ResolveTargetDirectories(directories);
            var validNames = fileNames.Where(n => !string.IsNullOrWhiteSpace(n)).Select(n => n.Trim()).ToList();

            foreach (string dir in resolvedDirs)
            {
                if (!Directory.Exists(dir)) continue;

                bool anyDeployedInDir = false;
                foreach (string fileName in validNames)
                {
                    if (fileName.Contains("\\") || fileName.Contains("/") || fileName.Contains(".."))
                        continue;

                    string fullPath = Path.Combine(dir, fileName);
                    try
                    {
                        SecurityHelpers.EnsureNoReparsePointsInPath(fullPath);

                        if (File.Exists(fullPath))
                        {
                            // Never overwrite a pre-existing user file
                            continue;
                        }

                        byte[] content = BuildRealisticCanaryContent(fileName);
                        File.WriteAllBytes(fullPath, content);
                        File.SetAttributes(fullPath, FileAttributes.Hidden);

                        if (enableSacl)
                        {
                            TryApplyAuditSacl(fullPath);
                        }

                        var tracked = new TrackedHoneyFile
                        {
                            FullPath = fullPath,
                            OriginalSha256 = ComputeSha256(content)
                        };
                        _trackedFiles[fullPath] = tracked;
                        anyDeployedInDir = true;
                        Helper.WriteToLog($"Deployed hidden honey-file: {fullPath}");
                    }
                    catch (Exception ex)
                    {
                        Helper.WriteToLog($"Could not deploy honey-file '{fullPath}': {ex.Message}", "WARN");
                    }
                }

                if (anyDeployedInDir)
                {
                    AttachDirectoryWatcher(dir);
                }
            }
        }

        public void VerifyIntegrity()
        {
            if (_isCleaningUp) return;

            foreach (var kv in _trackedFiles)
            {
                var tracked = kv.Value;
                if (tracked.AlreadyFlagged) continue;

                try
                {
                    if (!File.Exists(tracked.FullPath))
                    {
                        TriggerTamperAlert(tracked, "Deleted (detected by integrity scan)");
                        continue;
                    }

                    byte[] bytes = File.ReadAllBytes(tracked.FullPath);
                    string currentHash = ComputeSha256(bytes);
                    if (!string.Equals(currentHash, tracked.OriginalSha256, StringComparison.Ordinal))
                    {
                        TriggerTamperAlert(tracked, "Content modified / possibly encrypted");
                    }
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Honey-file integrity check warning for '{tracked.FullPath}': {ex.Message}", "WARN");
                }
            }
        }

        private void AttachDirectoryWatcher(string directory)
        {
            try
            {
                var watcher = new FileSystemWatcher(directory)
                {
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName | NotifyFilters.Security,
                    IncludeSubdirectories = false,
                    EnableRaisingEvents = true
                };

                watcher.Changed += (s, e) => OnFsEvent(e.FullPath, "Modified");
                watcher.Deleted += (s, e) => OnFsEvent(e.FullPath, "Deleted");
                watcher.Renamed += (s, e) => OnFsEvent(e.OldFullPath, $"Renamed to '{e.Name}'");

                _watchers.Add(watcher);
            }
            catch (Exception ex)
            {
                Helper.WriteToLog($"Could not watch honey-file directory '{directory}': {ex.Message}", "WARN");
            }
        }

        private void OnFsEvent(string fullPath, string action)
        {
            if (_isCleaningUp) return;
            if (!_trackedFiles.TryGetValue(fullPath, out var tracked)) return;

            TriggerTamperAlert(tracked, action);
        }

        private void TriggerTamperAlert(TrackedHoneyFile tracked, string action)
        {
            DateTime now = DateTime.UtcNow;
            if ((now - tracked.LastAlertUtc).TotalSeconds < _alertCooldownSeconds)
                return;

            tracked.LastAlertUtc = now;
            tracked.AlreadyFlagged = true;

            Task.Run(async () =>
            {
                try
                {
                    if (_attributionDelayMs > 0)
                    {
                        await Task.Delay(_attributionDelayMs).ConfigureAwait(false);
                    }

                    if (_isCleaningUp) return;

                    ActorAttribution culprit = KillerInvestigator.InvestigateFileTamperDetailed(tracked.FullPath);
                    string culpritNote = culprit == null ? "" : $" Suspected process: {culprit.Summary}.";

                    Helper.WriteToLog(
                        $"ALERT: Ransomware honey-file '{tracked.FullPath}' was {action}!{culpritNote}",
                        "ALERT");

                    _onTampered?.Invoke(tracked.FullPath, action, culprit);
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Error handling honey-file tamper for '{tracked.FullPath}': {ex.Message}", "WARN");
                }
            });
        }

        private static List<string> ResolveTargetDirectories(IEnumerable<string> rawDirectories)
        {
            var results = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool isSystem = WindowsIdentity.GetCurrent()?.IsSystem ?? false;

            foreach (string raw in rawDirectories)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;

                // When running as LocalSystem, %USERPROFILE% expands to systemprofile;
                // expand it to each real interactive user under C:\Users instead.
                if (isSystem && raw.IndexOf("%USERPROFILE%", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    string usersRoot = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "Users");
                    if (Directory.Exists(usersRoot))
                    {
                        foreach (string userDir in Directory.GetDirectories(usersRoot))
                        {
                            string folderName = Path.GetFileName(userDir);
                            if (string.Equals(folderName, "Public", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(folderName, "Default", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(folderName, "Default User", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(folderName, "All Users", StringComparison.OrdinalIgnoreCase))
                            {
                                continue;
                            }

                            string candidate = raw.Replace("%USERPROFILE%", userDir).Replace("%userprofile%", userDir);
                            candidate = Environment.ExpandEnvironmentVariables(candidate);
                            if (Directory.Exists(candidate))
                            {
                                results.Add(Path.GetFullPath(candidate));
                            }
                        }
                    }
                    continue;
                }

                string expanded = Environment.ExpandEnvironmentVariables(raw.Trim());
                if (Directory.Exists(expanded))
                {
                    results.Add(Path.GetFullPath(expanded));
                }
            }

            return results.ToList();
        }

        private static byte[] BuildRealisticCanaryContent(string fileName)
        {
            string ext = (Path.GetExtension(fileName) ?? "").ToLowerInvariant();
            if (ext == ".pdf")
            {
                string pdf =
                    "%PDF-1.4\n" +
                    "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n" +
                    "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n" +
                    "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n" +
                    "% VaccinationService ransomware canary document — do not modify.\n" +
                    "%%EOF\n";
                return Encoding.ASCII.GetBytes(pdf);
            }

            if (ext == ".docx" || ext == ".xlsx")
            {
                // Valid PKZIP magic header followed by deterministic canary payload
                byte[] header = { 0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00 };
                byte[] body = Encoding.UTF8.GetBytes(
                    "VaccinationService ransomware canary placeholder document. Do not modify or delete.");
                byte[] combined = new byte[header.Length + body.Length];
                Buffer.BlockCopy(header, 0, combined, 0, header.Length);
                Buffer.BlockCopy(body, 0, combined, header.Length, body.Length);
                return combined;
            }

            return Encoding.UTF8.GetBytes(
                "VaccinationService ransomware canary file. Unexpected modification triggers an immediate alert.\r\n");
        }

        private static void TryApplyAuditSacl(string filePath)
        {
            try
            {
                var fi = new FileInfo(filePath);
                var sec = fi.GetAccessControl(AccessControlSections.Audit);
                var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
                sec.AddAuditRule(new FileSystemAuditRule(
                    everyone,
                    FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete,
                    AuditFlags.Success | AuditFlags.Failure));
                fi.SetAccessControl(sec);
                Helper.WriteToLog($"Applied NTFS Audit SACL to honey-file: {filePath}");
            }
            catch (Exception ex)
            {
                Helper.WriteToLog($"Could not apply NTFS Audit SACL to '{filePath}' ({ex.Message}); FileSystemWatcher monitoring remains active.", "WARN");
            }
        }

        private static string ComputeSha256(byte[] data)
        {
            using (var sha = SHA256.Create())
            {
                return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "");
            }
        }

        public void CleanUp()
        {
            _isCleaningUp = true;

            foreach (var w in _watchers)
            {
                try
                {
                    w.EnableRaisingEvents = false;
                    w.Dispose();
                }
                catch { }
            }
            _watchers.Clear();

            foreach (var kv in _trackedFiles)
            {
                var tracked = kv.Value;
                try
                {
                    if (!File.Exists(tracked.FullPath)) continue;
                    SecurityHelpers.EnsureNoReparsePointsInPath(tracked.FullPath);

                    // Only delete if unmodified (preserve evidence if tampered/encrypted!)
                    byte[] current = File.ReadAllBytes(tracked.FullPath);
                    if (string.Equals(ComputeSha256(current), tracked.OriginalSha256, StringComparison.Ordinal))
                    {
                        File.SetAttributes(tracked.FullPath, FileAttributes.Normal);
                        File.Delete(tracked.FullPath);
                        Helper.WriteToLog($"Removed unmodified honey-file: {tracked.FullPath}");
                    }
                    else
                    {
                        Helper.WriteToLog($"Preserving modified honey-file for forensics: {tracked.FullPath}", "WARN");
                    }
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Failed to clean up honey-file '{tracked.FullPath}': {ex.Message}", "WARN");
                }
            }
            _trackedFiles.Clear();
        }

        public void Dispose()
        {
            CleanUp();
        }
    }
}
