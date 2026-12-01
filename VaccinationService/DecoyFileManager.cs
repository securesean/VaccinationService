using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using VaccinationCommon;

namespace VaccinationService
{
    /// <summary>
    /// Creates, monitors, and safely cleans up sandbox/anti-analysis decoy files and directories
    /// (e.g. C:\INTERNAL\__empty, C:\aaa_TouchMeNot_.txt, %ProgramFiles%\Oracle\VirtualBox Guest Additions).
    /// Strictly refuses critical Windows system directories and only removes files and folders
    /// that it actually created and that remain unmodified/empty.
    /// </summary>
    public sealed class DecoyFileManager : IDisposable
    {
        private readonly List<string> _createdFiles = new List<string>();
        private readonly HashSet<string> _createdFileSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Stack<string> _createdDirectories = new Stack<string>();
        private readonly HashSet<string> _createdDirectorySet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private readonly HashSet<string> _watchedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _watchedDirectories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, FileSystemWatcher> _watchersByParent =
            new Dictionary<string, FileSystemWatcher>(StringComparer.OrdinalIgnoreCase);

        private readonly Action<string, string, ActorAttribution> _onTampered;
        private readonly int _attributionDelayMs;
        private volatile bool _isCleaningUp;
        private volatile bool _isRestoring;

        public DecoyFileManager(Action<string, string, ActorAttribution> onTampered, int attributionDelayMs = 3000)
        {
            _onTampered = onTampered;
            _attributionDelayMs = Math.Max(0, attributionDelayMs);
        }

        public int DeployedFileCount => _createdFiles.Count;
        public int DeployedDirectoryCount => _createdDirectories.Count;

        /// <summary>
        /// Refuses bare volume roots (e.g. C:\) and sensitive OS kernel/system directories
        /// (System32, SysWOW64, WinSxS, Boot) so decoy creation can never disrupt Windows
        /// or legitimate drivers.
        /// </summary>
        public static bool IsForbiddenPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return true;

            string expanded = Environment.ExpandEnvironmentVariables(path.Trim());
            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(expanded);
            }
            catch
            {
                return true;
            }

            string root = Path.GetPathRoot(fullPath);
            if (string.IsNullOrEmpty(root) ||
                string.Equals(fullPath.TrimEnd('\\', '/'), root.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            string normalized = fullPath.TrimEnd('\\', '/');
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (string.IsNullOrWhiteSpace(winDir))
            {
                winDir = Environment.GetEnvironmentVariable("WINDIR") ?? @"C:\Windows";
            }
            winDir = Path.GetFullPath(winDir).TrimEnd('\\', '/');

            string[] forbiddenRoots =
            {
                Path.Combine(winDir, "System32"),
                Path.Combine(winDir, "SysWOW64"),
                Path.Combine(winDir, "WinSxS"),
                Path.Combine(winDir, "Boot")
            };

            foreach (string forbidden in forbiddenRoots)
            {
                if (string.Equals(normalized, forbidden, StringComparison.OrdinalIgnoreCase) ||
                    normalized.StartsWith(forbidden + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        public Tuple<bool, string> RestoreFile(string targetPath)
        {
            if (string.IsNullOrWhiteSpace(targetPath))
                return Tuple.Create(false, "Decoy path was not specified.");

            try
            {
                string expanded = Environment.ExpandEnvironmentVariables(targetPath.Trim());
                bool isDirHint = expanded.EndsWith("\\") || expanded.EndsWith("/");
                string fullPath = NormalizePath(expanded);

                if (IsForbiddenPath(fullPath))
                {
                    return Tuple.Create(false, $"Refused to restore forbidden path '{fullPath}'.");
                }

                SecurityHelpers.EnsureNoReparsePointsInPath(fullPath);

                bool isDirectoryTarget = isDirHint || _watchedDirectories.Contains(fullPath);

                _isRestoring = true;
                try
                {
                    if (isDirectoryTarget)
                    {
                        if (!Directory.Exists(fullPath))
                        {
                            CreateDirectoryChainTrackingNew(fullPath);
                        }
                        _watchedDirectories.Add(fullPath);
                    }
                    else
                    {
                        string dir = Path.GetDirectoryName(fullPath);
                        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                        {
                            CreateDirectoryChainTrackingNew(dir);
                        }

                        using (File.Create(fullPath)) { }
                        if (_createdFileSet.Add(fullPath))
                        {
                            _createdFiles.Add(fullPath);
                        }
                        _watchedFiles.Add(fullPath);
                    }
                }
                finally
                {
                    _isRestoring = false;
                }

                string kind = isDirectoryTarget ? "directory" : "sentinel file";
                Helper.WriteToLog($"Restored decoy {kind}: {fullPath}");
                return Tuple.Create(true, $"Restored decoy {kind} '{fullPath}'.");
            }
            catch (Exception ex)
            {
                return Tuple.Create(false, $"Failed to restore decoy '{targetPath}': {ex.Message}");
            }
        }

        public void Deploy(IEnumerable<string> decoyFilePaths, IEnumerable<string> decoyDirectoryPaths = null)
        {
            if (decoyDirectoryPaths != null)
            {
                foreach (string rawDir in decoyDirectoryPaths)
                {
                    if (string.IsNullOrWhiteSpace(rawDir)) continue;
                    DeploySingleDirectory(rawDir);
                }
            }

            if (decoyFilePaths != null)
            {
                foreach (string rawPath in decoyFilePaths)
                {
                    if (string.IsNullOrWhiteSpace(rawPath)) continue;

                    string trimmed = rawPath.Trim();
                    if (trimmed.EndsWith("\\") || trimmed.EndsWith("/"))
                    {
                        DeploySingleDirectory(trimmed);
                    }
                    else
                    {
                        DeploySingleFile(trimmed);
                    }
                }
            }
        }

        private void DeploySingleDirectory(string rawDirPath)
        {
            try
            {
                string expanded = Environment.ExpandEnvironmentVariables(rawDirPath.Trim());
                string fullDir = NormalizePath(expanded);

                if (IsForbiddenPath(fullDir))
                {
                    Helper.WriteToLog($"Skipping forbidden/unsafe decoy directory path '{rawDirPath}'.", "WARN");
                    return;
                }

                SecurityHelpers.EnsureNoReparsePointsInPath(fullDir);

                if (!Directory.Exists(fullDir))
                {
                    CreateDirectoryChainTrackingNew(fullDir);
                    Helper.WriteToLog($"Deployed decoy directory: {fullDir}");
                }

                if (_createdDirectorySet.Contains(fullDir))
                {
                    _watchedDirectories.Add(fullDir);
                    EnsureParentWatcher(fullDir);
                }
            }
            catch (UnauthorizedAccessException)
            {
                Helper.WriteToLog(
                    $"Insufficient privileges to create decoy directory '{rawDirPath}' (requires Administrator/SYSTEM).",
                    "WARN");
            }
            catch (Exception ex)
            {
                Helper.WriteToLog($"Failed to deploy decoy directory '{rawDirPath}': {ex.Message}", "WARN");
            }
        }

        private void DeploySingleFile(string rawFilePath)
        {
            try
            {
                string expanded = Environment.ExpandEnvironmentVariables(rawFilePath.Trim());
                string fullPath = NormalizePath(expanded);

                if (IsForbiddenPath(fullPath))
                {
                    Helper.WriteToLog($"Skipping forbidden/unsafe decoy file path '{rawFilePath}'.", "WARN");
                    return;
                }

                SecurityHelpers.EnsureNoReparsePointsInPath(fullPath);

                string dir = Path.GetDirectoryName(fullPath);
                if (!string.IsNullOrEmpty(dir))
                {
                    CreateDirectoryChainTrackingNew(dir);
                }

                if (!File.Exists(fullPath))
                {
                    using (File.Create(fullPath)) { }
                    if (_createdFileSet.Add(fullPath))
                    {
                        _createdFiles.Add(fullPath);
                    }
                    Helper.WriteToLog($"Deployed decoy file: {fullPath}");
                }

                _watchedFiles.Add(fullPath);
                EnsureParentWatcher(fullPath);
            }
            catch (UnauthorizedAccessException)
            {
                Helper.WriteToLog(
                    $"Insufficient privileges to create decoy file '{rawFilePath}' (requires Administrator/SYSTEM).",
                    "WARN");
            }
            catch (Exception ex)
            {
                Helper.WriteToLog($"Failed to deploy decoy file '{rawFilePath}': {ex.Message}", "WARN");
            }
        }

        private void CreateDirectoryChainTrackingNew(string directoryPath)
        {
            var missing = new Stack<string>();
            string current = NormalizePath(directoryPath);

            while (!string.IsNullOrEmpty(current) && !Directory.Exists(current))
            {
                missing.Push(current);
                string parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) ||
                    string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                    break;
                current = NormalizePath(parent);
            }

            while (missing.Count > 0)
            {
                string next = missing.Pop();
                SecurityHelpers.EnsureNoReparsePointsInPath(next);
                Directory.CreateDirectory(next);
                if (_createdDirectorySet.Add(next))
                {
                    _createdDirectories.Push(next);
                }
            }
        }

        private void EnsureParentWatcher(string fullTargetPath)
        {
            try
            {
                string parentDir = Path.GetDirectoryName(fullTargetPath);
                if (string.IsNullOrEmpty(parentDir) || !Directory.Exists(parentDir)) return;

                string normalizedParent = NormalizePath(parentDir);
                if (_watchersByParent.ContainsKey(normalizedParent)) return;

                var watcher = new FileSystemWatcher(parentDir)
                {
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName | NotifyFilters.DirectoryName,
                    IncludeSubdirectories = false,
                    EnableRaisingEvents = true
                };

                watcher.Deleted += (s, e) => OnFsEvent(e.FullPath, "Deleted", isChangedEvent: false);
                watcher.Changed += (s, e) => OnFsEvent(e.FullPath, "Modified", isChangedEvent: true);
                watcher.Renamed += (s, e) => OnFsEvent(e.OldFullPath, $"Renamed to {e.Name}", isChangedEvent: false);

                _watchersByParent[normalizedParent] = watcher;
            }
            catch (Exception ex)
            {
                Helper.WriteToLog($"Could not attach FileSystemWatcher for '{fullTargetPath}': {ex.Message}", "WARN");
            }
        }

        private void OnFsEvent(string rawPath, string action, bool isChangedEvent)
        {
            if (_isCleaningUp || _isRestoring || string.IsNullOrEmpty(rawPath)) return;

            string normalized = NormalizePath(rawPath);
            if (_watchedFiles.Contains(normalized))
            {
                NotifyTamper(normalized, action);
                return;
            }

            // For watched decoy directories, only alert on Deleted/Renamed (not directory timestamp Changed events)
            if (!isChangedEvent && _watchedDirectories.Contains(normalized))
            {
                NotifyTamper(normalized, action);
            }
        }

        private void NotifyTamper(string targetPath, string action)
        {
            if (_isCleaningUp || _isRestoring) return;

            Task.Run(async () =>
            {
                try
                {
                    if (_attributionDelayMs > 0)
                    {
                        await Task.Delay(_attributionDelayMs).ConfigureAwait(false);
                    }

                    if (_isCleaningUp || _isRestoring) return;

                    ActorAttribution culprit = KillerInvestigator.InvestigateFileTamperDetailed(targetPath);
                    string note = culprit == null ? "" : $" Suspected actor: {culprit.Summary}.";
                    Helper.WriteToLog($"Decoy path tampered ({action}): {targetPath}{note}", "ALERT");
                    _onTampered?.Invoke(targetPath, action, culprit);
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Error handling decoy tamper for '{targetPath}': {ex.Message}", "WARN");
                }
            });
        }

        public void CleanUp()
        {
            _isCleaningUp = true;
            DisposeWatchers();

            foreach (string filePath in _createdFiles)
            {
                try
                {
                    if (!File.Exists(filePath)) continue;
                    SecurityHelpers.EnsureNoReparsePointsInPath(filePath);

                    var fi = new FileInfo(filePath);
                    if (fi.Length == 0)
                    {
                        File.Delete(filePath);
                        Helper.WriteToLog($"Removed decoy file: {filePath}");
                    }
                    else
                    {
                        Helper.WriteToLog($"Skipping decoy file removal (non-zero length): {filePath}", "WARN");
                    }
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Failed to remove decoy file '{filePath}': {ex.Message}", "WARN");
                }
            }
            _createdFiles.Clear();
            _createdFileSet.Clear();

            while (_createdDirectories.Count > 0)
            {
                string dir = _createdDirectories.Pop();
                try
                {
                    if (Directory.Exists(dir) &&
                        !SecurityHelpers.IsReparsePoint(dir) &&
                        Directory.GetFileSystemEntries(dir).Length == 0)
                    {
                        Directory.Delete(dir, recursive: false);
                        Helper.WriteToLog($"Removed decoy directory: {dir}");
                    }
                }
                catch
                {
                    // Directory may not be empty or already removed
                }
            }
            _createdDirectorySet.Clear();
            _watchedFiles.Clear();
            _watchedDirectories.Clear();
        }

        private void DisposeWatchers()
        {
            foreach (var w in _watchersByParent.Values)
            {
                try
                {
                    w.EnableRaisingEvents = false;
                    w.Dispose();
                }
                catch { }
            }
            _watchersByParent.Clear();
        }

        private static string NormalizePath(string path)
        {
            string full = Path.GetFullPath(path);
            string root = Path.GetPathRoot(full);
            if (!string.IsNullOrEmpty(root) &&
                string.Equals(full.TrimEnd('\\', '/'), root.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
            {
                return root;
            }
            return full.TrimEnd('\\', '/');
        }

        public void Dispose()
        {
            CleanUp();
        }
    }
}
