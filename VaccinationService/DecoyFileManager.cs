using System;
using System.Collections.Generic;
using System.IO;
using VaccinationCommon;

namespace VaccinationService
{
    /// <summary>
    /// Creates, monitors, and safely cleans up sandbox-indicator decoy files (e.g. C:\INTERNAL\__empty).
    /// Only removes files and directories that it actually created and that remain unmodified/empty.
    /// </summary>
    internal sealed class DecoyFileManager : IDisposable
    {
        private readonly List<string> _createdFiles = new List<string>();
        private readonly Stack<string> _createdDirectories = new Stack<string>();
        private readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
        private readonly Action<string, string> _onTampered;
        private volatile bool _isCleaningUp;

        public DecoyFileManager(Action<string, string> onTampered)
        {
            _onTampered = onTampered;
        }

        public void Deploy(IEnumerable<string> decoyFilePaths)
        {
            if (decoyFilePaths == null) return;

            foreach (string rawPath in decoyFilePaths)
            {
                if (string.IsNullOrWhiteSpace(rawPath)) continue;

                try
                {
                    string fullPath = Path.GetFullPath(rawPath);
                    SecurityHelpers.EnsureNoReparsePointsInPath(fullPath);

                    string dir = Path.GetDirectoryName(fullPath);
                    if (!string.IsNullOrEmpty(dir))
                    {
                        CreateDirectoryChainTrackingNew(dir);
                    }

                    if (!File.Exists(fullPath))
                    {
                        using (File.Create(fullPath)) { }
                        _createdFiles.Add(fullPath);
                        Helper.WriteToLog($"Deployed decoy file: {fullPath}");
                    }

                    AttachWatcher(fullPath);
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Failed to deploy decoy file '{rawPath}': {ex.Message}", "WARN");
                }
            }
        }

        private void CreateDirectoryChainTrackingNew(string directoryPath)
        {
            var missing = new Stack<string>();
            string current = Path.GetFullPath(directoryPath);

            while (!string.IsNullOrEmpty(current) && !Directory.Exists(current))
            {
                missing.Push(current);
                string parent = Path.GetDirectoryName(current);
                if (string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                    break;
                current = parent;
            }

            while (missing.Count > 0)
            {
                string next = missing.Pop();
                SecurityHelpers.EnsureNoReparsePointsInPath(next);
                Directory.CreateDirectory(next);
                _createdDirectories.Push(next);
            }
        }

        private void AttachWatcher(string fullFilePath)
        {
            try
            {
                string dir = Path.GetDirectoryName(fullFilePath);
                string fileName = Path.GetFileName(fullFilePath);
                if (string.IsNullOrEmpty(dir) || string.IsNullOrEmpty(fileName)) return;

                var watcher = new FileSystemWatcher(dir, fileName)
                {
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName,
                    EnableRaisingEvents = true
                };

                watcher.Deleted += (s, e) => NotifyTamper(fullFilePath, "Deleted");
                watcher.Changed += (s, e) => NotifyTamper(fullFilePath, "Modified");
                watcher.Renamed += (s, e) => NotifyTamper(fullFilePath, $"Renamed to {e.Name}");

                _watchers.Add(watcher);
            }
            catch (Exception ex)
            {
                Helper.WriteToLog($"Could not attach FileSystemWatcher to '{fullFilePath}': {ex.Message}", "WARN");
            }
        }

        private void NotifyTamper(string filePath, string action)
        {
            if (_isCleaningUp) return;
            Helper.WriteToLog($"Decoy file tampered ({action}): {filePath}", "ALERT");
            _onTampered?.Invoke(filePath, action);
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
                    }
                }
                catch
                {
                    // Directory may not be empty or already removed
                }
            }
        }

        private void DisposeWatchers()
        {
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
        }

        public void Dispose()
        {
            CleanUp();
        }
    }
}
