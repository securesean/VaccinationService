using System;
using System.Collections.Generic;
using Microsoft.Win32;
using VaccinationCommon;

namespace VaccinationService
{
    /// <summary>
    /// Creates benign sandbox/analysis software registry keys (e.g. VirtualBox Guest Additions,
    /// VMware Tools, Wine) while strictly blocking hardware/driver registry paths and tracking
    /// only keys/values created by this service for safe cleanup.
    /// </summary>
    public sealed class RegistryDecoyManager : IDisposable
    {
        private static readonly string[] ForbiddenPathPrefixes =
        {
            @"SYSTEM\CurrentControlSet\Services\Disk",
            @"SYSTEM\CurrentControlSet\Enum",
            @"HARDWARE\DESCRIPTION",
            @"HARDWARE\ACPI",
            @"SAM",
            @"SECURITY"
        };

        private sealed class CreatedRecord
        {
            public RegistryHive Hive { get; set; }
            public string SubKey { get; set; }
            public string ValueName { get; set; }
            public bool CreatedValueOnly { get; set; }
            public Stack<string> CreatedSubKeys { get; } = new Stack<string>();
        }

        private readonly List<CreatedRecord> _createdRecords = new List<CreatedRecord>();

        public int ActiveDecoyCount => _createdRecords.Count;

        public void Deploy(IEnumerable<DecoyRegistryEntry> entries)
        {
            if (entries == null) return;

            foreach (var entry in entries)
            {
                if (entry == null || string.IsNullOrWhiteSpace(entry.SubKey))
                    continue;

                if (IsForbiddenSubKey(entry.SubKey))
                {
                    Helper.WriteToLog(
                        $"Skipping forbidden/unsafe registry decoy path '{entry.Hive}\\{entry.SubKey}'.",
                        "WARN");
                    continue;
                }

                if (!TryParseHive(entry.Hive, out RegistryHive hive))
                {
                    Helper.WriteToLog($"Unsupported registry hive '{entry.Hive}' for '{entry.SubKey}'.", "WARN");
                    continue;
                }

                try
                {
                    DeploySingle(hive, entry.SubKey.Trim().TrimStart('\\'), entry.ValueName, entry.ValueData ?? "");
                }
                catch (UnauthorizedAccessException)
                {
                    Helper.WriteToLog(
                        $"Insufficient privileges to create decoy registry key '{entry.Hive}\\{entry.SubKey}' (requires Administrator/SYSTEM).",
                        "WARN");
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog(
                        $"Failed to deploy decoy registry key '{entry.Hive}\\{entry.SubKey}': {ex.Message}",
                        "WARN");
                }
            }
        }

        public static bool IsForbiddenSubKey(string subKey)
        {
            if (string.IsNullOrWhiteSpace(subKey)) return true;
            string normalized = subKey.Trim().TrimStart('\\');
            foreach (string prefix in ForbiddenPathPrefixes)
            {
                if (normalized.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private void DeploySingle(RegistryHive hive, string subKey, string valueName, string valueData)
        {
            using (var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64))
            {
                // Walk path segments to track ONLY newly created subkeys (never delete pre-existing ones!)
                string[] parts = subKey.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
                var record = new CreatedRecord
                {
                    Hive = hive,
                    SubKey = subKey,
                    ValueName = valueName
                };

                string currentPath = "";
                bool keyAlreadyExisted = true;
                for (int i = 0; i < parts.Length; i++)
                {
                    currentPath = i == 0 ? parts[i] : currentPath + "\\" + parts[i];
                    using (var probe = baseKey.OpenSubKey(currentPath, writable: false))
                    {
                        if (probe == null)
                        {
                            keyAlreadyExisted = false;
                            using (baseKey.CreateSubKey(currentPath)) { }
                            record.CreatedSubKeys.Push(currentPath);
                        }
                    }
                }

                bool createdValue = false;
                if (!string.IsNullOrWhiteSpace(valueName))
                {
                    using (var leaf = baseKey.OpenSubKey(subKey, writable: true))
                    {
                        if (leaf != null && leaf.GetValue(valueName) == null)
                        {
                            leaf.SetValue(valueName, valueData, RegistryValueKind.String);
                            createdValue = true;
                        }
                    }
                }

                if (record.CreatedSubKeys.Count > 0 || createdValue)
                {
                    record.CreatedValueOnly = keyAlreadyExisted && createdValue;
                    _createdRecords.Add(record);
                    Helper.WriteToLog($"Deployed decoy registry key: {hive}\\{subKey}" +
                        (createdValue ? $" ({valueName}={valueData})" : ""));
                }
                else
                {
                    Helper.WriteToLog($"Decoy registry key already present (leaving untouched): {hive}\\{subKey}");
                }
            }
        }

        public void CleanUp()
        {
            for (int i = _createdRecords.Count - 1; i >= 0; i--)
            {
                var rec = _createdRecords[i];
                try
                {
                    using (var baseKey = RegistryKey.OpenBaseKey(rec.Hive, RegistryView.Registry64))
                    {
                        if (!string.IsNullOrWhiteSpace(rec.ValueName))
                        {
                            using (var leaf = baseKey.OpenSubKey(rec.SubKey, writable: true))
                            {
                                leaf?.DeleteValue(rec.ValueName, throwOnMissingValue: false);
                            }
                        }

                        while (rec.CreatedSubKeys.Count > 0)
                        {
                            string sub = rec.CreatedSubKeys.Pop();
                            using (var check = baseKey.OpenSubKey(sub, writable: false))
                            {
                                if (check != null && check.SubKeyCount == 0 && check.ValueCount == 0)
                                {
                                    baseKey.DeleteSubKey(sub, throwOnMissingSubKey: false);
                                }
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    Helper.WriteToLog($"Failed to clean up decoy registry key '{rec.Hive}\\{rec.SubKey}': {ex.Message}", "WARN");
                }
            }

            _createdRecords.Clear();
        }

        private static bool TryParseHive(string hiveName, out RegistryHive hive)
        {
            hive = RegistryHive.LocalMachine;
            if (string.IsNullOrWhiteSpace(hiveName)) return false;

            switch (hiveName.Trim().ToUpperInvariant())
            {
                case "HKLM":
                case "HKEY_LOCAL_MACHINE":
                    hive = RegistryHive.LocalMachine;
                    return true;
                case "HKCU":
                case "HKEY_CURRENT_USER":
                    hive = RegistryHive.CurrentUser;
                    return true;
                default:
                    return false;
            }
        }

        public void Dispose()
        {
            CleanUp();
        }
    }
}
