using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace VaccinationCommon
{
    public static class SecurityHelpers
    {
        /// <summary>
        /// Returns true if the specified file or directory exists and is a reparse point (symlink, junction, mount point).
        /// </summary>
        public static bool IsReparsePoint(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                if (!File.Exists(path) && !Directory.Exists(path))
                    return false;

                FileAttributes attrs = File.GetAttributes(path);
                return (attrs & FileAttributes.ReparsePoint) == FileAttributes.ReparsePoint;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Verifies that neither the target path nor any existing ancestor directory is a reparse point (junction/symlink).
        /// Prevents local privilege escalation via symlink/junction "write-what-where" attacks.
        /// </summary>
        public static void EnsureNoReparsePointsInPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                throw new ArgumentException("Path cannot be null or empty.", nameof(path));

            string fullPath = Path.GetFullPath(path);
            string current = fullPath;

            while (!string.IsNullOrEmpty(current))
            {
                if (IsReparsePoint(current))
                {
                    throw new UnauthorizedAccessException(
                        $"Refusing to operate on path '{fullPath}' because '{current}' is a reparse point (symlink/junction).");
                }

                string parent = Path.GetDirectoryName(current);
                if (string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                    break;
                current = parent;
            }
        }

        /// <summary>
        /// Ensures a directory exists, is not a symlink/junction, and (when running elevated) applies restrictive ACLs:
        /// SYSTEM & Administrators = FullControl, Authenticated Users = ReadAndExecute only.
        /// </summary>
        public static void EnsureHardenedDirectory(string directoryPath, bool applyRestrictiveAcls)
        {
            EnsureNoReparsePointsInPath(directoryPath);

            if (!Directory.Exists(directoryPath))
            {
                Directory.CreateDirectory(directoryPath);
            }

            // Re-check immediately after creation
            EnsureNoReparsePointsInPath(directoryPath);

            if (!applyRestrictiveAcls)
                return;

            try
            {
                var dirInfo = new DirectoryInfo(directoryPath);
                var security = new DirectorySecurity();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);

                security.AddAccessRule(new FileSystemAccessRule(
                    systemSid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));

                security.AddAccessRule(new FileSystemAccessRule(
                    adminsSid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));

                security.AddAccessRule(new FileSystemAccessRule(
                    authUsersSid,
                    FileSystemRights.ReadAndExecute,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));

                dirInfo.SetAccessControl(security);
            }
            catch (UnauthorizedAccessException)
            {
                // Running non-elevated (e.g. interactive test mode) - skip ACL hardening
            }
        }

        /// <summary>
        /// Validates that a goat executable name is a simple filename without path traversal characters.
        /// </summary>
        public static string ValidateExecutableName(string executableName)
        {
            if (string.IsNullOrWhiteSpace(executableName))
                throw new ArgumentException("ExecutableName cannot be empty.", nameof(executableName));

            string trimmed = executableName.Trim();
            if (trimmed.Contains("\\") || trimmed.Contains("/") || trimmed.Contains("..") || trimmed.Contains(":"))
                throw new ArgumentException($"Invalid executable name '{executableName}': path separators are not allowed.", nameof(executableName));

            if (!trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                trimmed += ".exe";

            return trimmed;
        }

        /// <summary>
        /// Validates an optional single-segment relative subdirectory name (e.g. "Wireshark").
        /// Returns null if empty; throws if path traversal or separators are present.
        /// </summary>
        public static string ValidateSubdirectoryName(string subdirectory)
        {
            if (string.IsNullOrWhiteSpace(subdirectory))
                return null;

            string trimmed = subdirectory.Trim();
            if (trimmed.Contains("\\") || trimmed.Contains("/") || trimmed.Contains("..") || trimmed.Contains(":"))
                throw new ArgumentException($"Invalid subdirectory name '{subdirectory}': must be a single relative folder name.", nameof(subdirectory));

            return trimmed;
        }
    }
}
