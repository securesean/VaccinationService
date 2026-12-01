using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using VaccinationCommon;

namespace VaccinationNotifier
{
    /// <summary>
    /// Generates crisp 32x32 PNG icons for all Windows Toast notification action buttons
    /// with zero external image assets required.
    /// </summary>
    public static class ToastIconGenerator
    {
        public sealed class ActionIconUris
        {
            public string SuspendUri { get; set; }
            public string TerminateUri { get; set; }
            public string InfoUri { get; set; }
            public string SuppressUri { get; set; }
            public string IsolateUri { get; set; }
            public string FolderUri { get; set; }
            public string RestoreUri { get; set; }
            public string RestartUri { get; set; }
            public string LogsUri { get; set; }
            public string ShadowsUri { get; set; }
        }

        public static ActionIconUris EnsureIcons(string iconsDir = null)
        {
            string dir = string.IsNullOrWhiteSpace(iconsDir) ? VaccinePaths.DefaultToastIconsPath : iconsDir;
            Directory.CreateDirectory(dir);

            string suspendPath = Path.Combine(dir, "suspend.png");
            string terminatePath = Path.Combine(dir, "terminate.png");
            string infoPath = Path.Combine(dir, "info.png");
            string suppressPath = Path.Combine(dir, "suppress.png");
            string isolatePath = Path.Combine(dir, "isolate.png");
            string folderPath = Path.Combine(dir, "folder.png");
            string restorePath = Path.Combine(dir, "restore.png");
            string restartPath = Path.Combine(dir, "restart.png");
            string logsPath = Path.Combine(dir, "logs.png");
            string shadowsPath = Path.Combine(dir, "shadows.png");

            GenerateSuspendIcon(suspendPath);
            GenerateTerminateIcon(terminatePath);
            GenerateInfoIcon(infoPath);
            GenerateSuppressIcon(suppressPath);
            GenerateIsolateIcon(isolatePath);
            GenerateFolderIcon(folderPath);
            GenerateRestoreIcon(restorePath);
            GenerateRestartIcon(restartPath);
            GenerateLogsIcon(logsPath);
            GenerateShadowsIcon(shadowsPath);

            return new ActionIconUris
            {
                SuspendUri = ToFileUri(suspendPath),
                TerminateUri = ToFileUri(terminatePath),
                InfoUri = ToFileUri(infoPath),
                SuppressUri = ToFileUri(suppressPath),
                IsolateUri = ToFileUri(isolatePath),
                FolderUri = ToFileUri(folderPath),
                RestoreUri = ToFileUri(restorePath),
                RestartUri = ToFileUri(restartPath),
                LogsUri = ToFileUri(logsPath),
                ShadowsUri = ToFileUri(shadowsPath)
            };
        }

        private static string ToFileUri(string path)
        {
            return new Uri(Path.GetFullPath(path)).AbsoluteUri;
        }

        private static void GenerateSuspendIcon(string path)
        {
            DrawBadgeIcon(path, Color.FromArgb(217, 130, 0), g =>
            {
                using (var brush = new SolidBrush(Color.White))
                {
                    g.FillRectangle(brush, 10, 9, 4, 14);
                    g.FillRectangle(brush, 18, 9, 4, 14);
                }
            });
        }

        private static void GenerateTerminateIcon(string path)
        {
            DrawBadgeIcon(path, Color.FromArgb(200, 35, 51), g =>
            {
                using (var pen = new Pen(Color.White, 3.2f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                {
                    g.DrawLine(pen, 10, 10, 22, 22);
                    g.DrawLine(pen, 22, 10, 10, 22);
                }
            });
        }

        private static void GenerateInfoIcon(string path)
        {
            DrawBadgeIcon(path, Color.FromArgb(22, 121, 167), g =>
            {
                using (var brush = new SolidBrush(Color.White))
                {
                    g.FillEllipse(brush, 14, 7, 4, 4);
                    g.FillRectangle(brush, 14, 13, 4, 11);
                }
            });
        }

        private static void GenerateSuppressIcon(string path)
        {
            DrawBadgeIcon(path, Color.FromArgb(95, 105, 115), g =>
            {
                using (var pen = new Pen(Color.White, 2.6f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                {
                    g.DrawEllipse(pen, 8, 8, 16, 16);
                    g.DrawLine(pen, 10, 22, 22, 10);
                }
            });
        }

        private static void GenerateIsolateIcon(string path)
        {
            // Dark crimson shield / plug-cut badge for emergency network isolation
            DrawBadgeIcon(path, Color.FromArgb(165, 20, 40), g =>
            {
                using (var pen = new Pen(Color.White, 2.4f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                {
                    // Globe arcs + diagonal cut
                    g.DrawEllipse(pen, 8, 8, 16, 16);
                    g.DrawLine(pen, 8, 16, 24, 16);
                    g.DrawLine(pen, 9, 9, 23, 23);
                }
            });
        }

        private static void GenerateFolderIcon(string path)
        {
            DrawBadgeIcon(path, Color.FromArgb(180, 130, 25), g =>
            {
                using (var brush = new SolidBrush(Color.White))
                {
                    g.FillRectangle(brush, 8, 10, 7, 3);
                    g.FillRectangle(brush, 8, 12, 16, 10);
                }
            });
        }

        private static void GenerateRestoreIcon(string path)
        {
            DrawBadgeIcon(path, Color.FromArgb(34, 139, 34), g =>
            {
                using (var pen = new Pen(Color.White, 2.6f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                {
                    // Checkmark / restore
                    g.DrawLine(pen, 9, 16, 14, 21);
                    g.DrawLine(pen, 14, 21, 23, 11);
                }
            });
        }

        private static void GenerateRestartIcon(string path)
        {
            DrawBadgeIcon(path, Color.FromArgb(30, 125, 175), g =>
            {
                using (var pen = new Pen(Color.White, 2.6f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                {
                    g.DrawArc(pen, 9, 9, 14, 14, 30, 290);
                    g.DrawLine(pen, 20, 8, 23, 13);
                    g.DrawLine(pen, 23, 13, 17, 13);
                }
            });
        }

        private static void GenerateLogsIcon(string path)
        {
            DrawBadgeIcon(path, Color.FromArgb(75, 95, 125), g =>
            {
                using (var pen = new Pen(Color.White, 2.2f) { StartCap = LineCap.Round })
                {
                    g.DrawLine(pen, 10, 11, 22, 11);
                    g.DrawLine(pen, 10, 16, 22, 16);
                    g.DrawLine(pen, 10, 21, 18, 21);
                }
            });
        }

        private static void GenerateShadowsIcon(string path)
        {
            DrawBadgeIcon(path, Color.FromArgb(110, 65, 165), g =>
            {
                using (var pen = new Pen(Color.White, 2.2f))
                {
                    g.DrawRectangle(pen, 8, 12, 11, 10);
                    g.DrawRectangle(pen, 13, 8, 11, 10);
                }
            });
        }

        private static void DrawBadgeIcon(string filePath, Color fillColor, Action<Graphics> drawGlyph)
        {
            using (var bmp = new Bitmap(32, 32, PixelFormat.Format32bppArgb))
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);

                using (var brush = new SolidBrush(fillColor))
                {
                    g.FillEllipse(brush, 2, 2, 28, 28);
                }

                drawGlyph(g);
                bmp.Save(filePath, ImageFormat.Png);
            }
        }
    }
}
