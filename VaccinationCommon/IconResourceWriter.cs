using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace VaccinationCommon
{
    /// <summary>
    /// Generates and stamps a 32x32 32-bit DIB Win32 RT_ICON + RT_GROUP_ICON resource
    /// onto a copied decoy executable so each impersonated tool carries a distinct PE icon.
    /// Zero external dependencies (no System.Drawing required).
    /// </summary>
    public static class IconResourceWriter
    {
        private static readonly IntPtr RT_ICON = new IntPtr(3);
        private static readonly IntPtr RT_GROUP_ICON = new IntPtr(14);
        private static readonly IntPtr ICON_ID = new IntPtr(1);
        private const ushort LangEnglishUs = 0x0409;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr BeginUpdateResourceW(string pFileName, [MarshalAs(UnmanagedType.Bool)] bool bDeleteExistingResources);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool UpdateResourceW(
            IntPtr hUpdate,
            IntPtr lpType,
            IntPtr lpName,
            ushort wLanguage,
            byte[] lpData,
            uint cbData);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool EndUpdateResourceW(IntPtr hUpdate, [MarshalAs(UnmanagedType.Bool)] bool fDiscard);

        public static void StampIcon(string targetExePath, string hexColor, string labelSeed = null)
        {
            if (string.IsNullOrWhiteSpace(targetExePath))
                throw new ArgumentException("Target executable path is required.", nameof(targetExePath));

            SecurityHelpers.EnsureNoReparsePointsInPath(targetExePath);

            ParseHexRgb(hexColor, out byte r, out byte g, out byte b);
            byte[] iconDib = BuildBadgeIconDib32(r, g, b, labelSeed);
            byte[] groupIconDir = BuildGroupIconDir((uint)iconDib.Length, 1);

            for (int attempt = 0; attempt < 4; attempt++)
            {
                IntPtr hUpdate = BeginUpdateResourceW(targetExePath, false);
                if (hUpdate == IntPtr.Zero)
                {
                    if (attempt < 3) { System.Threading.Thread.Sleep(50); continue; }
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        $"BeginUpdateResourceW failed while stamping icon on '{targetExePath}'.");
                }

                bool committed = false;
                try
                {
                    if (!UpdateResourceW(hUpdate, RT_ICON, ICON_ID, LangEnglishUs, iconDib, (uint)iconDib.Length))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "UpdateResourceW(RT_ICON) failed.");
                    }

                    if (!UpdateResourceW(hUpdate, RT_GROUP_ICON, ICON_ID, LangEnglishUs, groupIconDir, (uint)groupIconDir.Length))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "UpdateResourceW(RT_GROUP_ICON) failed.");
                    }

                    if (!EndUpdateResourceW(hUpdate, false))
                    {
                        int err = Marshal.GetLastWin32Error();
                        if (attempt < 3) { System.Threading.Thread.Sleep(50); continue; }
                        throw new Win32Exception(err, "EndUpdateResourceW failed while stamping icon.");
                    }

                    committed = true;
                    return;
                }
                finally
                {
                    if (!committed)
                    {
                        EndUpdateResourceW(hUpdate, true);
                    }
                }
            }
        }

        /// <summary>
        /// Builds a valid 32x32 32bpp BI_RGB icon payload (BITMAPINFOHEADER + BGRA XOR + 1bpp AND mask).
        /// </summary>
        public static byte[] BuildBadgeIconDib32(byte r, byte g, byte b, string seed = null)
        {
            const int width = 32;
            const int height = 32;
            const int xorSize = width * height * 4;
            const int andSize = (width / 8) * height; // 4 bytes/row * 32 = 128

            using (var ms = new MemoryStream(40 + xorSize + andSize))
            using (var bw = new BinaryWriter(ms))
            {
                // BITMAPINFOHEADER (40 bytes)
                bw.Write(40);            // biSize
                bw.Write(width);         // biWidth
                bw.Write(height * 2);    // biHeight (XOR + AND)
                bw.Write((ushort)1);     // biPlanes
                bw.Write((ushort)32);    // biBitCount
                bw.Write(0);             // biCompression = BI_RGB
                bw.Write(xorSize);       // biSizeImage
                bw.Write(0);             // biXPelsPerMeter
                bw.Write(0);             // biYPelsPerMeter
                bw.Write(0);             // biClrUsed
                bw.Write(0);             // biClrImportant

                int pattern = string.IsNullOrEmpty(seed) ? 0 : Math.Abs(seed.GetHashCode()) % 3;

                // Bottom-up BGRA pixels
                for (int y = height - 1; y >= 0; y--)
                {
                    for (int x = 0; x < width; x++)
                    {
                        bool inBadge = x >= 2 && x <= 29 && y >= 2 && y <= 29;
                        bool isCorner = (x == 2 || x == 29) && (y == 2 || y == 29);

                        if (!inBadge || isCorner)
                        {
                            bw.Write((uint)0x00000000); // transparent
                            continue;
                        }

                        bool isBorder = x == 2 || x == 29 || y == 2 || y == 29;
                        bool isGlyph = false;
                        if (pattern == 0)
                        {
                            // Diagonal waveform / fin motif
                            isGlyph = Math.Abs((x - 16) + (y - 16)) <= 2 && x >= 8 && x <= 23;
                        }
                        else if (pattern == 1)
                        {
                            // Crosshair / debugger motif
                            isGlyph = ((x >= 14 && x <= 17 && y >= 7 && y <= 24) || (y >= 14 && y <= 17 && x >= 7 && x <= 24));
                        }
                        else
                        {
                            // Concentric ring / monitor motif
                            int dx = x - 16;
                            int dy = y - 16;
                            int d2 = dx * dx + dy * dy;
                            isGlyph = d2 >= 36 && d2 <= 81;
                        }

                        if (isBorder)
                        {
                            bw.Write((byte)Math.Max(0, b - 40));
                            bw.Write((byte)Math.Max(0, g - 40));
                            bw.Write((byte)Math.Max(0, r - 40));
                            bw.Write((byte)255);
                        }
                        else if (isGlyph)
                        {
                            bw.Write((byte)255);
                            bw.Write((byte)255);
                            bw.Write((byte)255);
                            bw.Write((byte)255);
                        }
                        else
                        {
                            bw.Write(b);
                            bw.Write(g);
                            bw.Write(r);
                            bw.Write((byte)255);
                        }
                    }
                }

                // 1bpp AND mask (all 0s; alpha channel defines transparency)
                bw.Write(new byte[andSize]);

                return ms.ToArray();
            }
        }

        private static byte[] BuildGroupIconDir(uint iconSizeBytes, ushort iconResourceId)
        {
            using (var ms = new MemoryStream(20))
            using (var bw = new BinaryWriter(ms))
            {
                // GRPICONDIR (6 bytes)
                bw.Write((ushort)0); // idReserved
                bw.Write((ushort)1); // idType = ICON
                bw.Write((ushort)1); // idCount = 1

                // GRPICONDIRENTRY (14 bytes)
                bw.Write((byte)32);        // bWidth
                bw.Write((byte)32);        // bHeight
                bw.Write((byte)0);         // bColorCount
                bw.Write((byte)0);         // bReserved
                bw.Write((ushort)1);       // wPlanes
                bw.Write((ushort)32);      // wBitCount
                bw.Write(iconSizeBytes);   // dwBytesInRes
                bw.Write(iconResourceId);  // nID
                return ms.ToArray();
            }
        }

        private static void ParseHexRgb(string hex, out byte r, out byte g, out byte b)
        {
            r = 0x16;
            g = 0x79;
            b = 0xA7;

            if (string.IsNullOrWhiteSpace(hex)) return;
            string s = hex.Trim().TrimStart('#');
            if (s.Length != 6) return;

            if (byte.TryParse(s.Substring(0, 2), System.Globalization.NumberStyles.HexNumber, null, out byte pr) &&
                byte.TryParse(s.Substring(2, 2), System.Globalization.NumberStyles.HexNumber, null, out byte pg) &&
                byte.TryParse(s.Substring(4, 2), System.Globalization.NumberStyles.HexNumber, null, out byte pb))
            {
                r = pr;
                g = pg;
                b = pb;
            }
        }
    }
}
