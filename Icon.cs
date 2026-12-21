using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

static class Ico {
    [STAThread]
    static void Main(string[] a) {
        var sizes = new[] { 16, 24, 32, 48, 64, 128, 256 };
        var pngs = new List<byte[]>();
        foreach (var s in sizes) pngs.Add(Draw(s));
        var path = a.Length > 0 ? a[0] : "app.ico";
        using (var fs = File.Create(path)) {
            var bw = new BinaryWriter(fs);
            bw.Write((ushort)0); bw.Write((ushort)1); bw.Write((ushort)sizes.Length);
            int off = 6 + 16 * sizes.Length;
            for (int i = 0; i < sizes.Length; i++) {
                int s = sizes[i]; var d = pngs[i];
                bw.Write((byte)(s >= 256 ? 0 : s)); bw.Write((byte)(s >= 256 ? 0 : s));
                bw.Write((byte)0); bw.Write((byte)0);
                bw.Write((ushort)1); bw.Write((ushort)32);
                bw.Write((uint)d.Length); bw.Write((uint)off);
                off += d.Length;
            }
            foreach (var d in pngs) bw.Write(d);
        }
    }
    static byte[] Draw(int s) {
        using (var bmp = new Bitmap(s, s, PixelFormat.Format32bppArgb))
        using (var g = Graphics.FromImage(bmp)) {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.Clear(Color.Transparent);
            float pad = s * 0.04f;
            var rect = new RectangleF(pad, pad, s - pad * 2, s - pad * 2);
            using (var p = Round(rect, s * 0.22f))
            using (var br = new LinearGradientBrush(rect, Color.FromArgb(40, 40, 46), Color.FromArgb(17, 17, 21), 90f))
                g.FillPath(br, p);
            float m = s * 0.24f;
            var sh = new PointF[] {
                new PointF(s / 2f, m),
                new PointF(s - m, m + s * 0.10f),
                new PointF(s - m - s * 0.02f, s * 0.56f),
                new PointF(s / 2f, s - m),
                new PointF(m + s * 0.02f, s * 0.56f),
                new PointF(m, m + s * 0.10f) };
            using (var sp = new GraphicsPath()) {
                sp.AddPolygon(sh);
                using (var b2 = new LinearGradientBrush(rect, Color.FromArgb(104, 206, 132), Color.FromArgb(32, 106, 66), 90f))
                    g.FillPath(b2, sp);
                using (var pen = new Pen(Color.FromArgb(158, 234, 176), Math.Max(1f, s * 0.035f)))
                    g.DrawPath(pen, sp);
            }
            using (var pen = new Pen(Color.White, Math.Max(1.8f, s * 0.095f))) {
                pen.StartCap = LineCap.Round; pen.EndCap = LineCap.Round; pen.LineJoin = LineJoin.Round;
                g.DrawLines(pen, new[] {
                    new PointF(s * 0.34f, s * 0.52f),
                    new PointF(s * 0.45f, s * 0.63f),
                    new PointF(s * 0.67f, s * 0.37f) });
            }
            var ms = new MemoryStream();
            bmp.Save(ms, ImageFormat.Png);
            return ms.ToArray();
        }
    }
    static GraphicsPath Round(RectangleF r, float rad) {
        var p = new GraphicsPath();
        float d = rad * 2;
        p.AddArc(r.X, r.Y, d, d, 180, 90);
        p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        p.CloseFigure();
        return p;
    }
}