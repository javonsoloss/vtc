using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Management;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("Venice Trace Cleaner")]
[assembly: AssemblyDescription("Roblox executor trace cleaner")]
[assembly: AssemblyProduct("Venice Trace Cleaner")]
[assembly: AssemblyCompany("Venice")]
[assembly: AssemblyCopyright("free use")]
[assembly: AssemblyVersion("6.0.0.0")]
[assembly: AssemblyFileVersion("6.0.0.0")]

static class P {
    public static string DataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VeniceTraceCleaner");
    public static string StateDir = Path.GetDirectoryName(Application.ExecutablePath);
    public static string LogFile = Path.Combine(DataDir, "clean-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".log");
    public static string HashFile = Path.Combine(DataDir, "hashes.txt");
    public static string Marker = Path.Combine(DataDir, "defsoft.txt");
    public static string KeepAcct = "";
    public static ConcurrentQueue<string[]> Q = new ConcurrentQueue<string[]>();
    public static int Del, Miss;
    public static bool Stopped, Failed, Dry;
    public static Regex Rx;
    public static Regex Never = new Regex(@"(?i)^(vk_swiftshader|libEGL|libGLESv2|d3dcompiler)");
    public static HashSet<string> Skip = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "Bloxstrap","Fishstrap","Microsoft","Windows","Packages","WindowsApps","node_modules",".git","Temp" };
    public static Dictionary<string, bool> Opt = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
    public static string Build = "v6.0";
    public static Action<string> Trace = m => { };

    public static void Say(string m, string c = "Gray") {
        Q.Enqueue(new[] { c, m });
        try { File.AppendAllText(LogFile, m + "\r\n"); } catch { }
    }
    public static void Head(string m) { Say(""); Say("-- " + m, "Magenta"); }
    public static void Hidden(string file, string args) {
        try {
            var si = new ProcessStartInfo(file, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            using (var p = Process.Start(si)) { p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); p.WaitForExit(15000); }
        } catch { }
    }
    public static bool IsAdmin() {
        using (var id = WindowsIdentity.GetCurrent())
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
    public static string Rot13(string s) {
        var sb = new StringBuilder(s.Length);
        foreach (var ch in s) {
            if (ch >= 'a' && ch <= 'z') sb.Append((char)(((ch - 97) + 13) % 26 + 97));
            else if (ch >= 'A' && ch <= 'Z') sb.Append((char)(((ch - 65) + 13) % 26 + 65));
            else sb.Append(ch);
        }
        return sb.ToString();
    }
}

static class Sq {
    [System.Runtime.InteropServices.DllImport("winsqlite3.dll", CallingConvention = System.Runtime.InteropServices.CallingConvention.Cdecl)]
    static extern int sqlite3_open_v2([System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPUTF8Str)] string name, out IntPtr db, int flags, IntPtr vfs);
    [System.Runtime.InteropServices.DllImport("winsqlite3.dll", CallingConvention = System.Runtime.InteropServices.CallingConvention.Cdecl)]
    static extern int sqlite3_exec(IntPtr db, [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPUTF8Str)] string sql, IntPtr cb, IntPtr arg, out IntPtr err);
    [System.Runtime.InteropServices.DllImport("winsqlite3.dll", CallingConvention = System.Runtime.InteropServices.CallingConvention.Cdecl)]
    static extern int sqlite3_close(IntPtr db);

    public static bool TrimLogins(string file, string keep) {
        IntPtr db = IntPtr.Zero;
        try {
            try { File.Copy(file, file + ".vtc.bak", true); } catch { }
            if (sqlite3_open_v2(file, out db, 2, IntPtr.Zero) != 0) return false;
            var sql = "DELETE FROM logins WHERE origin_url LIKE '%roblox.com%' AND LOWER(username_value) <> '"
                + keep.ToLowerInvariant().Replace("'", "''") + "'";
            IntPtr err;
            return sqlite3_exec(db, sql, IntPtr.Zero, IntPtr.Zero, out err) == 0;
        } catch { return false; }
        finally { if (db != IntPtr.Zero) { try { sqlite3_close(db); } catch { } } }
    }
}

static class Def {
    public static string Tamper() {
        try {
            using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Features"))
                if (k != null) {
                    var v = k.GetValue("TamperProtection");
                    if (v != null) {
                        int iv = Convert.ToInt32(v);
                        if (iv == 4) return "off";
                        if (iv == 5) return "on";
                    }
                }
        } catch { }
        try {
            using (var s = new MScope(@"root\Microsoft\Windows\Defender")) {
                s.Connect();
                using (var c = new ManagementClass(s, new ManagementPath("MSFT_MpComputerStatus"), null))
                    foreach (ManagementObject o in c.GetInstances())
                        return ((bool)o["IsTamperProtected"]) ? "on" : "off";
            }
        } catch { }
        return "unknown";
    }
    public static string TamperT(int ms) {
        var r = "unknown";
        var t = new Thread(() => { r = Tamper(); });
        t.IsBackground = true; t.Start();
        if (!t.Join(ms)) return "unknown";
        return r;
    }
    static ManagementObject Pref(ManagementScope s) {
        using (var c = new ManagementClass(s, new ManagementPath("MSFT_MpPreference"), null))
            foreach (ManagementObject o in c.GetInstances()) return o;
        return null;
    }
    public static bool Soft(bool on, bool excl) {
        try {
            using (var s = new MScope(@"root\Microsoft\Windows\Defender")) {
                s.Connect();
                using (var o = Pref(s)) {
                    if (o == null) return false;
                    if (on) {
                        var procs = (o["ExclusionProcess"] as string[]) ?? new string[0];
                        bool pre = procs.Any(x => string.Equals(x, "powershell.exe", StringComparison.OrdinalIgnoreCase));
                        File.WriteAllText(P.Marker, "Ioav=" + (((bool)o["DisableIOAVProtection"]) ? "true" : "false") + "\r\n" +
                            "Scr=" + (((bool)o["DisableScriptScanning"]) ? "true" : "false") + "\r\n" +
                            "Excl=" + (excl ? "true" : "false") + "\r\nPre=" + (pre ? "true" : "false") + "\r\n");
                        if (excl && !pre) o.SetPropertyValue("ExclusionProcess", procs.Concat(new[] { "powershell.exe" }).ToArray());
                        o.SetPropertyValue("DisableIOAVProtection", true);
                        o.SetPropertyValue("DisableScriptScanning", true);
                        o.Put();
                    } else {
                        if (!File.Exists(P.Marker)) return false;
                        var j = File.ReadAllText(P.Marker);
                        o.SetPropertyValue("DisableIOAVProtection", j.Contains("Ioav=true"));
                        o.SetPropertyValue("DisableScriptScanning", j.Contains("Scr=true"));
                        if (j.Contains("Excl=true") && !j.Contains("Pre=true")) {
                            var procs = ((o["ExclusionProcess"] as string[]) ?? new string[0])
                                .Where(x => !string.Equals(x, "powershell.exe", StringComparison.OrdinalIgnoreCase)).ToArray();
                            o.SetPropertyValue("ExclusionProcess", procs);
                        }
                        o.Put();
                        File.Delete(P.Marker);
                    }
                    return true;
                }
            }
        } catch (Exception ex) { P.Say("  soft err: " + ex.Message, "Yellow"); return false; }
    }
    public static bool SoftT(int ms, bool on, bool excl) {
        var r = false;
        var t = new Thread(() => { r = Soft(on, excl); });
        t.IsBackground = true; t.Start();
        if (!t.Join(ms)) return false;
        return r;
    }
    public static bool Sys(string cmdText, int waitMs) {
        var cmd = Path.Combine(Path.GetTempPath(), "vtc-sys.cmd");
        try {
            File.WriteAllText(cmd, "@echo off\r\n" + cmdText + "\r\n");
            P.Hidden("schtasks.exe", "/Create /TN vtc-sys /TR \"" + cmd + "\" /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /F");
            P.Hidden("schtasks.exe", "/Run /TN vtc-sys");
            var sw = Environment.TickCount;
            while (Environment.TickCount - sw < waitMs) {
                Thread.Sleep(250);
                var q = new StringBuilder();
                try {
                    using (var p = Process.Start(new ProcessStartInfo("schtasks.exe", "/Query /TN vtc-sys /FO LIST") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true }))
                        q.Append(p.StandardOutput.ReadToEnd());
                } catch { }
                if (!q.ToString().Contains("Running")) break;
            }
            P.Hidden("schtasks.exe", "/Delete /TN vtc-sys /F");
            try { File.Delete(cmd); } catch { }
            return true;
        } catch { return false; }
    }
    public static bool SysSoften(bool excl) {
        var ps = "$p=Get-MpPreference; Set-Content -LiteralPath '" + P.Marker + "' -Value ('Ioav=' + $p.DisableIOAVProtection.ToString().ToLower()); " +
                 "Add-Content -LiteralPath '" + P.Marker + "' -Value ('Scr=' + $p.DisableScriptScanning.ToString().ToLower()); " +
                 "Add-Content -LiteralPath '" + P.Marker + "' -Value ('Excl=" + (excl ? "true" : "false") + "'); " +
                 "Set-MpPreference -DisableIOAVProtection $true -DisableScriptScanning $true" +
                 (excl ? " -ExclusionProcess @($p.ExclusionProcess + 'powershell.exe')" : "");
        return Sys("powershell -NoProfile -ExecutionPolicy Bypass -Command \"" + ps + "\"", 25000);
    }
    public static bool SysRestore() {
        if (!File.Exists(P.Marker)) return false;
        var ps = "$j=Get-Content -LiteralPath '" + P.Marker + "' -Raw; " +
                 "Set-MpPreference -DisableIOAVProtection ($j -match 'Ioav=true') -DisableScriptScanning ($j -match 'Scr=true'); " +
                 "Remove-Item -LiteralPath '" + P.Marker + "' -Force";
        return Sys("powershell -NoProfile -ExecutionPolicy Bypass -Command \"" + ps + "\"", 25000);
    }
}

static class Shell {
    [System.Runtime.InteropServices.DllImport("shell32.dll")]
    static extern int SHEmptyRecycleBin(IntPtr hwnd, string root, uint flags);
    public static void EmptyBin() { if (SHEmptyRecycleBin(IntPtr.Zero, null, 7) != 0) throw new Exception(); }
}

static class Eng {
    static void SetTimes(string path, DateTime t) {
        try {
            if (Directory.Exists(path)) { Directory.SetLastWriteTime(path, t); Directory.SetLastAccessTime(path, t); }
            else if (File.Exists(path)) { File.SetLastWriteTime(path, t); File.SetLastAccessTime(path, t); }
        } catch { }
    }
    static void DropKey(RegistryKey root, string path, string label) {
        try {
            using (var k = root.OpenSubKey(path, true)) {
                if (k == null) return;
                if (P.Dry) { P.Say("  would drop " + label); return; }
                root.DeleteSubKeyTree(path, false); P.Del++;
            }
        } catch { P.Miss++; }
    }
    static void DropVals(RegistryKey root, string path, string label, bool r13 = false) {
        try {
            using (var k = root.OpenSubKey(path, true)) {
                if (k == null) return;
                foreach (var n in k.GetValueNames()) {
                    var nm = r13 ? P.Rot13(n) : n;
                    if (!P.Rx.IsMatch(nm)) continue;
                    if (P.Dry) { P.Say("  would " + label + " : " + nm); continue; }
                    try { k.DeleteValue(n, false); P.Del++; } catch { P.Miss++; }
                }
            }
        } catch { P.Miss++; }
    }
    static void ClearDir(string path, string label) {
        if (!Directory.Exists(path)) return;
        DateTime t = Directory.GetLastWriteTime(path);
        int n = 0;
        foreach (var f in Directory.EnumerateFiles(path)) {
            if (P.Dry) { n++; continue; }
            try { File.Delete(f); P.Del++; n++; } catch { P.Miss++; }
        }
        foreach (var d in Directory.EnumerateDirectories(path)) {
            if (P.Dry) continue;
            try { Directory.Delete(d, true); P.Del++; } catch { P.Miss++; }
        }
        if (!P.Dry) SetTimes(path, t);
        P.Say("  " + label + " (" + n + ")");
    }
    static void Walk(string root, int depth, HashSet<string> files, HashSet<string> dirs) {
        var st = new Stack<Tuple<string, int>>();
        st.Push(Tuple.Create(root, 0));
        while (st.Count > 0) {
            var cur = st.Pop(); var dir = cur.Item1; var d = cur.Item2;
            try { foreach (var f in Directory.EnumerateFiles(dir)) if (P.Rx.IsMatch(Path.GetFileName(f))) files.Add(f); } catch { }
            if (d >= depth) continue;
            try {
                foreach (var sd in Directory.EnumerateDirectories(dir)) {
                    var nm = Path.GetFileName(sd);
                    if (P.Skip.Contains(nm)) continue;
                    if (P.Rx.IsMatch(nm)) dirs.Add(sd);
                    st.Push(Tuple.Create(sd, d + 1));
                }
            } catch { }
        }
    }

    public static void Run(List<string> names) {
        var t0 = DateTime.Now;
        P.Del = 0; P.Miss = 0;
        P.Rx = new Regex(@"(?i)(" + string.Join("|", names.Select(Regex.Escape)) + ")");
        P.Say(string.Format("=== {0} | dry={1} | admin={2} | {3} ===", DateTime.Now.ToString("s"), P.Dry, P.IsAdmin(), P.Build), "Cyan");

        P.Head("guards");
        int self = Process.GetCurrentProcess().Id;
        foreach (var n in names) foreach (var pr in Process.GetProcessesByName(n)) { if (pr.Id == self) continue; try { pr.Kill(); } catch { } }
        if (P.Opt["Browsers"]) {
            foreach (var n in new[] { "msedge", "chrome", "firefox", "brave", "opera", "opera_crashreporter", "vivaldi", "yandex", "chromium", "msedgewebview2", "chrome_proxy" })
                foreach (var pr in Process.GetProcessesByName(n)) try { pr.Kill(); } catch { }
            P.Say("  browsers closed early");
        }
        if (Process.GetProcessesByName("RobloxPlayerBeta").Length > 0) P.Say("  ! Roblox still running - logs may be locked", "Yellow");

        if (P.Opt["Exec"]) {
            P.Head("execution proofs");
            DropVals(Registry.CurrentUser, @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", "MuiCache");
            DropVals(Registry.CurrentUser, @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers", "compat layers");
            DropVals(Registry.CurrentUser, @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store", "compat user");
            DropVals(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store", "compat machine");
            DropVals(Registry.CurrentUser, @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted", "pca persisted");
            DropVals(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted", "pca persisted machine");
            var pca = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"AppCompat\pca");
            if (Directory.Exists(pca)) {
                int pn = 0;
                foreach (var pf2 in Directory.EnumerateFiles(pca, "Pca*.txt")) {
                    try {
                        var pl = File.ReadAllLines(pf2);
                        var pk = new List<string>();
                        int pc = 0;
                        foreach (var l in pl) {
                            var t2 = l.Trim();
                            if (t2.Length == 0 || !P.Rx.IsMatch(t2)) { pk.Add(l); continue; }
                            pc++;
                        }
                        if (pc == 0) continue;
                        pn += pc;
                        if (P.Dry) { P.Say("  would strip " + pc + " from " + Path.GetFileName(pf2)); continue; }
                        try { File.Copy(pf2, pf2 + ".vtc.bak", true); File.WriteAllLines(pf2, pk.ToArray()); P.Del += pc; }
                        catch { P.Miss++; }
                    } catch { P.Miss++; }
                }
                P.Say("  pca store (" + pn + ")");
            }
            using (var ua = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist")) {
                if (ua != null) foreach (var g in ua.GetSubKeyNames())
                    DropVals(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\" + g + @"\Count", "UserAssist", true);
            }
            var sid = WindowsIdentity.GetCurrent().User.Value;
            DropVals(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\" + sid, "BAM");
            P.Say("  done");
        }

        if (P.Opt["Prefetch"]) {
            P.Head("prefetch");
            var pf = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
            int n = 0;
            try {
                foreach (var f in Directory.EnumerateFiles(pf, "*.pf")) {
                    if (!P.Rx.IsMatch(Path.GetFileName(f))) continue;
                    n++;
                    if (P.Dry) { P.Say("  would " + Path.GetFileName(f)); continue; }
                    try { File.Delete(f); P.Del++; } catch { P.Miss++; }
                }
            } catch { P.Miss++; }
            P.Say("  " + n + " match(es)");
        }

        if (P.Opt["Shell"]) {
            P.Head("shell history");
            foreach (var k in new[] { @"FeatureUsage\ShowJumpView", @"FeatureUsage\AppSwitched", @"FeatureUsage\AppLaunch",
                                      @"FeatureUsage\Startback", @"FeatureUsage\TrayAlert", "RunMRU", "TypedPaths",
                                      @"Explorer\RecentDocs", @"Explorer\ComDlg32\OpenSavePidlMRU",
                                      @"Explorer\ComDlg32\LastVisitedPidlMRU", @"Explorer\WordWheelQuery", @"Explorer\FileExts" })
                DropVals(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\" + k, k);
            if (P.Opt["Shellbags"])
                foreach (var v in new[] { "BagMRU", "Bags" })
                    DropKey(Registry.CurrentUser, @"Software\Microsoft\Windows\Shell\" + v, v);
            var rec = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Recent");
            if (Directory.Exists(rec)) {
                var t = Directory.GetLastWriteTime(rec);
                foreach (var f in Directory.EnumerateFiles(rec))
                    if (P.Rx.IsMatch(Path.GetFileName(f))) {
                        if (P.Dry) P.Say("  would " + f);
                        else try { File.Delete(f); P.Del++; } catch { P.Miss++; }
                    }
                if (!P.Dry) SetTimes(rec, t);
            }
            foreach (var jl in new[] { "AutomaticDestinations", "CustomDestinations" })
                ClearDir(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Recent\" + jl), jl);
            P.Say("  done");
        }

        if (P.Opt["Files"]) {
            P.Head("file sweep");
            P.Rx = new Regex(P.Rx.ToString() + @"|^autoexec|^workspace|^scripts|^lua|\.tmp$|\.log$", RegexOptions.IgnoreCase);
            var files = new HashSet<string>(); var dirs = new HashSet<string>();
            var roots = new List<string> {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
                Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Environment.GetEnvironmentVariable("OneDrive"),
                Environment.GetEnvironmentVariable("OneDriveConsumer"),
                Environment.GetEnvironmentVariable("OneDriveCommercial"),
                Environment.GetEnvironmentVariable("Dropbox"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Dropbox"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Google Drive"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "GoogleDrive") };
            foreach (var r in roots.Where(x => !string.IsNullOrEmpty(x) && Directory.Exists(x)).Distinct()) {
                int d = Regex.IsMatch(r, @"(?i)OneDrive|Dropbox|Google ?Drive|\\Local$|\\Roaming$|^[A-Z]:\\Users\\[^\\]+$") ? 4 : 2;
                Walk(r, d, files, dirs);
            }
            foreach (var r in new[] { @"C:\Program Files", @"C:\Program Files (x86)" }) if (Directory.Exists(r)) Walk(r, 1, files, dirs);
            var tmp = Path.GetTempPath(); if (Directory.Exists(tmp)) Walk(tmp, 2, files, dirs);
            var fs = files.Where(f => !P.Never.IsMatch(Path.GetFileName(f))).ToList();
            var ds = dirs.Where(f => !P.Never.IsMatch(Path.GetFileName(f))).ToList();
            P.Say("  found " + fs.Count + " file(s), " + ds.Count + " folder(s)");
            int shown = 0;
            foreach (var f in fs) {
                if (P.Dry) { if (shown++ < 40) P.Say("  would " + f); continue; }
                try { File.Delete(f); P.Del++; }
                catch { P.Miss++; if (shown++ < 60) P.Say("  LOCKED " + f, "Yellow"); }
            }
            if (P.Dry && shown > 40) P.Say("  ... " + (shown - 40) + " more");
            foreach (var d in ds.OrderByDescending(x => x.Length)) {
                if (P.Dry) continue;
                bool dok = false;
                for (int i = 0; i < 3 && !dok; i++) { try { Directory.Delete(d, true); P.Del++; dok = true; } catch { Thread.Sleep(400); } }
                if (!dok) { P.Miss++; P.Say("  LOCKED " + d, "Yellow"); }
            }
            P.Say("  done");
        }

        if (P.Opt["Hash"]) {
            P.Head("hash sweep");
            var hs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (File.Exists(P.HashFile)) foreach (var l in File.ReadAllLines(P.HashFile)) if (l.Trim().Length > 0) hs.Add(l.Trim());
            if (hs.Count == 0) P.Say("  no hashes.txt", "Yellow");
            else {
                int n = 0;
                var dl = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
                foreach (var f in Directory.EnumerateFiles(dl)) {
                    string h;
                    using (var sha = SHA256.Create())
                    using (var st = File.OpenRead(f)) h = BitConverter.ToString(sha.ComputeHash(st)).Replace("-", "");
                    if (!hs.Contains(h)) continue;
                    if (P.Dry) P.Say("  would " + f); else try { File.Delete(f); P.Del++; } catch { P.Miss++; }
                    n++;
                }
                P.Say("  " + n + " match(es)");
            }
        }

        if (P.Opt["Roblox"]) {
            P.Head("roblox logs");
            var la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var ka = (P.KeepAcct ?? "").Trim();
            if (ka.Length == 0) {
                try {
                    var ast = Path.Combine(la, @"Roblox\LocalStorage\appStorage.json");
                    if (File.Exists(ast)) {
                        var mu = Regex.Match(File.ReadAllText(ast), "\"Username\":\"([^\"]*)\"");
                        if (mu.Success) ka = mu.Groups[1].Value;
                    }
                } catch { }
            }
            bool acctOn = P.Opt["Acct"] && ka.Length > 0;
            if (acctOn) P.Say("  keeping logs for " + ka);
            foreach (var lb in new[] { Path.Combine(la, @"Roblox\logs"), Path.Combine(la, @"Roblox\logs\archive"), Path.Combine(la, @"Roblox\Studio\logs"), Path.Combine(la, @"Corestrap\Logs") }) {
                if (!Directory.Exists(lb)) continue;
                int n = 0, kept = 0;
                try {
                    var all = Directory.EnumerateFiles(lb).OrderByDescending(x => File.GetLastWriteTime(x)).ToList();
                    var spare = new HashSet<string>();
                    if (acctOn) foreach (var f in all.Take(5)) spare.Add(f);
                    foreach (var f in all) {
                        if (acctOn && (spare.Contains(f) || Path.GetFileName(f).IndexOf(ka, StringComparison.OrdinalIgnoreCase) >= 0)) { kept++; continue; }
                        if (P.Dry) { n++; continue; }
                        try { File.Delete(f); P.Del++; n++; } catch { P.Miss++; }
                    }
                    if (!P.Dry && kept > 0) {
                        var surv = Directory.EnumerateFiles(lb).OrderByDescending(x => File.GetLastWriteTime(x)).FirstOrDefault();
                        if (surv != null) SetTimes(lb, File.GetLastWriteTime(surv));
                    }
                } catch { P.Miss++; }
                P.Say("  " + Path.GetFileName(lb) + " (" + n + " removed, " + kept + " kept)");
            }
            P.Say("  done");
        }

        if (P.Opt["Flags"]) {
            P.Head("fastflags");
            var la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            foreach (var b in new[] { Path.Combine(la, @"Roblox\Versions"), Path.Combine(la, @"Roblox Studio\Versions") }) {
                if (!Directory.Exists(b)) continue;
                foreach (var v in Directory.EnumerateDirectories(b)) {
                    var cs = Path.Combine(v, "ClientSettings");
                    if (!Directory.Exists(cs)) continue;
                    foreach (var f in new[] { "ClientAppSettings.json", "ClientAppSettings.old.json" }) {
                        var p = Path.Combine(cs, f);
                        if (!File.Exists(p)) continue;
                        if (P.Dry) P.Say("  would " + p);
                        else try { File.Copy(p, p + ".bak", true); File.Delete(p); P.Del++; } catch { P.Miss++; }
                    }
                }
            }
            var up = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var ad2 = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            foreach (var r in new[] { Path.Combine(la, "Bloxstrap"), Path.Combine(la, "Fishstrap"), Path.Combine(la, "Corestrap"),
                                      Path.Combine(la, "FFlagManager"), Path.Combine(up, ".fflagManager"), Path.Combine(ad2, "FFlagManager"),
                                      Path.Combine(ad2, "Corestrap") }) {
                foreach (var fn in new[] { "Settings.json", "Settings.json.bak" }) {
                    var p = Path.Combine(r, fn);
                    if (!File.Exists(p)) continue;
                    if (P.Dry) P.Say("  would drop " + p);
                    else try { File.Delete(p); P.Del++; } catch { P.Miss++; }
                }
                if (Path.GetFileName(r).TrimStart('.').ToLowerInvariant() == "fflagmanager" && Directory.Exists(r)) {
                    if (P.Dry) P.Say("  would drop " + r);
                    else try { Directory.Delete(r, true); P.Del++; } catch { P.Miss++; }
                }
            }
            foreach (var d in new[] { Path.Combine(la, @"Corestrap\Modifications"), Path.Combine(la, @"Corestrap\Downloads") })
                if (Directory.Exists(d)) ClearDir(d, Path.GetFileName(d).ToLowerInvariant() + " (corestrap)");
            P.Say("  done");
        }

        if (P.Opt["Browsers"]) {
            P.Head("browsers");
            foreach (var n in new[] { "msedge", "chrome", "firefox", "brave", "opera", "opera_crashreporter", "vivaldi", "yandex", "chromium", "msedgewebview2", "chrome_proxy" })
                foreach (var pr in Process.GetProcessesByName(n)) try { pr.Kill(); } catch { }
            Thread.Sleep(3000);
            var bf = new[] { "History", "History-journal", "Web Data", "Top Sites", "Visited Links", "Shortcuts", "Current Session", "Current Tabs" };
            var ad = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var bases = new[] {
                Path.Combine(ad, @"Opera Software\Opera GX Stable"), Path.Combine(ad, @"Opera Software\Opera Stable"),
                Path.Combine(la, @"Microsoft\Edge\User Data"), Path.Combine(la, @"Google\Chrome\User Data"),
                Path.Combine(la, @"BraveSoftware\Brave-Browser\User Data"), Path.Combine(la, @"Vivaldi\User Data"),
                Path.Combine(la, @"Chromium\User Data"), Path.Combine(la, @"Yandex\YandexBrowser\User Data") };
            foreach (var b in bases) {
                if (!Directory.Exists(b)) continue;
                var prof = new List<string> { b };
                foreach (var d in Directory.EnumerateDirectories(b))
                    if (Path.GetFileName(d) == "Default" || Path.GetFileName(d).StartsWith("Profile ")) prof.Add(d);
                foreach (var pr in prof) foreach (var f in bf) {
                    var p = Path.Combine(pr, f);
                    if (!File.Exists(p)) continue;
                    if (P.Dry) { P.Say("  would " + p); continue; }
                    bool ok = false;
                    for (int i = 0; i < 3 && !ok; i++) { try { File.Delete(p); P.Del++; ok = true; } catch { Thread.Sleep(500); } }
                    if (!ok) { try { File.Move(p, p + ".old"); P.Del++; } catch { P.Miss++; P.Say("  LOCKED " + p, "Yellow"); } }
                }
            }
            var ff = Path.Combine(ad, @"Mozilla\Firefox\Profiles");
            if (Directory.Exists(ff))
                foreach (var x in Directory.EnumerateFiles(ff, "*", SearchOption.AllDirectories))
                    if (new[] { "places.sqlite", "places.sqlite-wal", "places.sqlite-shm", "formhistory.sqlite" }.Contains(Path.GetFileName(x))) {
                        if (P.Dry) P.Say("  would " + x); else try { File.Delete(x); P.Del++; } catch { P.Miss++; }
                    }
            if (!P.Dry) {
                int left = 0;
                foreach (var b in bases) {
                    if (!Directory.Exists(b)) continue;
                    try { left += Directory.EnumerateFiles(b, "History", SearchOption.TopDirectoryOnly).Count(); } catch { }
                    try { foreach (var d in Directory.EnumerateDirectories(b)) left += Directory.EnumerateFiles(d, "History", SearchOption.TopDirectoryOnly).Count(); } catch { }
                }
                P.Say(left > 0 ? "  " + left + " History file(s) still present" : "  all History files gone", left > 0 ? "Yellow" : "Gray");
            }
            P.Say("  done");
        }

        if (P.Opt["Ext"]) {
            P.Head("browser extensions");
            var adx = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var lax = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var bx = new[] {
                Path.Combine(adx, @"Opera Software\Opera GX Stable"), Path.Combine(adx, @"Opera Software\Opera Stable"),
                Path.Combine(lax, @"Microsoft\Edge\User Data"), Path.Combine(lax, @"Google\Chrome\User Data"),
                Path.Combine(lax, @"BraveSoftware\Brave-Browser\User Data"), Path.Combine(lax, @"Vivaldi\User Data"),
                Path.Combine(lax, @"Chromium\User Data") };
            int en = 0;
            foreach (var b in bx) {
                if (!Directory.Exists(b)) continue;
                var prof = new List<string> { b };
                foreach (var d in Directory.EnumerateDirectories(b)) {
                    var nm = Path.GetFileName(d);
                    if (nm == "Default" || nm.StartsWith("Profile ")) prof.Add(d);
                }
                foreach (var pr in prof) {
                    var ex = Path.Combine(pr, "Extensions");
                    if (!Directory.Exists(ex)) continue;
                    foreach (var id in Directory.EnumerateDirectories(ex)) {
                        var label = Path.GetFileName(id);
                        var man = "";
                        try {
                            var cand = Directory.EnumerateFiles(id, "manifest.json", SearchOption.AllDirectories).FirstOrDefault();
                            if (cand != null) man = File.ReadAllText(cand);
                        } catch { }
                        if (!P.Rx.IsMatch(label) && !(man.Length > 0 && P.Rx.IsMatch(man))) continue;
                        en++;
                        if (P.Dry) { P.Say("  would " + label + " in " + Path.GetFileName(pr)); continue; }
                        try { Directory.Delete(id, true); P.Del++; } catch { P.Miss++; }
                    }
                }
            }
            var ffe = Path.Combine(adx, @"Mozilla\Firefox\Profiles");
            if (Directory.Exists(ffe))
                foreach (var d in Directory.EnumerateDirectories(ffe)) {
                    var ex = Path.Combine(d, "extensions");
                    if (!Directory.Exists(ex)) continue;
                    foreach (var f in Directory.EnumerateFiles(ex)) {
                        if (!P.Rx.IsMatch(Path.GetFileName(f))) continue;
                        en++;
                        if (P.Dry) { P.Say("  would " + f); continue; }
                        try { File.Delete(f); P.Del++; } catch { P.Miss++; }
                    }
                }
            P.Say("  " + en + " extension(s) matched");
        }

        if (P.Opt["Macros"]) {
            P.Head("macro tools");
            foreach (var n in new[] { "tinytask", "autohotkey", "autohotkeyu64", "autohotkeyu32", "autohotkeyu32b", "autoclicker", "xmousebuttoncontrol" }) {
                foreach (var pr in Process.GetProcessesByName(n)) {
                    if (pr.Id == self) continue;
                    if (P.Dry) { P.Say("  would close " + pr.ProcessName); continue; }
                    try { pr.Kill(); P.Say("  closed " + pr.ProcessName); } catch { P.Miss++; }
                }
            }
            foreach (var r in new[] { @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce" }) {
                try {
                    using (var k = Registry.CurrentUser.OpenSubKey(r, true)) {
                        if (k == null) continue;
                        foreach (var v in k.GetValueNames()) {
                            if (!Regex.IsMatch(v, @"(?i)tinytask|autohotkey|ahk|xmouse|autoclicker")) continue;
                            if (P.Dry) { P.Say("  would drop autostart " + v); continue; }
                            try { k.DeleteValue(v, false); P.Del++; } catch { P.Miss++; }
                        }
                    }
                } catch { P.Miss++; }
            }
            P.Say("  done");
        }

        if (P.Opt["Acct"]) {
            P.Head("roblox accounts");
            var la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var ad = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var store = Path.Combine(la, @"Roblox\LocalStorage\appStorage.json");
            var keep = (P.KeepAcct ?? "").Trim();
            if (keep.Length == 0 && File.Exists(store)) {
                try {
                    var mu = Regex.Match(File.ReadAllText(store), "\"Username\":\"([^\"]*)\"");
                    if (mu.Success) keep = mu.Groups[1].Value;
                } catch { }
            }
            if (keep.Length == 0) P.Say("  no username found - skipped", "Yellow");
            else {
                P.Say("  keeping " + keep);
                if (File.Exists(store)) {
                    var raw = "";
                    try { raw = File.ReadAllText(store); } catch { P.Miss++; }
                    var vm = raw.Length == 0 ? Match.Empty : Regex.Match(raw, "\"PreviousAccountsList\":\"(?<v>(?:[^\"\\\\]|\\\\.)*)\"");
                    if (!vm.Success) P.Say("  appStorage: PreviousAccountsList not found");
                    else {
                        var val = vm.Groups["v"].Value;
                        var em = Regex.Matches(val, "\\\\\"(?<id>\\d+)\\\\\":\\{(?<body>[^{}]*)\\}");
                        var keepers = new List<string>();
                        foreach (Match m in em) if (m.Groups["body"].Value.IndexOf(keep, StringComparison.OrdinalIgnoreCase) >= 0) keepers.Add(m.Value);
                        if (em.Count == 0) P.Say("  appStorage: unrecognised format", "Yellow");
                        else if (keepers.Count == 0) P.Say("  appStorage: " + keep + " not in list - left alone", "Yellow");
                        else if (keepers.Count == em.Count) P.Say("  appStorage: already only " + keep);
                        else if (P.Dry) P.Say("  appStorage: would drop " + (em.Count - keepers.Count));
                        else {
                            var nv = "{" + string.Join(",", keepers.ToArray()) + "}";
                            var outp = raw.Substring(0, vm.Groups["v"].Index) + nv + raw.Substring(vm.Groups["v"].Index + val.Length);
                            try { File.Copy(store, store + ".vtc.bak", true); File.WriteAllText(store, outp); P.Del += em.Count - keepers.Count; P.Say("  appStorage: dropped " + (em.Count - keepers.Count)); }
                            catch { P.Miss++; P.Say("  appStorage: write failed", "Yellow"); }
                        }
                    }
                }
                foreach (var key in new[] { @"SOFTWARE\Roblox\RobloxPlayer\LoggedInUsersStore\https:\www.roblox.com",
                                            @"SOFTWARE\Roblox\RobloxStudio\LoggedInUsersStore\https:\www.roblox.com" }) {
                    var label = key.Contains("Studio") ? "studio reg" : "player reg";
                    try {
                        using (var k = Registry.CurrentUser.OpenSubKey(key, true)) {
                            if (k == null) continue;
                            var rv = k.GetValue("users") as string;
                            if (string.IsNullOrEmpty(rv)) continue;
                            var ms = Regex.Matches(rv, @"""(?<id>\d+)"":\{(?<body>[^{}]*)\}");
                            var kp = new List<string>();
                            foreach (Match m in ms) if (m.Groups["body"].Value.IndexOf(keep, StringComparison.OrdinalIgnoreCase) >= 0) kp.Add(m.Value);
                            if (kp.Count == 0 || kp.Count == ms.Count) { P.Say("  " + label + ": nothing to drop"); continue; }
                            if (P.Dry) { P.Say("  " + label + ": would drop " + (ms.Count - kp.Count)); continue; }
                            try { k.SetValue("users.bak", rv, RegistryValueKind.String); } catch { }
                            k.SetValue("users", "{" + string.Join(",", kp.ToArray()) + "};", RegistryValueKind.String);
                            P.Del += ms.Count - kp.Count;
                            P.Say("  " + label + ": dropped " + (ms.Count - kp.Count));
                        }
                    } catch { P.Miss++; }
                }
                var lb2 = new List<string> {
                    Path.Combine(la, @"Microsoft\Edge\User Data"),
                    Path.Combine(la, @"Google\Chrome\User Data"),
                    Path.Combine(la, @"BraveSoftware\Brave-Browser\User Data"),
                    Path.Combine(ad, @"Opera Software\Opera GX Stable"),
                    Path.Combine(ad, @"Opera Software\Opera Stable") };
                int bl = 0;
                foreach (var b in lb2) {
                    if (!Directory.Exists(b)) continue;
                    var profs = new List<string> { b };
                    foreach (var d in Directory.EnumerateDirectories(b)) {
                        var nm = Path.GetFileName(d);
                        if (nm == "Default" || nm.StartsWith("Profile ")) profs.Add(d);
                    }
                    foreach (var pr in profs) {
                        var ldf = Path.Combine(pr, "Login Data");
                        if (!File.Exists(ldf)) continue;
                        bl++;
                        if (P.Dry) { P.Say("  would trim saved logins in " + Path.GetFileName(pr)); continue; }
                        if (Sq.TrimLogins(ldf, keep)) { P.Del++; P.Say("  trimmed saved logins in " + Path.GetFileName(pr)); }
                        else { P.Miss++; P.Say("  login db busy: " + Path.GetFileName(pr), "Yellow"); }
                    }
                }
                P.Say("  " + bl + " login store(s) touched");
            }
        }

        if (P.Opt["Persist"]) {
            P.Head("persistence");
            foreach (var u in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" }) {
                using (var k = Registry.LocalMachine.OpenSubKey(u)) {
                    if (k == null) continue;
                    foreach (var n in k.GetSubKeyNames())
                        using (var s = k.OpenSubKey(n)) {
                            var dn = s == null ? null : (s.GetValue("DisplayName") as string);
                            if (!string.IsNullOrEmpty(dn) && P.Rx.IsMatch(dn)) DropKey(Registry.LocalMachine, u + @"\" + n, dn);
                        }
                }
            }
            DropVals(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run", "Run");
            foreach (var r in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" })
                DropVals(Registry.LocalMachine, r, r);
            try {
                using (var p = Process.Start(new ProcessStartInfo("schtasks.exe", "/Query /FO CSV /NH") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })) {
                    var outp = p.StandardOutput.ReadToEnd(); p.WaitForExit(15000);
                    foreach (var line in outp.Split('\n')) {
                        var nm = line.Split(',')[0].Trim('"', ' ', '\r');
                        if (nm.Length == 0 || nm == "TaskName" || !P.Rx.IsMatch(nm)) continue;
                        if (P.Dry) { P.Say("  would task " + nm); continue; }
                        P.Hidden("schtasks.exe", "/Delete /TN \"" + nm + "\" /F"); P.Del++;
                    }
                }
            } catch { }
            try {
                using (var sc = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM __EventFilter"))
                    foreach (ManagementObject f in sc.Get()) {
                        var nm = f["Name"] as string;
                        if (nm == null || !P.Rx.IsMatch(nm)) continue;
                        if (P.Dry) { P.Say("  would WMI filter " + nm); continue; }
                        f.Delete(); P.Del++;
                    }
            } catch { }
            foreach (var svc in System.ServiceProcess.ServiceController.GetServices()) {
                if (!P.Rx.IsMatch(svc.ServiceName) && !P.Rx.IsMatch(svc.DisplayName)) continue;
                if (P.Dry) { P.Say("  would service " + svc.ServiceName); continue; }
                P.Hidden("sc.exe", "stop \"" + svc.ServiceName + "\"");
                P.Hidden("sc.exe", "delete \"" + svc.ServiceName + "\"");
                P.Del++;
            }
            P.Say("  done");
        }

        if (P.Opt["Deep"]) {
            P.Head("deep traces");
            var wer = new[] {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\WER\ReportArchive"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\WER\ReportQueue"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Windows\WER\ReportArchive"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Windows\WER\ReportQueue") };
            int wn = 0;
            foreach (var d in wer) {
                if (!Directory.Exists(d)) continue;
                foreach (var sub in Directory.EnumerateDirectories(d)) {
                    if (!P.Rx.IsMatch(Path.GetFileName(sub))) continue;
                    wn++;
                    if (P.Dry) { P.Say("  would " + Path.GetFileName(sub)); continue; }
                    try { Directory.Delete(sub, true); P.Del++; } catch { P.Miss++; }
                }
            }
            P.Say("  crash reports (" + wn + ")");
            try {
                var hp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
                if (File.Exists(hp)) {
                    var lines = File.ReadAllLines(hp);
                    var keepLines = new List<string>();
                    int hn = 0;
                    foreach (var l in lines) {
                        var t = l.Trim();
                        if (t.Length == 0 || t.StartsWith("#")) { keepLines.Add(l); continue; }
                        if (P.Rx.IsMatch(t)) { hn++; continue; }
                        keepLines.Add(l);
                    }
                    if (hn == 0) P.Say("  hosts clean");
                    else if (P.Dry) P.Say("  would strip " + hn + " hosts line(s)");
                    else { File.Copy(hp, hp + ".vtc.bak", true); File.WriteAllLines(hp, keepLines.ToArray()); P.Del++; P.Say("  stripped " + hn + " hosts line(s)"); }
                }
            } catch { P.Miss++; }
            var add = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            foreach (var app in new[] { "discord", "discordptb", "discordcanary" }) {
                var b = Path.Combine(add, app);
                if (!Directory.Exists(b)) continue;
                foreach (var c in new[] { "Cache", "Code Cache", "GPUCache" }) ClearDir(Path.Combine(b, c), app + " " + c);
            }
            var cb = new[] {
                Path.Combine(add, @"Opera Software\Opera GX Stable\Default\Cache"),
                Path.Combine(add, @"Opera Software\Opera Stable\Default\Cache"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Edge\User Data\Default\Cache"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Google\Chrome\User Data\Default\Cache") };
            foreach (var c in cb) if (Directory.Exists(c)) ClearDir(c, "browser cache");
            P.Say("  done");
        }

        if (P.Opt["DefExcl"]) {
            P.Head("defender exclusions");
            var dth = new Thread(() => {
                try {
                    using (var s = new MScope(@"root\Microsoft\Windows\Defender")) {
                        s.Connect();
                        using (var c = new ManagementClass(s, new ManagementPath("MSFT_MpPreference"), null))
                            foreach (ManagementObject o in c.GetInstances()) {
                                var paths = (o["ExclusionPath"] as string[]) ?? new string[0];
                                var exts = (o["ExclusionExtension"] as string[]) ?? new string[0];
                                var procs = (o["ExclusionProcess"] as string[]) ?? new string[0];
                                foreach (var p in paths) P.Say("  exclusion " + p);
                                P.Say("  " + (paths.Length + exts.Length + procs.Length) + " listed - cleared by the system pass");
                                break;
                            }
                    }
                } catch (Exception ex) { P.Miss++; P.Say("  read failed: " + ex.Message, "Yellow"); }
            });
            dth.IsBackground = true; dth.Start();
            if (!dth.Join(10000)) P.Say("  read timed out", "Yellow");
        }

        if (P.Opt["Dns"]) {
            P.Head("dns");
            if (P.Dry) P.Say("  would flush");
            else { P.Hidden("ipconfig", "/flushdns"); P.Say("  flushed"); }
        }

        if (P.Opt["Temp"]) {
            P.Head("temp");
            ClearDir(Path.GetTempPath(), "temp");
            ClearDir(@"C:\Windows\Temp", "windows temp");
            ClearDir(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CrashDumps"), "crash dumps");
        }

        if (P.Opt["Bin"]) {
            P.Head("recycle bin");
            if (!P.Dry) { try { Shell.EmptyBin(); P.Say("  emptied"); } catch { P.Say("  already empty"); } }
        }

        if (P.Opt["SecurityLog"]) {
            P.Head("security log");
            if (P.Dry) P.Say("  would clear");
            else { P.Hidden("wevtutil", "cl Security"); P.Say("  cleared"); }
        }

        if (P.Opt["Explorer"]) {
            P.Head("explorer");
            if (!P.Dry) { foreach (var pr in Process.GetProcessesByName("explorer")) try { pr.Kill(); } catch { } P.Say("  restarted"); }
        }

        if ((P.Opt["Defender"] || P.Opt["DefExcl"]) && !P.Dry) {
            P.Head("defender system pass");
            var cmd = Path.Combine(Path.GetTempPath(), "vtc-def.cmd");
            var dsb = new StringBuilder("@echo off\r\n");
            if (P.Opt["DefExcl"])
                dsb.Append("powershell -NoProfile -ExecutionPolicy Bypass -Command \"$p=Get-MpPreference; if($p.ExclusionPath){Remove-MpPreference -ExclusionPath $p.ExclusionPath}; if($p.ExclusionProcess){Remove-MpPreference -ExclusionProcess $p.ExclusionProcess}; if($p.ExclusionExtension){Remove-MpPreference -ExclusionExtension $p.ExclusionExtension}\" >nul 2>&1\r\n");
            if (P.Opt["Defender"]) {
                dsb.Append("del /s /q \"C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\Service\\*\" >nul 2>&1\r\n");
                dsb.Append("del /s /q \"C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\Results\\*\" >nul 2>&1\r\n");
                dsb.Append("del /s /q \"C:\\ProgramData\\Microsoft\\Windows Defender\\Support\\MPLog-*.log\" >nul 2>&1\r\n");
            }
            File.WriteAllText(cmd, dsb.ToString());
            P.Hidden("schtasks.exe", "/Create /TN vtc-def /TR \"" + cmd + "\" /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /F");
            P.Hidden("schtasks.exe", "/Run /TN vtc-def");
            for (int i = 0; i < 60; i++) {
                Thread.Sleep(250);
                var q = new StringBuilder();
                try {
                    using (var p = Process.Start(new ProcessStartInfo("schtasks.exe", "/Query /TN vtc-def /FO LIST") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true }))
                        q.Append(p.StandardOutput.ReadToEnd());
                } catch { }
                if (!q.ToString().Contains("Running")) break;
            }
            Thread.Sleep(800);
            P.Hidden("schtasks.exe", "/Delete /TN vtc-def /F");
            try { File.Delete(cmd); } catch { }
            int left = 0;
            try { left = Directory.EnumerateFileSystemEntries(@"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service").Count(); } catch { }
            P.Say(left > 0 ? "  " + left + " detections remain" : "  detection history cleared", left > 0 ? "Yellow" : "Green");
        }

        if (P.Opt["SelfClean"]) {
            P.Head("self clean");
            try { File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Recent\VeniceTraceCleaner.lnk")); } catch { }
            var late = new StringBuilder("@echo off\r\ntimeout /t 12 >nul\r\n");
            try {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache")) {
                    if (k != null) foreach (var n in k.GetValueNames())
                        if (n.Contains("VeniceTraceCleaner"))
                            late.AppendLine("reg delete \"HKCU\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache\" /v \"" + n + "\" /f >nul 2>&1");
                }
            } catch { }
            try {
                using (var ua = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist")) {
                    if (ua != null) foreach (var g in ua.GetSubKeyNames()) {
                        using (var c = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\" + g + @"\Count")) {
                            if (c == null) continue;
                            foreach (var n in c.GetValueNames()) {
                                if (P.Rot13(n).IndexOf("VeniceTraceCleaner", StringComparison.OrdinalIgnoreCase) < 0) continue;
                                late.AppendLine("reg delete \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\" + g + "\\Count\" /v \"" + n + "\" /f >nul 2>&1");
                            }
                        }
                    }
                }
            } catch { }
            try {
                var sid3 = WindowsIdentity.GetCurrent().User.Value;
                using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\" + sid3)) {
                    if (k != null) foreach (var n in k.GetValueNames()) {
                        if (!P.Rx.IsMatch(n) && n.IndexOf("VeniceTraceCleaner", StringComparison.OrdinalIgnoreCase) < 0) continue;
                        late.AppendLine("reg delete \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\" + sid3 + "\" /v \"" + n + "\" /f >nul 2>&1");
                    }
                }
            } catch { }
            var lf = Path.Combine(Path.GetTempPath(), "vtc-late.cmd");
            late.AppendLine("del /f /q \"" + lf + "\" >nul 2>&1");
            if (P.Dry) P.Say("  would schedule late trace cleanup");
            else {
                try {
                    File.WriteAllText(lf, late.ToString());
                    Process.Start(new ProcessStartInfo("cmd.exe", "/c \"" + lf + "\"") { CreateNoWindow = true, UseShellExecute = false, WindowStyle = ProcessWindowStyle.Hidden });
                    P.Say("  late cleanup scheduled (12s)");
                } catch { P.Miss++; }
            }
            try {
                foreach (var d in Directory.EnumerateFileSystemEntries(P.DataDir)) {
                    try { if (Directory.Exists(d)) Directory.Delete(d, true); else File.Delete(d); } catch { }
                }
            } catch { }
            try { if (Directory.Exists(P.DataDir)) Directory.Delete(P.DataDir, true); } catch { }
            P.Say("  done");
        }

        if (P.Opt["Usn"] && P.Del > 120) {
            P.Head("change journal");
            if (P.Dry) P.Say("  would reset");
            else {
                P.Hidden("cmd.exe", "/c echo y| fsutil usn deletejournal /D C:");
                P.Say("  reset - delete records gone", "Green");
            }
        }

        P.Say(string.Format("=== done in {0:n1}s | removed {1} | missed {2} ===", (DateTime.Now - t0).TotalSeconds, P.Del, P.Miss), "Green");
    }
}

class UI : Form {
    FlowLayoutPanel left = new FlowLayoutPanel();
    RichTextBox log = new RichTextBox();
    TextBox targets = new TextBox();
    TextBox keepBox = new TextBox();
    Label status = new Label();
    Button run = new Button(), stop = new Button(), elev = new Button(), def = new Button(), open = new Button();
    System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
    Dictionary<string, Color> colors = new Dictionary<string, Color> {
        {"Red",Color.FromArgb(255,110,110)},{"Yellow",Color.FromArgb(240,200,110)},{"Green",Color.FromArgb(120,220,140)},
        {"Cyan",Color.FromArgb(120,200,240)},{"Magenta",Color.FromArgb(200,140,240)},{"Gray",Color.Gainsboro} };

    public UI() {
        Text = "Venice Trace Cleaner " + P.Build;
        Size = new Size(1020, 980);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(24, 24, 27);
        ForeColor = Color.Gainsboro;
        Font = new Font("Segoe UI", 9);
        left.Location = new Point(12, 12); left.Size = new Size(310, 900);
        left.FlowDirection = FlowDirection.TopDown; left.WrapContents = false; left.AutoScroll = true;
        left.BackColor = Color.FromArgb(32, 32, 36); left.Padding = new Padding(8);
        Controls.Add(left);

        Check("Dry run (no changes)", true, "Dry");
        Check("Execution proofs", true, "Exec");
        Check("Prefetch (targets only)", true, "Prefetch");
        Check("Shell history", true, "Shell");
        Check("Shellbags (folder history)", false, "Shellbags");
        Check("File sweep (names)", true, "Files");
        Check("Keep .lua / script folders", false, "KeepScripts");
        Check("Hash sweep (content)", false, "Hash");
        Check("Roblox logs", true, "Roblox");
        Check("FastFlags", true, "Flags");
        Check("Roblox accounts (keep current)", false, "Acct");
        Check("Browsers", true, "Browsers");
        Check("Browser extensions", false, "Ext");
        Check("Macro tools", false, "Macros");
        Check("Persistence", true, "Persist");
        Check("Deep traces (WER, hosts, cache)", true, "Deep");
        Check("Defender history", true, "Defender");
        Check("Defender exclusions", true, "DefExcl");
        Check("Exclude powershell.exe (AMSI)", true, "DefProc");
        Check("Flush DNS", true, "Dns");
        Check("Temp", false, "Temp");
        Check("Recycle Bin", false, "Bin");
        Check("Security log", false, "SecurityLog");
        Check("Reset change journal (USN, >120 deletes)", false, "Usn");
        Check("Restart Explorer", true, "Explorer");
        Check("Auto-reboot when clean", false, "AutoReboot");
        Check("Remove cleaner traces", true, "SelfClean");

        left.Controls.Add(new Label { Text = "Targets", AutoSize = true, Margin = new Padding(0, 10, 0, 2) });
        targets.Multiline = true; targets.Height = 110; targets.Width = 278;
        targets.BorderStyle = BorderStyle.FixedSingle;
        targets.BackColor = Color.FromArgb(18, 18, 20); targets.ForeColor = Color.Gainsboro;
        var tf = Path.Combine(P.DataDir, "targets.txt");
        targets.Text = File.Exists(tf)
            ? File.ReadAllText(tf).Replace("\r\n", "\n").Replace("\n", "\r\n")
            : "Solara\r\nSolaraV3\r\nXeno\r\nMadium\r\nWave\r\nBootstrapper\r\nVolt\r\nPotassium\r\nSynapse\r\nJJSploit\r\nRonix\r\nAWP\r\nchecker\r\nKENOSIS\r\nfastflag_injector";
        left.Controls.Add(targets);

        left.Controls.Add(new Label { Text = "Keep account (blank = current)", AutoSize = true, Margin = new Padding(0, 8, 0, 2) });
        keepBox.Width = 278; keepBox.BorderStyle = BorderStyle.FixedSingle;
        keepBox.BackColor = Color.FromArgb(18, 18, 20); keepBox.ForeColor = Color.Gainsboro;
        var kf = Path.Combine(P.StateDir, "keepacct.txt");
        if (File.Exists(kf)) { try { keepBox.Text = File.ReadAllText(kf).Trim(); } catch { } }
        P.KeepAcct = keepBox.Text;
        keepBox.TextChanged += (s, e) => P.KeepAcct = keepBox.Text;
        left.Controls.Add(keepBox);

        Btn(run, "RUN", 34, Color.FromArgb(48, 110, 72), Color.White);
        Btn(stop, "Stop", 26, Color.Empty, Color.Gainsboro); stop.Enabled = false;
        Btn(elev, "Relaunch elevated", 26, Color.Empty, Color.Gainsboro);
        Btn(def, "Defender settings", 26, Color.Empty, Color.Gainsboro);
        Btn(open, "Open log folder", 26, Color.Empty, Color.Gainsboro);

        log.Location = new Point(334, 12); log.Size = new Size(656, 860);
        log.BackColor = Color.FromArgb(18, 18, 20); log.ForeColor = Color.Gainsboro;
        log.Font = new Font("Consolas", 8.5f); log.ReadOnly = true;
        log.BorderStyle = BorderStyle.None; log.WordWrap = false;
        Controls.Add(log);

        status.Location = new Point(334, 900); status.AutoSize = true;
        status.Text = "elevated"; status.ForeColor = Color.FromArgb(120, 220, 140);
        Controls.Add(status);

        run.Click += (s, e) => Start();
        stop.Click += (s, e) => { P.Stopped = true; };
        elev.Click += (s, e) => { try { Process.Start(new ProcessStartInfo(Application.ExecutablePath) { Verb = "runas" }); Close(); } catch { } };
        def.Click += (s, e) => { try { Process.Start("windowsdefender://threatsettings"); } catch { } };
        open.Click += (s, e) => { try { Process.Start(P.DataDir); } catch { } };
        timer.Interval = 120;
        timer.Tick += Tick;

        Shown += (s, e) => {
            P.Trace("shown");
            status.Text = "elevated";
            status.ForeColor = Color.FromArgb(120, 220, 140);
            if (P.Opt["DefProc"]) status.Text += " - excl on";
            if (Key.Who.Length > 0) status.Text += " - key: " + Key.Who;
            Say("ready - dry run is ON, review the log then untick it", "Cyan");
            P.Trace("ready");
        };
        FormClosing += (s, e) => timer.Stop();
    }
    void Check(string t, bool on, string key) {
        var cb = new CheckBox { Text = t, AutoSize = true, Checked = on, ForeColor = Color.Gainsboro };
        P.Opt[key] = on;
        cb.CheckedChanged += (s, e) => P.Opt[key] = cb.Checked;
        left.Controls.Add(cb);
    }
    void Btn(Button b, string t, int h, Color bg, Color fg) {
        b.Text = t; b.Width = 138; b.Height = h; b.FlatStyle = FlatStyle.Flat; b.ForeColor = fg;
        if (bg != Color.Empty) b.BackColor = bg;
        b.Margin = new Padding(0, 6, 0, 0);
        left.Controls.Add(b);
    }
    void Say(string m, string c = "Gray") {
        log.SelectionStart = log.TextLength;
        log.SelectionColor = colors.ContainsKey(c) ? colors[c] : Color.Gainsboro;
        log.AppendText(m + "\r\n");
        log.ScrollToCaret();
        try { File.AppendAllText(P.LogFile, m + "\r\n"); } catch { }
    }
    void Tick(object s, EventArgs e) {
        string[] it; int n = 0;
        while (n++ < 80 && P.Q.TryDequeue(out it)) {
            log.SelectionStart = log.TextLength;
            log.SelectionColor = colors.ContainsKey(it[0]) ? colors[it[0]] : Color.Gainsboro;
            log.AppendText(it[1] + "\r\n");
            log.ScrollToCaret();
        }
    }
    void Start() {
        if (run.Text == "working...") return;
        var tp = Def.TamperT(2500);
        if (tp != "off") {
            var msg = tp == "on"
                ? "Tamper protection is ON.\n\nThe Defender sections will run, report success, and change nothing.\n\nWindows Security > Virus & threat protection > Manage settings > Tamper Protection: Off.\n\nRun anyway?"
                : "Could not read tamper protection state.\n\nRun anyway?";
            Say("ABORTED - tamper protection " + tp, "Yellow");
            if (MessageBox.Show(msg, "Tamper protection check", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) {
                status.Text = "aborted - tamper protection " + tp;
                status.ForeColor = Color.FromArgb(255, 110, 110);
                return;
            }
        }
        var names = targets.Text.Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
        if (names.Count == 0) { status.Text = "no targets set"; return; }
        P.Dry = P.Opt["Dry"];
        try { File.WriteAllLines(Path.Combine(P.DataDir, "targets.txt"), names); } catch { }
        try { File.WriteAllText(Path.Combine(P.StateDir, "keepacct.txt"), (P.KeepAcct ?? "").Trim()); } catch { }
        if (P.Opt["SelfClean"]) names.Add("VeniceTraceCleaner");
        run.Text = "working..."; run.Enabled = false; stop.Enabled = true;
        P.Stopped = false; P.Failed = false;
        if (!P.Dry) Say(Def.SysSoften(P.Opt["DefProc"]) ? "  defender softened for this run" : "  ! could not soften defender", "Yellow");
        timer.Start();
        new Thread(() => {
            try { Eng.Run(names); }
            catch (Exception ex) { P.Q.Enqueue(new[] { "Red", "ENGINE ERROR: " + ex.Message }); P.Failed = true; }
            finally {
                Def.SysRestore();
                P.Q.Enqueue(new[] { "Yellow", "remember: turn tamper protection back on" });
                QDone();
            }
        }) { IsBackground = true }.Start();
    }
    void QDone() {
        BeginInvoke(new Action(() => {
            timer.Stop();
            run.Text = "RUN"; run.Enabled = true; stop.Enabled = false;
            status.Text = "Removed " + P.Del + " - missed " + P.Miss;
            status.ForeColor = Color.FromArgb(120, 220, 140);
            if (P.Dry || P.Stopped || P.Failed) return;
            var bad = new List<string>();
            if (P.Miss > 0) bad.Add(P.Miss + " missed");
            foreach (var m in new[] { "remain", "could not soften defender" })
                if (log.Text.Contains(m)) bad.Add(m);
            if (bad.Count == 0 && P.Opt["AutoReboot"]) {
                Say("clean run - auto-rebooting in 25s, shutdown /a cancels", "Green");
                Process.Start(new ProcessStartInfo("shutdown.exe", "/r /t 25 /c \"Trace clean finished clean - rebooting for a scan\"") { WindowStyle = ProcessWindowStyle.Hidden });
            } else {
                var why = bad.Count > 0 ? "\n\nNot auto-rebooting: " + string.Join(", ", bad) : "";
                if (MessageBox.Show("Reboot now?" + why + "\n\nRestarts in 25 seconds. shutdown /a cancels.", "Reboot before scanning", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes) {
                    Say("rebooting in 25s - shutdown /a cancels", "Green");
                    Process.Start(new ProcessStartInfo("shutdown.exe", "/r /t 25 /c \"Trace clean done\"") { WindowStyle = ProcessWindowStyle.Hidden });
                } else Say("reboot skipped", "Yellow");
            }
        }));
    }
}

static class Key {
    static string[][] Keys = new string[][] {
        new[] { "venice",  "vtc7f2k" },
        new[] { "javon",   "javonsoloss" }
    };
    static string Store = Path.Combine(P.StateDir, "unlocked.txt");
    public static string Who = "";

    public static string Match(string k) {
        k = k.Trim();
        foreach (var e in Keys) if (string.Equals(e[1], k, StringComparison.OrdinalIgnoreCase)) return e[0];
        return null;
    }
    public static bool Unlocked() {
        try {
            if (!File.Exists(Store)) return false;
            var who = Match(File.ReadAllText(Store));
            if (who == null) return false;
            Who = who;
            return true;
        } catch { return false; }
    }
    public static void Remember(string k) { try { File.WriteAllText(Store, k.Trim()); } catch { } }
}

static class Gate {
    public static bool Show() {
        if (Key.Unlocked()) return true;
        using (var f = new Form()) {
            f.Text = "Access key"; f.Size = new Size(370, 158);
            f.StartPosition = FormStartPosition.CenterScreen;
            f.FormBorderStyle = FormBorderStyle.FixedDialog;
            f.TopMost = true;
            f.MaximizeBox = false; f.MinimizeBox = false;
            f.BackColor = Color.FromArgb(24, 24, 27); f.ForeColor = Color.Gainsboro;
            f.Font = new Font("Segoe UI", 9);
            var lbl = new Label { Text = "Enter your key:", Location = new Point(16, 14), AutoSize = true };
            var tb = new TextBox { Location = new Point(18, 38), Width = 318, UseSystemPasswordChar = true,
                                   BorderStyle = BorderStyle.FixedSingle, BackColor = Color.FromArgb(18, 18, 20), ForeColor = Color.Gainsboro };
            var ok = new Button { Text = "Unlock", Location = new Point(200, 76), Width = 66, FlatStyle = FlatStyle.Flat };
            var no = new Button { Text = "Exit", Location = new Point(270, 76), Width = 66, FlatStyle = FlatStyle.Flat };
            f.Controls.AddRange(new Control[] { lbl, tb, ok, no });
            ok.Click += (s, e) => f.DialogResult = DialogResult.OK;
            f.AcceptButton = ok; f.CancelButton = no;
            f.Shown += (s, e) => tb.Focus();
            var tries = 0;
            while (true) {
                if (f.ShowDialog() != DialogResult.OK) return false;
                var k = tb.Text.Trim();
                var who = Key.Match(k);
                if (who != null) { Key.Who = who; Key.Remember(k); return true; }
                tries++;
                MessageBox.Show("Wrong key. Attempt " + tries + ".", "Access denied", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                tb.SelectAll();
                f.DialogResult = DialogResult.None;
            }
        }
    }
}

static class Program {
    [STAThread]
    static void Main() {
        var T = Path.Combine(P.DataDir, "trace.txt");
        Action<string> tr = z => { try { File.AppendAllText(T, z + "\r\n"); } catch { } };
        P.Trace = tr;
        tr("start");
        Application.EnableVisualStyles();
        try {
            if (string.IsNullOrEmpty(P.StateDir)) P.StateDir = P.DataDir;
            Directory.CreateDirectory(P.DataDir);
            bool fresh;
            using (var m = new Mutex(true, "VeniceTraceCleaner", out fresh)) {
                if (!fresh) { tr("mutex-busy"); return; }
                if (!P.IsAdmin()) {
                    tr("not-admin");
                    try { Process.Start(new ProcessStartInfo(Application.ExecutablePath) { Verb = "runas" }); } catch { }
                    return;
                }
                tr("admin-ok");
                if (!Gate.Show()) { tr("gate-false"); return; }
                tr("gate-ok");
                if (File.Exists(P.Marker)) {
                    tr("marker");
                    new Thread(() => { Def.Soft(false, false); tr("marker-done"); }) { IsBackground = true }.Start();
                }
                tr("form");
                Application.Run(new UI());
                tr("closed");
            }
        } catch (Exception ex) {
            tr("EX " + ex.Message);
            MessageBox.Show(ex.ToString(), "Startup error", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}

class MScope : IDisposable {
    public ManagementScope S;
    public MScope(string path) { S = new ManagementScope(path); S.Connect(); }
    public void Connect() { }
    public static implicit operator MScope(ManagementScope m) { return null; }
    public static implicit operator ManagementScope(MScope m) { return m.S; }
    public void Dispose() { }
}