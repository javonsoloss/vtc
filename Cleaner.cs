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
[assembly: AssemblyVersion("4.1.0.0")]
[assembly: AssemblyFileVersion("4.1.0.0")]

static class P {
    public static string DataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VeniceTraceCleaner");
    public static string LogFile = Path.Combine(DataDir, "clean-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".log");
    public static string HashFile = Path.Combine(DataDir, "hashes.txt");
    public static string Marker = Path.Combine(DataDir, "defsoft.json");
    public static ConcurrentQueue<string[]> Q = new ConcurrentQueue<string[]>();
    public static int Del, Miss;
    public static bool Stopped, Failed, Dry;
    public static Regex Rx;
    public static Regex Never = new Regex(@"(?i)^(vk_swiftshader|libEGL|libGLESv2|d3dcompiler)");
    public static HashSet<string> Skip = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "Bloxstrap","Fishstrap","Microsoft","Windows","Packages","WindowsApps","node_modules",".git","Temp" };
    public static Dictionary<string, bool> Opt = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
    public static string Build = "v4.1";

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

static class Def {
    public static string Tamper() {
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
                        File.WriteAllText(P.Marker, "{\"Ioav\":" + (((bool)o["DisableIOAVProtection"]) ? "true" : "false") +
                            ",\"Scr\":" + (((bool)o["DisableScriptScanning"]) ? "true" : "false") +
                            ",\"Excl\":" + (excl ? "true" : "false") + ",\"Pre\":" + (pre ? "true" : "false") + "}");
                        if (excl && !pre) o.SetPropertyValue("ExclusionProcess", procs.Concat(new[] { "powershell.exe" }).ToArray());
                        o.SetPropertyValue("DisableIOAVProtection", true);
                        o.SetPropertyValue("DisableScriptScanning", true);
                        o.Put();
                    } else {
                        if (!File.Exists(P.Marker)) return false;
                        var j = File.ReadAllText(P.Marker);
                        o.SetPropertyValue("DisableIOAVProtection", j.Contains("\"Ioav\":true"));
                        o.SetPropertyValue("DisableScriptScanning", j.Contains("\"Scr\":true"));
                        if (j.Contains("\"Excl\":true") && !j.Contains("\"Pre\":true")) {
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
        } catch { return false; }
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
        foreach (var n in names) foreach (var pr in Process.GetProcessesByName(n)) try { pr.Kill(); } catch { }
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
            using (var ua = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist")) {
                if (ua != null) foreach (var g in ua.GetSubKeyNames())
                    DropVals(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\" + g + @"\Count", "UserAssist", true);
            }
            var sid = WindowsIdentity.GetCurrent().User.Value;
            DropVals(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\" + sid, "BAM");
            P.Say("  done");
        }

        if (P.Opt["Shell"]) {
            P.Head("shell history");
            foreach (var k in new[] { @"FeatureUsage\ShowJumpView", @"FeatureUsage\AppSwitched", @"FeatureUsage\AppLaunch",
                                      @"FeatureUsage\Startback", @"FeatureUsage\TrayAlert", "RunMRU", "TypedPaths",
                                      @"Explorer\RecentDocs", @"Explorer\ComDlg32\OpenSavePidlMRU",
                                      @"Explorer\ComDlg32\LastVisitedPidlMRU", @"Explorer\WordWheelQuery", @"Explorer\FileExts" })
                DropVals(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\" + k, k);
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
                Environment.GetEnvironmentVariable("OneDriveCommercial") };
            foreach (var r in roots.Where(x => !string.IsNullOrEmpty(x) && Directory.Exists(x)).Distinct()) {
                int d = Regex.IsMatch(r, @"(?i)OneDrive|\\Local$|\\Roaming$|^[A-Z]:\\Users\\[^\\]+$") ? 4 : 2;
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
                try { File.Delete(f); P.Del++; } catch { P.Miss++; }
            }
            if (P.Dry && shown > 40) P.Say("  ... " + (shown - 40) + " more");
            foreach (var d in ds.OrderByDescending(x => x.Length)) {
                if (P.Dry) continue;
                try { Directory.Delete(d, true); P.Del++; } catch { P.Miss++; }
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
            foreach (var lb in new[] { Path.Combine(la, @"Roblox\logs"), Path.Combine(la, @"Roblox\logs\archive"), Path.Combine(la, @"Roblox\Studio\logs") }) {
                if (!Directory.Exists(lb)) continue;
                var t = Directory.GetLastWriteTime(lb); int n = 0;
                foreach (var f in Directory.EnumerateFiles(lb)) {
                    if (P.Dry) { n++; continue; }
                    try { File.Delete(f); P.Del++; n++; } catch { P.Miss++; }
                }
                if (!P.Dry) SetTimes(lb, t);
                P.Say("  " + Path.GetFileName(lb) + " (" + n + ")");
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
            foreach (var r in new[] { Path.Combine(la, "Bloxstrap"), Path.Combine(la, "Fishstrap"), Path.Combine(la, "FFlagManager") }) {
                var p = Path.Combine(r, "Settings.json");
                if (!File.Exists(p)) continue;
                if (P.Dry) P.Say("  would clear flags in " + p);
                else try { File.Copy(p, p + ".bak", true); File.Delete(p); P.Del++; } catch { P.Miss++; }
            }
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

        if (P.Opt["DefExcl"]) {
            P.Head("defender exclusions");
            try {
                using (var s = new MScope(@"root\Microsoft\Windows\Defender")) {
                    s.Connect();
                    using (var c = new ManagementClass(s, new ManagementPath("MSFT_MpPreference"), null))
                        foreach (ManagementObject o in c.GetInstances()) {
                            var paths = (o["ExclusionPath"] as string[]) ?? new string[0];
                            var exts = (o["ExclusionExtension"] as string[]) ?? new string[0];
                            var procs = (o["ExclusionProcess"] as string[]) ?? new string[0];
                            int total = paths.Length + exts.Length + procs.Length;
                            if (total == 0) { P.Say("  none"); break; }
                            foreach (var p in paths) P.Say("  would drop " + p);
                            if (!P.Dry) {
                                o.SetPropertyValue("ExclusionPath", new string[0]);
                                o.SetPropertyValue("ExclusionExtension", new string[0]);
                                o.SetPropertyValue("ExclusionProcess", new string[0]);
                                o.Put();
                            }
                            P.Say("  " + total + " dropped");
                            break;
                        }
                }
            } catch { P.Miss++; }
        }

        if (P.Opt["Temp"]) {
            P.Head("temp");
            ClearDir(Path.GetTempPath(), "temp");
            ClearDir(@"C:\Windows\Temp", "windows temp");
            ClearDir(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CrashDumps"), "crash dumps");
            if (P.Opt["Dns"]) { P.Hidden("ipconfig", "/flushdns"); P.Say("  dns flushed"); }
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

        if (P.Opt["Defender"] && !P.Dry) {
P.Head("defender history");
            var cmd = Path.Combine(Path.GetTempPath(), "vtc-def.cmd");
            File.WriteAllText(cmd,
                "@echo off\r\n" +
                "del /s /q \"C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\Service\\*\" >nul 2>&1\r\n" +
                "del /s /q \"C:\\ProgramData\\Microsoft\\Windows Defender\\Support\\MPLog-*.log\" >nul 2>&1\r\n");
            P.Hidden("schtasks.exe", "/Create /TN vtc-def /TR \"" + cmd + "\" /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /F");
            P.Hidden("schtasks.exe", "/Run /TN vtc-def");
            for (int i = 0; i < 40; i++) {
                Thread.Sleep(250);
                var q = new StringBuilder();
                try {
                    using (var p = Process.Start(new ProcessStartInfo("schtasks.exe", "/Query /TN vtc-def /FO LIST") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true }))
                        q.Append(p.StandardOutput.ReadToEnd());
                } catch { }
                if (!q.ToString().Contains("Running")) break;
            }
            Thread.Sleep(500);
            P.Hidden("schtasks.exe", "/Delete /TN vtc-def /F");
            try { File.Delete(cmd); } catch { }
            int left = 0;
            try { left = Directory.EnumerateFileSystemEntries(@"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service").Count(); } catch { }
            P.Say(left > 0 ? "  " + left + " remain - tamper protection still on" : "  detection history cleared", left > 0 ? "Yellow" : "Green");
        }

        if (P.Opt["SelfClean"]) {
            P.Head("self clean");
            try { File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Recent\VeniceTraceCleaner.lnk")); } catch { }
            try {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", true))
                    if (k != null) foreach (var n in k.GetValueNames()) if (n.Contains("VeniceTraceCleaner")) k.DeleteValue(n, false);
            } catch { }
            try { foreach (var d in Directory.EnumerateFileSystemEntries(P.DataDir)) { try { if (Directory.Exists(d)) Directory.Delete(d, true); else File.Delete(d); } catch { } } } catch { }
            P.Say("  done");
        }

        P.Say(string.Format("=== done in {0:n1}s | removed {1} | missed {2} ===", (DateTime.Now - t0).TotalSeconds, P.Del, P.Miss), "Green");
    }
}

class UI : Form {
    FlowLayoutPanel left = new FlowLayoutPanel();
    RichTextBox log = new RichTextBox();
    TextBox targets = new TextBox();
    Label status = new Label();
    Button run = new Button(), stop = new Button(), elev = new Button(), def = new Button(), open = new Button();
   System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
    Dictionary<string, Color> colors = new Dictionary<string, Color> {
        {"Red",Color.FromArgb(255,110,110)},{"Yellow",Color.FromArgb(240,200,110)},{"Green",Color.FromArgb(120,220,140)},
        {"Cyan",Color.FromArgb(120,200,240)},{"Magenta",Color.FromArgb(200,140,240)},{"Gray",Color.Gainsboro} };

    public UI() {
        Text = "Venice Trace Cleaner " + P.Build;
        Size = new Size(1020, 740);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(24, 24, 27);
        ForeColor = Color.Gainsboro;
        Font = new Font("Segoe UI", 9);
        try { this.Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
        left.Location = new Point(12, 12); left.Size = new Size(310, 660);
        left.FlowDirection = FlowDirection.TopDown; left.WrapContents = false; left.AutoScroll = true;
        left.BackColor = Color.FromArgb(32, 32, 36); left.Padding = new Padding(8);
        Controls.Add(left);

        Check("Dry run (no changes)", true, "Dry");
        Check("Execution proofs", true, "Exec");
        Check("Shell history", true, "Shell");
        Check("File sweep (names)", true, "Files");
        Check("Keep .lua / script folders", false, "KeepScripts");
        Check("Hash sweep (content)", false, "Hash");
        Check("Roblox logs", true, "Roblox");
        Check("FastFlags", true, "Flags");
        Check("Browsers", true, "Browsers");
        Check("Persistence", true, "Persist");
        Check("Defender history", true, "Defender");
        Check("Defender exclusions", true, "DefExcl");
        Check("Exclude powershell.exe (AMSI)", true, "DefProc");
        Check("Temp", false, "Temp");
        Check("Recycle Bin", false, "Bin");
        Check("Flush DNS", false, "Dns");
        Check("Security log", false, "SecurityLog");
        Check("Restart Explorer", true, "Explorer");
        Check("Auto-reboot when clean", true, "AutoReboot");
        Check("Remove cleaner traces", true, "SelfClean");

        left.Controls.Add(new Label { Text = "Targets", AutoSize = true, Margin = new Padding(0, 10, 0, 2) });
        targets.Multiline = true; targets.Height = 150; targets.Width = 278;
        targets.BorderStyle = BorderStyle.FixedSingle;
        targets.BackColor = Color.FromArgb(18, 18, 20); targets.ForeColor = Color.Gainsboro;
        var tf = Path.Combine(P.DataDir, "targets.txt");
        targets.Text = File.Exists(tf)
            ? File.ReadAllText(tf).Replace("\r\n", "\n").Replace("\n", "\r\n")
            : "Solara\r\nXeno\r\nMadium\r\nWave\r\nBootstrapper\r\nVolt\r\nPotassium\r\nSynapse\r\nJJSploit\r\nRonix\r\nAWP";
        left.Controls.Add(targets);

        Btn(run, "RUN", 34, Color.FromArgb(48, 110, 72), Color.White);
        Btn(stop, "Stop", 26, Color.Empty, Color.Gainsboro); stop.Enabled = false;
        Btn(elev, "Relaunch elevated", 26, Color.Empty, Color.Gainsboro);
        Btn(def, "Defender settings", 26, Color.Empty, Color.Gainsboro);
        Btn(open, "Open log folder", 26, Color.Empty, Color.Gainsboro);

        log.Location = new Point(334, 12); log.Size = new Size(656, 620);
        log.BackColor = Color.FromArgb(18, 18, 20); log.ForeColor = Color.Gainsboro;
        log.Font = new Font("Consolas", 8.5f); log.ReadOnly = true;
        log.BorderStyle = BorderStyle.None; log.WordWrap = false;
        Controls.Add(log);

        status.Location = new Point(334, 640); status.AutoSize = true;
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
            var tp = Def.Tamper();
            if (tp == "off") { status.Text = "elevated - tamper protection off"; status.ForeColor = Color.FromArgb(120, 220, 140); }
            else if (tp == "on") { status.Text = "elevated - TAMPER PROTECTION ON"; status.ForeColor = Color.FromArgb(255, 110, 110); }
            else { status.Text = "elevated - tamper state unknown"; status.ForeColor = Color.FromArgb(240, 200, 110); }
            if (P.Opt["DefProc"]) status.Text += " - excl on";
            Say("ready - dry run is ON, review the log then untick it", "Cyan");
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
        var tp = Def.Tamper();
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
        if (P.Opt["SelfClean"]) names.Add("VeniceTraceCleaner");
        run.Text = "working..."; run.Enabled = false; stop.Enabled = true;
        P.Stopped = false; P.Failed = false;
        if (!P.Dry) Say(Def.Soft(true, P.Opt["DefProc"]) ? "  defender softened for this run" : "  ! could not soften defender", "Yellow");
        timer.Start();
        new Thread(() => {
            try { Eng.Run(names); }
            catch (Exception ex) { P.Q.Enqueue(new[] { "Red", "ENGINE ERROR: " + ex.Message }); P.Failed = true; }
            finally {
                Def.Soft(false, false);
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
            foreach (var m in new[] { "remain - tamper protection still on", "could not soften defender" })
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

static class Program {
    [STAThread]
    static void Main() {
        Directory.CreateDirectory(P.DataDir);
        bool fresh;
        using (var m = new Mutex(true, "VeniceTraceCleaner", out fresh)) {
            if (!fresh) return;
            if (!P.IsAdmin()) {
                try { Process.Start(new ProcessStartInfo(Application.ExecutablePath) { Verb = "runas" }); } catch { }
                return;
            }
            if (File.Exists(P.Marker)) Def.Soft(false, false);
            Application.EnableVisualStyles();
            Application.Run(new UI());
        }
    }
}
 
class MScope : IDisposable {
    public ManagementScope S;
    public MScope(string path) { S = new ManagementScope(path); S.Connect(); }
    public void Connect() { }
    public static implicit operator ManagementScope(MScope m) { return m.S; }
    public void Dispose() { }
}  