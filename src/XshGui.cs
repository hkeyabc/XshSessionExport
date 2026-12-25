// XshGui.cs - XshSessionExport: Xshell / Xshell Plus session exporter, green WinForms app.
// Author: hkeyabc <admin@hkeyabc.com>  https://github.com/hkeyabc/XshSessionExport
// Compile (C# 5 compatible, .NET Framework csc):
//   C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:winexe /optimize+
//     /win32icon:XshSessionExport.ico
//     /out:XshSessionExport.exe /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll XshGui.cs
// Headless mode: XshSessionExport.exe <sessionDir> <out.csv>
//
// Engine: Password = base64( RC4(key, plaintext) || SHA256(plaintext) )
//   key by [SessionInfo] Version: <5.1 MD5(static); 5.1-5.2 SHA256(SID);
//   >5.2 SHA256(user+SID variants); >=7.1 revSID-first; master pw SHA256(master).
//   Tail 32 bytes = SHA256(plaintext), key-independent -> dictionary recovery.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("XshSessionExport")]
[assembly: AssemblyProduct("XshSessionExport")]
[assembly: AssemblyDescription("Xshell / Xshell Plus session exporter: name, IP, user, password.")]
[assembly: AssemblyCompany("hkeyabc")]
[assembly: AssemblyCopyright("Copyright (C) hkeyabc")]
[assembly: AssemblyVersion("1.1.0.0")]
[assembly: AssemblyFileVersion("1.1.0.0")]

namespace XshGui
{
    static class AppInfo
    {
        public const string Name = "XshSessionExport";
        public const string Version = "1.1";
        public const string Author = "hkeyabc";
        public const string Email = "admin@hkeyabc.com";
        public const string Site = "https://github.com/hkeyabc/XshSessionExport";
    }

    class Session
    {
        public string Name = "", File = "", Path = "", Host = "", Port = "", Proto = "", Desc = "";
        public string User = "", PassB64 = "", Method = "", Status = "", Plain = "";
        public Version Ver = new Version("6.0");
        public byte[] Blob;
        public List<KeyCand> Keys;
    }

    class KeyCand
    {
        public string Algo = "", Text = "";
    }

    static class Engine
    {
        static readonly SHA256 Sha = SHA256.Create();
        static readonly MD5 Md5 = MD5.Create();
        static readonly Encoding Utf8 = Encoding.UTF8;

        public static string Hex(byte[] b)
        {
            StringBuilder sb = new StringBuilder(b.Length * 2);
            for (int i = 0; i < b.Length; i++) sb.Append(b[i].ToString("X2"));
            return sb.ToString();
        }

        public static string Sha256Hex(string s)
        {
            return Hex(Sha.ComputeHash(Utf8.GetBytes(s)));
        }

        public static byte[] Rc4(byte[] key, byte[] data)
        {
            byte[] S = new byte[256];
            for (int i = 0; i < 256; i++) S[i] = (byte)i;
            int j = 0;
            for (int i = 0; i < 256; i++)
            {
                j = (j + S[i] + key[i % key.Length]) & 0xFF;
                byte t = S[i]; S[i] = S[j]; S[j] = t;
            }
            byte[] outb = new byte[data.Length];
            int ii = 0, jj = 0;
            for (int k = 0; k < data.Length; k++)
            {
                ii = (ii + 1) & 0xFF;
                jj = (jj + S[ii]) & 0xFF;
                byte t = S[ii]; S[ii] = S[jj]; S[jj] = t;
                outb[k] = (byte)(data[k] ^ S[(S[ii] + S[jj]) & 0xFF]);
            }
            return outb;
        }

        public static string MaskPw(string p)
        {
            if (string.IsNullOrEmpty(p)) return "";
            if (p.Length <= 2) return new string('*', p.Length);
            return p.Substring(0, 2) + new string('*', p.Length - 2);
        }

        public class Identity
        {
            public string Sid = "", RevSid = "", FullUser = "", ShortUser = "", Comp = "";
        }

        public static Identity GetIdentity()
        {
            Identity id = new Identity();
            try
            {
                WindowsIdentity w = WindowsIdentity.GetCurrent();
                id.Sid = w.User.Value;
                string[] parts = id.Sid.Split('-');
                Array.Reverse(parts);
                id.RevSid = string.Join("-", parts);
                id.FullUser = w.Name;
                int bs = id.FullUser.IndexOf('\\');
                id.ShortUser = bs >= 0 ? id.FullUser.Substring(bs + 1) : id.FullUser;
            }
            catch { }
            id.Comp = Environment.GetEnvironmentVariable("COMPUTERNAME");
            return id;
        }

        static void AddCand(List<KeyCand> list, Dictionary<string, bool> seen, string algo, string text)
        {
            string k = algo + "|" + text;
            if (seen.ContainsKey(k)) return;
            seen[k] = true;
            list.Add(new KeyCand { Algo = algo, Text = text });
        }

        public static List<KeyCand> BuildKeys(Version v, Identity id, string identity, string master)
        {
            List<KeyCand> list = new List<KeyCand>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>();
            if (!string.IsNullOrEmpty(master)) AddCand(list, seen, "sha256", master);
            bool isStatic = v.Major < 5 || (v.Major == 5 && v.Minor == 0);
            bool isSidOnly = !isStatic && v.Major == 5 && v.Minor <= 2;
            if (isStatic)
            {
                AddCand(list, seen, "md5", "!X@s#h$e%l^l&");
            }
            else if (isSidOnly)
            {
                AddCand(list, seen, "sha256", id.Sid);
                AddCand(list, seen, "sha256", id.RevSid);
            }
            else
            {
                List<string> users = new List<string>();
                if (!string.IsNullOrEmpty(identity)) users.Add(identity);
                string[] cand = new string[] { id.ShortUser, id.FullUser, id.ShortUser.ToUpper(), id.FullUser.ToUpper() };
                foreach (string u in cand) if (!string.IsNullOrEmpty(u)) users.Add(u);
                if (!string.IsNullOrEmpty(id.Comp) && !string.IsNullOrEmpty(id.ShortUser)) users.Add(id.Comp + "\\" + id.ShortUser);
                string[] sids = new string[] { id.Sid, id.RevSid };
                foreach (string u in users)
                    foreach (string s in sids)
                    {
                        if (v.Major >= 7) { AddCand(list, seen, "sha256", s + u); AddCand(list, seen, "sha256", u + s); }
                        else { AddCand(list, seen, "sha256", u + s); AddCand(list, seen, "sha256", s + u); }
                    }
            }
            return list;
        }

        public static string Discover()
        {
            foreach (string cv in new string[] { "6", "5", "7", "8" })
            {
                string rk = @"SOFTWARE\NetSarang\Common\" + cv + @"\UserData";
                RegistryKey k = null;
                try { k = Registry.CurrentUser.OpenSubKey(rk); } catch { }
                if (k == null) continue;
                string ud = k.GetValue("UserDataPath") as string;
                k.Close();
                if (string.IsNullOrEmpty(ud) || !Directory.Exists(ud)) continue;
                string ini = Path.Combine(ud, "SessionPath.ini");
                if (File.Exists(ini))
                {
                    foreach (string ln in File.ReadAllLines(ini))
                        if (ln.StartsWith("Xshell="))
                        {
                            string p = ln.Substring(7).Trim();
                            if (Directory.Exists(p)) return p;
                        }
                }
                string def = Path.Combine(ud, "Sessions");
                if (Directory.Exists(def)) return def;
            }
            string d2 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), @"NetSarang Computer\6\Xshell\Sessions");
            if (Directory.Exists(d2)) return d2;
            return "";
        }

        static string Kv(Dictionary<string, string> kv, string k)
        {
            string v;
            return kv.TryGetValue(k, out v) ? v : "";
        }

        public static Dictionary<string, string> ParseXsh(string path, out bool isXml)
        {
            byte[] bytes = File.ReadAllBytes(path);
            string text;
            if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
                text = Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
            else if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
                text = Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
            else if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
                text = Utf8.GetString(bytes, 3, bytes.Length - 3);
            else
                text = Utf8.GetString(bytes);
            isXml = text.TrimStart().StartsWith("<?xml");
            Dictionary<string, string> kv = new Dictionary<string, string>();
            string cur = "";
            foreach (string line in Regex.Split(text, "\r?\n"))
            {
                if (line.Length == 0) continue;
                if (line[0] == '[')
                {
                    int e = line.IndexOf(']');
                    if (e > 1) cur = line.Substring(1, e - 1);
                    continue;
                }
                int q = line.IndexOf('=');
                if (q <= 0) continue;
                string k = line.Substring(0, q);
                if (!Regex.IsMatch(k, "^[A-Za-z][A-Za-z0-9_]*$")) continue;
                string key = cur + "|" + k;
                if (!kv.ContainsKey(key)) kv[key] = line.Substring(q + 1);
            }
            return kv;
        }

        static readonly string[] Builtin = new string[]
        {
            "123456","1234567","12345678","123456789","1234567890","12345","1234","123",
            "qwerty","abc123","password","Password1","P@ssw0rd","P@ssword1","passw0rd",
            "admin","admin123","administrator","root","root123","toor","super",
            "oracle","oracle123","postgres","postgres123","mysql","sysdba","monitor",
            "test","demo","user","guest","centos","ubuntu","redhat",
            "xshell","netsarang","!QAZ2wsx","q1w2e3r4","Q1w2e3r4","system","manager",
            "yxzg-8792","yxzg-123456","yxzg-12345","yxzg-23456","Ayxzg-8792","Ayxzg-8792+","XZxuvQEjQ96f","sereas-8792","Yxzg-8792"
        };
        static readonly string[] Suffixes = new string[]
        {
            "","123","1234","12345","123456","123!","123456!","!","@123","#123","@","#","8792","01","001","!@#",
            "2020","2021","2022","2023","2024","2025","2026","a","A","_"
        };
        static readonly string[] Prefixes = new string[] { "", "!", "#", "@", "!@#" };
        static readonly string[] Numbers = new string[] { "8792", "123456", "123", "1234", "12345", "23456", "1357", "8793" };

        static Dictionary<string, string> BuildDict(List<string> collected, string extraFile)
        {
            Dictionary<string, string> map = new Dictionary<string, string>();
            Action<string> add = delegate(string w)
            {
                if (string.IsNullOrEmpty(w)) return;
                string h = Sha256Hex(w);
                if (!map.ContainsKey(h)) map[h] = w;
            };
            Action<string> mut = delegate(string w)
            {
                if (string.IsNullOrEmpty(w)) return;
                add(w);
                if (w.Length >= 2) { add(w.ToUpper()); add(w.ToLower()); }
                foreach (string s in Suffixes) add(w + s);
                foreach (string p in Prefixes) add(p + w);
                if (w.Length >= 2)
                {
                    string[] ss = new string[] { "123", "1234", "123456", "!" };
                    foreach (string s in ss) add(w.ToUpper() + s);
                    Match m = Regex.Match(w, "^[A-Za-z]+");
                    if (m.Success)
                    {
                        string stem = m.Value.TrimEnd('-');
                        if (stem.Length > 0)
                            foreach (string n in Numbers) add(stem + "-" + n);
                    }
                }
            };
            foreach (string b in Builtin) mut(b);
            foreach (string c in collected) mut(c);
            if (!string.IsNullOrEmpty(extraFile) && File.Exists(extraFile))
            {
                foreach (string ln in File.ReadAllLines(extraFile))
                {
                    string t = ln.Trim();
                    if (t.Length > 0 && !t.StartsWith("#")) mut(t);
                }
            }
            return map;
        }

        public static List<Session> Scan(string dir, Identity id, string identity, string master, string extraDict, out int dictCount)
        {
            string[] files = Directory.GetFiles(dir, "*.xsh", SearchOption.TopDirectoryOnly);
            Array.Sort(files, StringComparer.OrdinalIgnoreCase);
            List<Session> parsed = new List<Session>();
            List<string> collected = new List<string>();

            foreach (string fp in files)
            {
                Session s = new Session();
                s.Name = Path.GetFileNameWithoutExtension(fp);
                s.File = Path.GetFileName(fp);
                s.Path = fp;
                try
                {
                    bool isXml;
                    Dictionary<string, string> kv = ParseXsh(fp, out isXml);
                    s.Host = Kv(kv, "CONNECTION|Host");
                    s.Port = Kv(kv, "CONNECTION|Port");
                    s.Proto = Kv(kv, "CONNECTION|Protocol");
                    s.Desc = Kv(kv, "CONNECTION|Description");
                    s.User = Kv(kv, "CONNECTION:AUTHENTICATION|UserName");
                    s.PassB64 = Kv(kv, "CONNECTION:AUTHENTICATION|Password").Trim();
                    s.Method = Kv(kv, "CONNECTION:AUTHENTICATION|Method");
                    string vs = Kv(kv, "SessionInfo|Version");
                    Version vv;
                    if (!string.IsNullOrEmpty(vs) && Version.TryParse(vs, out vv)) s.Ver = vv;
                    if (isXml) { s.Status = "XML"; parsed.Add(s); continue; }
                    if (s.PassB64.Length == 0) { s.Status = "EMPTY"; parsed.Add(s); continue; }
                    try { s.Blob = Convert.FromBase64String(s.PassB64); }
                    catch { s.Status = "B64ERR"; parsed.Add(s); continue; }
                    if (s.Blob.Length < 33) { s.Status = "EMPTY"; parsed.Add(s); continue; }
                    s.Keys = BuildKeys(s.Ver, id, identity, master);
                }
                catch { s.Status = "PARSE-ERR"; }
                parsed.Add(s);
            }

            foreach (Session s in parsed)
            {
                if (s.Keys == null) continue;
                int ctLen = s.Blob.Length - 32;
                byte[] ct = new byte[ctLen];
                Array.Copy(s.Blob, 0, ct, 0, ctLen);
                byte[] tail = new byte[32];
                Array.Copy(s.Blob, ctLen, tail, 0, 32);
                string tailHex = Hex(tail);
                foreach (KeyCand kc in s.Keys)
                {
                    byte[] keyBytes = kc.Algo == "md5" ? Md5.ComputeHash(Utf8.GetBytes(kc.Text)) : Sha.ComputeHash(Utf8.GetBytes(kc.Text));
                    byte[] pt = Rc4(keyBytes, ct);
                    if (Hex(Sha.ComputeHash(pt)) == tailHex)
                    {
                        s.Status = "OK";
                        s.Plain = Utf8.GetString(pt);
                        if (s.Plain.Length > 0) collected.Add(s.Plain);
                        break;
                    }
                }
                if (string.IsNullOrEmpty(s.Status)) s.Status = "LOCKED";
            }

            Dictionary<string, string> map = BuildDict(collected, extraDict);
            dictCount = map.Count;
            foreach (Session s in parsed)
            {
                if (s.Status != "LOCKED") continue;
                byte[] tail = new byte[32];
                Array.Copy(s.Blob, s.Blob.Length - 32, tail, 0, 32);
                string th = Hex(tail);
                string w;
                if (map.TryGetValue(th, out w)) { s.Status = "DICT"; s.Plain = w; }
            }
            return parsed;
        }

        static string CsvF(string v)
        {
            if (v == null) return "";
            if (v.IndexOf('"') >= 0 || v.IndexOf(',') >= 0 || v.IndexOf('\r') >= 0 || v.IndexOf('\n') >= 0)
                return "\"" + v.Replace("\"", "\"\"") + "\"";
            return v;
        }

        public static void WriteCsv(string file, List<Session> rows)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("Name,Host,Port,Proto,User,Password,Status,Version,Description,File");
            foreach (Session r in rows)
                sb.AppendLine(CsvF(r.Name) + "," + CsvF(r.Host) + "," + CsvF(r.Port) + "," + CsvF(r.Proto) + "," + CsvF(r.User) + "," + CsvF(r.Plain) + "," + CsvF(r.Status) + "," + CsvF(r.Ver.ToString()) + "," + CsvF(r.Desc) + "," + CsvF(r.File));
            File.WriteAllText(file, sb.ToString(), new UTF8Encoding(true));
        }
    }

    class MainForm : Form
    {
        TextBox txtPath, txtIdentity, txtMaster;
        Label lblDictVal;
        Button btnBrowse, btnScan, btnDict, btnExport, btnAbout;
        CheckBox chkPlain;
        DataGridView grid;
        ToolStripStatusLabel lblStatus;
        List<Session> rows = new List<Session>();
        Engine.Identity id;
        string extraDict = "";

        public MainForm()
        {
            Text = AppInfo.Name;
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(1180, 680);
            MinimumSize = new Size(920, 480);
            Font = new Font("Microsoft YaHei UI", 9F);
            try { Icon appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); if (appIcon != null) Icon = appIcon; } catch { }

            Panel top = new Panel { Dock = DockStyle.Top, Height = 84 };
            FlowLayoutPanel f1 = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 40, WrapContents = false, Padding = new Padding(6, 6, 6, 0) };
            FlowLayoutPanel f2 = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 40, WrapContents = false, Padding = new Padding(6, 4, 6, 0) };

            Label labPath = new Label { Text = "\u4f1a\u8bdd\u76ee\u5f55:", AutoSize = true, Margin = new Padding(0, 8, 4, 0) };
            txtPath = new TextBox { Width = 560 };
            btnBrowse = new Button { Text = "\u6d4f\u89c8...", Width = 70, Height = 26 };
            btnScan = new Button { Text = "\u91cd\u65b0\u626b\u63cf", Width = 80, Height = 26 };
            btnDict = new Button { Text = "\u8ffd\u52a0\u8bcd\u8868...", Width = 90, Height = 26 };
            lblDictVal = new Label { Text = "", AutoSize = true, ForeColor = Color.Gray, Margin = new Padding(6, 8, 0, 0) };
            f1.Controls.Add(labPath); f1.Controls.Add(txtPath); f1.Controls.Add(btnBrowse); f1.Controls.Add(btnScan); f1.Controls.Add(btnDict); f1.Controls.Add(lblDictVal);

            chkPlain = new CheckBox { Text = "\u663e\u793a\u660e\u6587", AutoSize = true, Margin = new Padding(4, 8, 10, 0) };
            Label labIdent = new Label { Text = "\u65e7\u8eab\u4efd(\u53ef\u9009):", AutoSize = true, Margin = new Padding(0, 8, 4, 0) };
            txtIdentity = new TextBox { Width = 110 };
            Label labMaster = new Label { Text = "\u4e3b\u5bc6\u7801(\u53ef\u9009):", AutoSize = true, Margin = new Padding(10, 8, 4, 0) };
            txtMaster = new TextBox { Width = 110, UseSystemPasswordChar = true };
            btnExport = new Button { Text = "\u5bfc\u51fa CSV", Width = 90, Height = 26, Margin = new Padding(12, 0, 0, 0) };
            btnAbout = new Button { Text = "\u5173\u4e8e...", Width = 70, Height = 26 };
            f2.Controls.Add(chkPlain); f2.Controls.Add(labIdent); f2.Controls.Add(txtIdentity); f2.Controls.Add(labMaster); f2.Controls.Add(txtMaster); f2.Controls.Add(btnExport); f2.Controls.Add(btnAbout);

            top.Controls.Add(f2); top.Controls.Add(f1);

            grid = new DataGridView { Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None, BackgroundColor = Color.White, BorderStyle = BorderStyle.None };
            grid.Columns.Add("Name", "\u540d\u79f0"); grid.Columns.Add("Host", "IP"); grid.Columns.Add("Port", "\u7aef\u53e3");
            grid.Columns.Add("Proto", "\u534f\u8bae"); grid.Columns.Add("User", "\u7528\u6237\u540d"); grid.Columns.Add("Password", "\u5bc6\u7801");
            grid.Columns.Add("Status", "\u72b6\u6001"); grid.Columns.Add("Version", "\u7248\u672c");
            grid.Columns[0].Width = 190; grid.Columns[1].Width = 130; grid.Columns[2].Width = 55; grid.Columns[3].Width = 70;
            grid.Columns[4].Width = 90; grid.Columns[5].Width = 190; grid.Columns[6].Width = 65; grid.Columns[7].Width = 60;
            grid.Columns[5].DefaultCellStyle.Font = new Font("Consolas", 9F);

            StatusStrip ss = new StatusStrip();
            lblStatus = new ToolStripStatusLabel { Text = "\u5c31\u7eea", Spring = true, TextAlign = ContentAlignment.MiddleLeft };
            ss.Items.Add(lblStatus);

            Controls.Add(grid); Controls.Add(ss); Controls.Add(top);

            btnBrowse.Click += delegate { Browse(); };
            btnScan.Click += delegate { DoScan(); };
            btnDict.Click += delegate { PickDict(); };
            btnExport.Click += delegate { Export(); };
            btnAbout.Click += delegate { using (AboutForm af = new AboutForm()) { af.ShowDialog(this); } };
            chkPlain.CheckedChanged += delegate { BindGrid(); };
            txtIdentity.KeyDown += delegate(object sender, KeyEventArgs e) { if (e.KeyCode == Keys.Enter) DoScan(); };
            txtMaster.KeyDown += delegate(object sender, KeyEventArgs e) { if (e.KeyCode == Keys.Enter) DoScan(); };
            grid.CellDoubleClick += delegate { ShowDetail(); };

            id = Engine.GetIdentity();
            txtPath.Text = Engine.Discover();
            if (Directory.Exists(txtPath.Text)) DoScan();
            else lblStatus.Text = "\u672a\u627e\u5230\u4f1a\u8bdd\u76ee\u5f55\uff0c\u8bf7\u70b9\u201c\u6d4f\u89c8...\u201d\u6307\u5b9a\u3002";
        }

        void Browse()
        {
            FolderBrowserDialog dlg = new FolderBrowserDialog();
            dlg.Description = "\u9009\u62e9 Xshell \u4f1a\u8bdd\u76ee\u5f55\uff08\u5305\u542b *.xsh\uff09";
            if (Directory.Exists(txtPath.Text)) dlg.SelectedPath = txtPath.Text;
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                txtPath.Text = dlg.SelectedPath;
                DoScan();
            }
        }

        void PickDict()
        {
            OpenFileDialog dlg = new OpenFileDialog { Filter = "\u8bcd\u8868 (*.txt)|*.txt|\u6240\u6709\u6587\u4ef6 (*.*)|*.*", Title = "\u8ffd\u52a0\u5b57\u5178\u8bcd\u8868\uff08\u6bcf\u884c\u4e00\u4e2a\u5bc6\u7801\uff0c# \u5f00\u5934\u4e3a\u6ce8\u91ca\uff09" };
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                extraDict = dlg.FileName;
                lblDictVal.Text = Path.GetFileName(extraDict);
                DoScan();
            }
        }

        void DoScan()
        {
            string dir = txtPath.Text.Trim().Trim('"');
            if (!Directory.Exists(dir)) { MessageBox.Show(this, "\u76ee\u5f55\u4e0d\u5b58\u5728:\n" + dir, "\u63d0\u793a"); return; }
            Cursor = Cursors.WaitCursor;
            try
            {
                int dictCount;
                rows = Engine.Scan(dir, id, txtIdentity.Text.Trim(), txtMaster.Text.Trim(), extraDict, out dictCount);
                BindGrid(dictCount);
            }
            finally { Cursor = Cursors.Default; }
        }

        void BindGrid(int dictCount = 0)
        {
            List<Session> sorted = new List<Session>(rows);
            sorted.Sort(delegate(Session a, Session b) { return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase); });
            grid.Rows.Clear();
            int cOk = 0, cDict = 0, cLocked = 0, cEmpty = 0;
            foreach (Session s in sorted)
            {
                string pw = chkPlain.Checked ? s.Plain : Engine.MaskPw(s.Plain);
                int i = grid.Rows.Add(s.Name, s.Host, s.Port, s.Proto, s.User, pw, s.Status, s.Ver.ToString());
                Color fc;
                if (s.Status == "OK") fc = Color.FromArgb(0, 128, 0);
                else if (s.Status == "DICT") fc = Color.FromArgb(0, 70, 170);
                else if (s.Status == "LOCKED") fc = Color.FromArgb(190, 100, 0);
                else fc = Color.Gray;
                grid.Rows[i].DefaultCellStyle.ForeColor = fc;
                if (s.Status == "OK") cOk++; else if (s.Status == "DICT") cDict++; else if (s.Status == "LOCKED") cLocked++; else if (s.Status == "EMPTY") cEmpty++;
            }
            lblStatus.Text = string.Format("\u5171 {0} | OK {1} | DICT {2} | LOCKED {3} | EMPTY {4} | \u8eab\u4efd {5} | \u5b57\u5178 {6} \u5019\u9009",
                sorted.Count, cOk, cDict, cLocked, cEmpty, id.ShortUser + " / " + id.Sid, dictCount);
        }

        void ShowDetail()
        {
            if (grid.SelectedRows.Count == 0) return;
            Session s = rows[grid.SelectedRows[0].Index];
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("\u540d\u79f0  : " + s.Name);
            sb.AppendLine("\u8fde\u63a5  : " + s.User + "@" + s.Host + ":" + s.Port + "  (" + s.Proto + ")");
            sb.AppendLine("\u5bc6\u7801  : " + (s.Plain.Length > 0 ? s.Plain : "(\u65e0)"));
            sb.AppendLine("\u72b6\u6001  : " + s.Status + "  \u7248\u672c " + s.Ver);
            if (s.Desc.Length > 0) sb.AppendLine("\u63cf\u8ff0  : " + s.Desc);
            sb.AppendLine("\u6587\u4ef6  : " + s.Path);
            MessageBox.Show(this, sb.ToString(), s.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        void Export()
        {
            if (rows.Count == 0) { MessageBox.Show(this, "\u6ca1\u6709\u6570\u636e\u3002", "\u63d0\u793a"); return; }
            SaveFileDialog dlg = new SaveFileDialog { Filter = "CSV (*.csv)|*.csv", FileName = "sessions.csv" };
            if (Directory.Exists(txtPath.Text)) dlg.InitialDirectory = txtPath.Text;
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                List<Session> sorted = new List<Session>(rows);
                sorted.Sort(delegate(Session a, Session b) { return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase); });
                Engine.WriteCsv(dlg.FileName, sorted);
                lblStatus.Text = "\u5df2\u5bfc\u51fa: " + dlg.FileName;
            }
        }
    }

    class AboutForm : Form
    {
        public AboutForm()
        {
            Text = "\u5173\u4e8e " + AppInfo.Name;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            ClientSize = new Size(470, 200);
            Font = new Font("Microsoft YaHei UI", 9F);
            try { Icon appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); if (appIcon != null) Icon = appIcon; } catch { }

            Label title = new Label { Text = AppInfo.Name, Font = new Font("Microsoft YaHei UI", 15F, FontStyle.Bold), AutoSize = true, Location = new Point(22, 16) };
            Label ver = new Label { Text = "v" + AppInfo.Version + "  -  Xshell / Xshell Plus \u4f1a\u8bdd\u5bfc\u51fa", AutoSize = true, ForeColor = Color.Gray, Location = new Point(24, 54) };
            Label auth = new Label { Text = "\u4f5c\u8005: " + AppInfo.Author, AutoSize = true, Location = new Point(24, 90) };
            LinkLabel mail = new LinkLabel { Text = AppInfo.Email, AutoSize = true, Location = new Point(24, 118) };
            mail.LinkClicked += delegate { try { System.Diagnostics.Process.Start("mailto:" + AppInfo.Email); } catch { } };
            LinkLabel site = new LinkLabel { Text = AppInfo.Site, AutoSize = true, Location = new Point(24, 146) };
            site.LinkClicked += delegate { try { System.Diagnostics.Process.Start(AppInfo.Site); } catch { } };
            Controls.Add(title); Controls.Add(ver); Controls.Add(auth); Controls.Add(mail); Controls.Add(site);
        }
    }

    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (args.Length >= 2 && Directory.Exists(args[0]))
            {
                Engine.Identity id = Engine.GetIdentity();
                int dictCount;
                List<Session> rows = Engine.Scan(args[0], id, "", "", "", out dictCount);
                rows.Sort(delegate(Session a, Session b) { return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase); });
                Engine.WriteCsv(args[1], rows);
                if (args.Length >= 3 && args[2] == "-d")
                {
                    byte[] vpt = Engine.Rc4(Encoding.ASCII.GetBytes("Key"), Encoding.ASCII.GetBytes("Plaintext"));
                    Console.WriteLine("RC4-VEC=" + Engine.Hex(vpt));
                    Console.WriteLine("SID=" + id.Sid);
                    Console.WriteLine("REVSID=" + id.RevSid);
                    Console.WriteLine("FULL=" + id.FullUser + " SHORT=" + id.ShortUser + " COMP=" + id.Comp);
                    Session probe = null;
                    foreach (Session s in rows) if (s.Status == "DICT" && s.Blob != null) { probe = s; break; }
                    if (probe != null)
                    {
                        Console.WriteLine("PROBE=" + probe.Name + " user=" + probe.User + " keys=" + probe.Keys.Count);
                        foreach (KeyCand kc in probe.Keys) Console.WriteLine("  CAND " + kc.Algo + " " + kc.Text);
                    }
                }
                return;
            }
            Application.Run(new MainForm());
        }
    }
}