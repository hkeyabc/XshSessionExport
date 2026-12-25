# XshSessionExport

**Xshell / Xshell Plus session exporter** — a green (portable) WinForms app plus a PowerShell alternative. Reads locally saved sessions (`*.xsh`), decrypts the saved passwords, and exports **Name / IP / Port / Protocol / User / Password** to an on-screen grid or CSV.

![Screenshot](docs/screenshot.png)

## Features

- **Portable** — single exe, no installation; runs on any Windows 7/10/11 with the built-in .NET Framework 4.x
- **Auto-discovery** — finds the session folder via the registry (`HKCU\Software\NetSarang\Common\*\UserData` → `SessionPath.ini`), or point it anywhere with Browse
- **Password recovery** — identity-based keys (RC4 + SHA256 tail checksum) with a built-in word list; recovered passwords feed back into the dictionary for the next pass
- **Old machine / old account** — optional *identity* and *master password* fields for sessions encrypted under a different Windows user
- **Pluggable word list** — add your own `words.txt` (one password per line, `#` comments)
- **CSV export** — UTF-8 with BOM, opens cleanly in Excel
- **Headless CLI** — `XshSessionExport.exe <sessionDir> <out.csv>` for batch jobs
- **PowerShell edition** — `tools\XshExport.ps1` does the same job with table/CSV/JSON/TXT output, no compilation needed

## Quick start

1. Grab `bin\XshSessionExport.exe` (prebuilt) or build it yourself (see below).
2. Double-click it. The session folder is auto-detected; if not, click **Browse...**.
3. Click **Rescan** — the grid fills with Name / IP / Port / Protocol / User / Password / Status.
4. Toggle **Show plaintext** to unmask passwords, then **Export CSV**.
5. **About...** shows version and author info.

### Headless mode

```
XshSessionExport.exe "D:\Xshell Plus\Sessions" sessions.csv
```

## Status codes

| Status | Meaning |
|--------|---------|
| `OK` | Decrypted directly with the current (or supplied) identity key |
| `DICT` | Recovered from the word list — ciphertext tail matches `SHA256(plaintext)` |
| `LOCKED` | Encrypted under another identity/account — try the *identity* field, or extend the word list |
| `EMPTY` | No password was saved in the session |
| `XML` | Xshell 7+ XML-format session (this version parses the INI format) |

## How it works

Xshell 6 stores each password as:

```
Password = base64( RC4(key, plaintext) || SHA256(plaintext) )
```

The trailing 32 bytes are a **key-independent checksum**, which makes dictionary recovery possible without breaking RC4: hash a candidate word and compare — no decryption needed.

The RC4 key is derived from `[SessionInfo] Version`:

| Version | Key |
|---------|-----|
| < 5.1 | `MD5("!X@s#h$e%l^l&")` (static) |
| 5.1 / 5.2 | `SHA256(SID)` |
| > 5.2 | `SHA256(username + SID)` and permutations |
| ≥ 7.1 | revSID-first ordering preferred |
| master pw on | `SHA256(masterPassword)` tried first |

Design notes: [docs/方案.md](docs/方案.md) (Chinese).

## Build from source

```powershell
.\build.ps1
```

or manually with the .NET Framework compiler:

```
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /optimize+ ^
  /win32icon:src\XshSessionExport.ico /out:bin\XshSessionExport.exe ^
  /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll src\XshGui.cs
```

Single-file C# 5 source: `src\XshGui.cs` (WinForms + engine + headless mode).

## PowerShell edition (no build)

```powershell
powershell -ExecutionPolicy Bypass -File tools\XshExport.ps1 -Format all
```

Outputs a console table plus `sessions.csv` (also `json` / `txt` / `table` via `-Format`). Useful parameters: `-Path <dir>`, `-Identity <old-user>`, `-MasterPassword <pw>`, `-Dict <words.txt>`, `-NoMask`.

## Project layout

```
src\    XshGui.cs, XshSessionExport.ico
bin\    XshSessionExport.exe (prebuilt)
tools\  XshExport.ps1 (PowerShell edition)
docs\   screenshot.png, 方案.md (design notes)
```

## 中文版

**Xshell / Xshell Plus 会话导出工具** — 绿色免安装 WinForms 单文件程序 + PowerShell 版。读取本地会话文件（`*.xsh`），解密保存的密码，导出 **名称 / IP / 端口 / 协议 / 用户名 / 密码** 到表格或 CSV。

**用法**：双击 `bin\XshSessionExport.exe`，自动从注册表探测会话目录（也可点「浏览...」指定）→「重新扫描」→ 勾「显示明文」→「导出 CSV」（UTF-8 带 BOM，Excel 直接打开）。「关于...」查看版本与作者。

**无头模式**：`XshSessionExport.exe "D:\Xshell Plus\Sessions" sessions.csv`

**可选输入**：

- **旧身份** — 会话是在另一台机器/另一个 Windows 账户下加密时，填当时的用户名（如 `old-pc\yx` 或 `yx`），程序把它加入密钥候选；
- **主密码** — Xshell Master Password（启用时参与解密）；
- **追加词表** — 每行一个密码的 txt（`#` 开头为注释），与内置词表合并做字典恢复。

**状态**：`OK` 身份密钥直接解密 · `DICT` 词表命中（密文尾 32 字节 = SHA256(明文)）· `LOCKED` 旧身份加密（填旧身份重扫）· `EMPTY` 未存密码 · `XML` Xshell 7+ 格式（本版只解析 INI）。

**解密原理**：`Password = base64( RC4(key, 明文) || SHA256(明文) )`，密钥按 `[SessionInfo] Version` 分支（<5.1 静态 MD5；5.1/5.2 SHA256(SID)；>5.2 用户名+SID 组合；≥7.1 revSID 优先）。详见上文 *How it works* 与 [docs/方案.md](docs/方案.md)。

**编译**：`.\build.ps1`（内部调用 Framework64 csc，C# 5 语法单文件）。

**PowerShell 版**（免编译）：`powershell -ExecutionPolicy Bypass -File tools\XshExport.ps1 -Format all`，参数 `-Path / -Identity / -MasterPassword / -Dict / -NoMask`。

## Author

**hkeyabc** — [admin@hkeyabc.com](mailto:admin@hkeyabc.com) — [github.com/hkeyabc/XshSessionExport](https://github.com/hkeyabc/XshSessionExport)

## License

[MIT](LICENSE) © hkeyabc