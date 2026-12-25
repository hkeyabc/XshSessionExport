<#
XshExport.ps1 - Xshell Plus / Xshell 6 session list exporter (Windows 10 x64, PS 5.1+, zero deps)

Reads *.xsh session files and prints a table + CSV: Name / IP / Port / User / Password.

Password scheme (Xshell 5.x - 6.x, verified against HyperSine public test vector
and real data on this machine):
  Password field = base64( RC4(key, plaintext) || SHA256(plaintext) )
  key by file version ([SessionInfo] Version=):
    < 5.1        MD5("!X@s#h$e%l^l&")            (static, no checksum tail)
    5.1 - 5.2    SHA256(SID)
    5.2 - 7.x    SHA256(username + SID)          (username variants tried)
    >= 7.1       SHA256(revSID + username)
    master pw    SHA256(masterPassword)          (-MasterPassword)
  Tail 32 bytes = SHA256(plaintext), KEY-INDEPENDENT -> dictionary attack:
  SHA256(candidate) == tail confirms plaintext without knowing the key.

Recovery tiers:
  T1 identity  - try ~20 key inputs (short/full/upper user x SID/revSID, both orders)
  T2 dictionary- precomputed SHA256 map of builtin + collected + -Dict words + mutations
  T3 options   - -Identity <old user>, -MasterPassword <pw>

Output: console table (masked by default, -NoMask), CSV/JSON/TXT (plain, UTF-8 BOM).
Read-only: never writes .xsh files.
#>
[CmdletBinding()]
param(
    [string]$Path,
    [ValidateSet('table','csv','json','txt','all')]
    [string]$Format = 'all',
    [string]$Out,
    [string]$Dict,
    [string]$Identity,
    [string]$MasterPassword,
    [switch]$NoMask,
    [switch]$Recurse
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}

$sha  = [Security.Cryptography.SHA256]::Create()
$md5  = [Security.Cryptography.MD5]::Create()
$utf8 = [Text.Encoding]::UTF8

function HexOf([byte[]]$b) { return [BitConverter]::ToString($b).Replace('-','') }
function Sha256Text([string]$s) { return ,$sha.ComputeHash($utf8.GetBytes($s)) }
function Sha256Hex([string]$s) { return (HexOf (Sha256Text $s)) }
function Md5Text([string]$s) { return ,$md5.ComputeHash($utf8.GetBytes($s)) }

function Invoke-Rc4([byte[]]$Key, [byte[]]$Data) {
    $S = New-Object byte[] 256
    for ($i = 0; $i -lt 256; $i++) { $S[$i] = [byte]$i }
    $j = 0
    for ($i = 0; $i -lt 256; $i++) {
        $j = ($j + $S[$i] + $Key[$i % $Key.Count]) -band 0xFF
        $t = $S[$i]; $S[$i] = $S[$j]; $S[$j] = $t
    }
    $out = New-Object byte[] $Data.Length
    $ii = 0; $jj = 0
    for ($k = 0; $k -lt $Data.Length; $k++) {
        $ii = ($ii + 1) -band 0xFF
        $jj = ($jj + $S[$ii]) -band 0xFF
        $t = $S[$ii]; $S[$ii] = $S[$jj]; $S[$jj] = $t
        $out[$k] = $Data[$k] -bxor $S[(($S[$ii] + $S[$jj]) -band 0xFF)]
    }
    return ,$out
}

function MaskPw([string]$p) {
    if ([string]::IsNullOrEmpty($p)) { return '' }
    if ($p.Length -le 2) { return ('*' * $p.Length) }
    return $p.Substring(0,2) + ('*' * ($p.Length - 2))
}

function CsvField([string]$v) {
    if ($null -eq $v) { return '' }
    if ($v.IndexOf([char]34) -ge 0 -or $v.IndexOf([char]44) -ge 0 -or $v.IndexOf([char]13) -ge 0 -or $v.IndexOf([char]10) -ge 0) {
        return [char]34 + ($v.Replace([string][char]34, [string][char]34 + [char]34)) + [char]34
    }
    return $v
}

# ---------- identity ----------
$wid       = [Security.Principal.WindowsIdentity]::GetCurrent()
$sidFull   = $wid.User.Value
$sidParts  = $sidFull.Split('-')
$revSid    = ($sidParts[($sidParts.Count - 1)..0] -join '-')
$fullUser  = $wid.Name
$shortUser = $fullUser.Split('\')[-1]
$compName  = $env:COMPUTERNAME

# ---------- key candidates ----------
$script:SeenKeys = @{}
function Add-KeyCand($list, [string]$algo, [string]$text) {
    $k = $algo + '|' + $text
    if (-not $script:SeenKeys.ContainsKey($k)) {
        $script:SeenKeys[$k] = $true
        $list.Add(@{ algo = $algo; text = $text })
    }
}
function Build-KeyCandidates([version]$v) {
    $script:SeenKeys = @{}
    $list = New-Object System.Collections.Generic.List[object]
    if ($MasterPassword) { Add-KeyCand $list 'sha256' $MasterPassword }
    $isStatic  = ($v.Major -lt 5) -or ($v.Major -eq 5 -and $v.Minor -eq 0)
    $isSidOnly = (-not $isStatic) -and ($v.Major -eq 5 -and $v.Minor -le 2)
    if ($isStatic) {
        Add-KeyCand $list 'md5' '!X@s#h$e%l^l&'
    } elseif ($isSidOnly) {
        Add-KeyCand $list 'sha256' $sidFull
        Add-KeyCand $list 'sha256' $revSid
    } else {
        $users = New-Object System.Collections.Generic.List[string]
        if ($Identity) { $users.Add($Identity) }
        foreach ($u in @($shortUser, $fullUser, $shortUser.ToUpper(), $fullUser.ToUpper())) {
            if ($u) { $users.Add($u) }
        }
        if ($compName -and $shortUser) { $users.Add($compName + '\' + $shortUser) }
        foreach ($u in $users) {
            foreach ($s in @($sidFull, $revSid)) {
                if ($v.Major -ge 7) {
                    Add-KeyCand $list 'sha256' ($s + $u)
                    Add-KeyCand $list 'sha256' ($u + $s)
                } else {
                    Add-KeyCand $list 'sha256' ($u + $s)
                    Add-KeyCand $list 'sha256' ($s + $u)
                }
            }
        }
    }
    return ,$list
}

# ---------- discovery ----------
$dir = $null; $dirSrc = ''
if ($Path) {
    $dir = $Path; $dirSrc = 'parameter -Path'
} else {
    foreach ($cv in @('6','5','7','8')) {
        $rk = 'HKCU:\Software\NetSarang\Common\' + $cv + '\UserData'
        if (-not (Test-Path $rk)) { continue }
        $ud = (Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue).UserDataPath
        if (-not $ud -or -not (Test-Path $ud)) { continue }
        $spIni = Join-Path $ud 'SessionPath.ini'
        if (Test-Path $spIni) {
            foreach ($ln in [IO.File]::ReadAllLines($spIni)) {
                if ($ln.StartsWith('Xshell=')) {
                    $dir = $ln.Substring(7).Trim()
                    $dirSrc = 'registry UserDataPath + SessionPath.ini (Common\' + $cv + ')'
                    break
                }
            }
        }
        if (-not $dir) {
            $dir = Join-Path $ud 'Sessions'
            $dirSrc = 'registry UserDataPath + Sessions (Common\' + $cv + ')'
        }
        break
    }
    if (-not $dir) {
        $d2 = Join-Path $env:USERPROFILE 'Documents\NetSarang Computer\6\Xshell\Sessions'
        if (Test-Path $d2) { $dir = $d2; $dirSrc = 'default Documents path' }
    }
}
if (-not $dir -or -not (Test-Path $dir)) { throw 'Session directory not found. Pass -Path <dir>.' }

$files = @(Get-ChildItem -LiteralPath $dir -Filter '*.xsh' -File -ErrorAction SilentlyContinue)
if ($Recurse) {
    $files = @(Get-ChildItem -LiteralPath $dir -Filter '*.xsh' -File -Recurse -ErrorAction SilentlyContinue)
}
if ($files.Count -eq 0) { throw 'No *.xsh files found in ' + $dir }
Write-Host ('Session dir : ' + $dir)
Write-Host ('  source    : ' + $dirSrc)
Write-Host ('  files     : ' + $files.Count)

# ---------- parse ----------
function Kv([hashtable]$kv, [string]$k) {
    if ($kv.ContainsKey($k)) { return $kv[$k] }
    return ''
}
function Parse-Xsh([string]$path) {
    $bytes = [IO.File]::ReadAllBytes($path)
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        $text = [Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
    } elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
        $text = [Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2)
    } elseif ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $text = $utf8.GetString($bytes, 3, $bytes.Length - 3)
    } else {
        $text = $utf8.GetString($bytes)
    }
    $isXml = $text.TrimStart().StartsWith('<?xml')
    $kv = @{}; $cur = ''
    foreach ($line in ($text -split "`r?`n")) {
        if ($line.Length -eq 0) { continue }
        if ($line[0] -eq '[') {
            $e = $line.IndexOf(']')
            if ($e -gt 1) { $cur = $line.Substring(1, $e - 1) }
            continue
        }
        $eq = $line.IndexOf('=')
        if ($eq -le 0) { continue }
        $k = $line.Substring(0, $eq)
        if ($k -notmatch '^[A-Za-z][A-Za-z0-9_]*$') { continue }
        $key = $cur + '|' + $k
        if (-not $kv.ContainsKey($key)) { $kv[$key] = $line.Substring($eq + 1) }
    }
    return @{ kv = $kv; isXml = $isXml }
}

# ---------- pass 0: read + parse ----------
$parsed = New-Object System.Collections.Generic.List[object]
foreach ($f in $files) {
    $rec = [pscustomobject]@{
        Name = $f.BaseName; File = $f.Name; Path = $f.FullName
        Host = ''; Port = ''; Protocol = ''; Description = ''
        UserName = ''; PasswordB64 = ''; Method = ''
        Version = [version]'6.0'; Blob = $null; Status = ''; Plain = ''; Keys = $null
    }
    try {
        $p = Parse-Xsh $f.FullName
        $kv = $p.kv
        $rec.Host       = Kv $kv 'CONNECTION|Host'
        $rec.Port       = Kv $kv 'CONNECTION|Port'
        $rec.Protocol   = Kv $kv 'CONNECTION|Protocol'
        $rec.Description = Kv $kv 'CONNECTION|Description'
        $rec.UserName   = Kv $kv 'CONNECTION:AUTHENTICATION|UserName'
        $rec.PasswordB64 = (Kv $kv 'CONNECTION:AUTHENTICATION|Password').Trim()
        $rec.Method     = Kv $kv 'CONNECTION:AUTHENTICATION|Method'
        $vs = Kv $kv 'SessionInfo|Version'
        $vv = [version]'6.0'
        if ($vs) { [void][version]::TryParse($vs, [ref]$vv) }
        $rec.Version = $vv
        if ($p.isXml) { $rec.Status = 'XML'; $parsed.Add($rec); continue }
        if ($rec.PasswordB64.Length -eq 0) { $rec.Status = 'EMPTY'; $parsed.Add($rec); continue }
        try { $rec.Blob = [Convert]::FromBase64String($rec.PasswordB64) }
        catch { $rec.Status = 'B64ERR'; $parsed.Add($rec); continue }
        if ($rec.Blob.Length -lt 33) { $rec.Status = 'EMPTY'; $parsed.Add($rec); continue }
        $rec.Keys = Build-KeyCandidates $rec.Version
        $parsed.Add($rec)
    } catch {
        $rec.Status = 'PARSE-ERR'
        $parsed.Add($rec)
    }
}

# ---------- pass 1: identity decrypt (T1) ----------
$collected = New-Object System.Collections.Generic.List[string]
foreach ($rec in $parsed) {
    if ($null -eq $rec.Keys) { continue }
    $ctLen  = $rec.Blob.Length - 32
    $ct     = New-Object byte[] $ctLen
    [Array]::Copy($rec.Blob, 0, $ct, 0, $ctLen)
    $tail   = New-Object byte[] 32
    [Array]::Copy($rec.Blob, $ctLen, $tail, 0, 32)
    $tailHex = HexOf $tail
    foreach ($kc in $rec.Keys) {
        $keyBytes = if ($kc.algo -eq 'md5') { Md5Text $kc.text } else { Sha256Text $kc.text }
        $pt = Invoke-Rc4 $keyBytes $ct
        if ((HexOf ($sha.ComputeHash($pt))) -eq $tailHex) {
            $rec.Status = 'OK'
            $rec.Plain  = $utf8.GetString($pt)
            if ($rec.Plain.Length -gt 0) { $collected.Add($rec.Plain) }
            break
        }
    }
    if (-not $rec.Status) { $rec.Status = 'LOCKED' }
}

# ---------- dictionary (T2) ----------
$dictMap = @{}
function Add-Dict([string]$w) {
    if ([string]::IsNullOrEmpty($w)) { return }
    $h = Sha256Hex $w
    if (-not $dictMap.ContainsKey($h)) { $dictMap[$h] = $w }
}
$builtin = @(
    '123456','1234567','12345678','123456789','1234567890','12345','1234','123',
    'qwerty','abc123','password','Password1','P@ssw0rd','P@ssword1','passw0rd',
    'admin','admin123','administrator','root','root123','toor','super',
    'oracle','oracle123','postgres','postgres123','mysql','sysdba','monitor',
    'test','demo','user','guest','centos','ubuntu','redhat',
    'xshell','netsarang','!QAZ2wsx','q1w2e3r4','Q1w2e3r4','system','manager',
    'yxzg-8792','yxzg-123456','yxzg-12345','yxzg-23456','Ayxzg-8792','Ayxzg-8792+','XZxuvQEjQ96f','sereas-8792','Yxzg-8792'
)
$suffixes = @('', '123','1234','12345','123456','123!','123456!','!','@123','#123','@','#','8792','01','001','!@#','2020','2021','2022','2023','2024','2025','2026','a','A','_')
$prefixes = @('', '!','#','@','!@#')
function Add-DictMut([string]$w) {
    if ([string]::IsNullOrEmpty($w)) { return }
    Add-Dict $w
    if ($w.Length -ge 2) { Add-Dict $w.ToUpper(); Add-Dict $w.ToLower() }
    foreach ($s in $suffixes) { Add-Dict ($w + $s) }
    foreach ($p in $prefixes) { Add-Dict ($p + $w) }
    if ($w.Length -ge 2) {
        foreach ($s in @('123','1234','123456','!')) { Add-Dict ($w.ToUpper() + $s) }
        if ($w -match '^[A-Za-z]+') {
            $stem = $Matches[0].TrimEnd('-')
            if ($stem) { foreach ($n in @('8792','123456','123','1234','12345','23456','1357','8793')) { Add-Dict ($stem + '-' + $n) } }
        }
    }
}
foreach ($b in $builtin) { Add-DictMut $b }
foreach ($c in $collected) { Add-DictMut $c }
$dictFileWords = 0
if ($Dict -and (Test-Path $Dict)) {
    foreach ($ln in [IO.File]::ReadAllLines($Dict)) {
        $t = $ln.Trim()
        if ($t -and -not $t.StartsWith('#')) { Add-DictMut $t; $dictFileWords++ }
    }
}
Write-Host ('  dict      : ' + $dictMap.Count + ' hashed candidates' + $(if ($dictFileWords) { ' (+' + $dictFileWords + ' from -Dict)' } else { '' }))

foreach ($rec in $parsed) {
    if ($rec.Status -ne 'LOCKED') { continue }
    $tailHex = HexOf ($rec.Blob[($rec.Blob.Length - 32)..($rec.Blob.Length - 1)])
    if ($dictMap.ContainsKey($tailHex)) {
        $rec.Status = 'DICT'
        $rec.Plain  = $dictMap[$tailHex]
    }
}

# ---------- summary ----------
$cOk     = @($parsed | Where-Object { $_.Status -eq 'OK' }).Count
$cDict   = @($parsed | Where-Object { $_.Status -eq 'DICT' }).Count
$cLocked = @($parsed | Where-Object { $_.Status -eq 'LOCKED' }).Count
$cEmpty  = @($parsed | Where-Object { $_.Status -eq 'EMPTY' }).Count
$cOther  = $parsed.Count - $cOk - $cDict - $cLocked - $cEmpty
Write-Host ''
Write-Host ('  identity  : ' + $shortUser + ' / ' + $sidFull)
Write-Host ('Result      : OK=' + $cOk + '  DICT=' + $cDict + '  LOCKED=' + $cLocked + '  EMPTY=' + $cEmpty + '  OTHER=' + $cOther + '  (total ' + $parsed.Count + ')')

# ---------- rows ----------
$cols = @('Name','Host','Port','Proto','User','Password','Status','Version','Description','File')
$allRows = New-Object System.Collections.Generic.List[object]
foreach ($rec in ($parsed | Sort-Object Name)) {
    $allRows.Add([pscustomobject]@{
        Name = $rec.Name; Host = $rec.Host; Port = $rec.Port; Proto = $rec.Protocol
        User = $rec.UserName; Password = $rec.Plain; Status = $rec.Status
        Version = [string]$rec.Version; Description = $rec.Description; File = $rec.File
    })
}
$tableRows = New-Object System.Collections.Generic.List[object]
foreach ($r in $allRows) {
    $tableRows.Add([pscustomobject]@{
        Name = $r.Name; Host = $r.Host; Port = $r.Port; Proto = $r.Proto
        User = $r.User; Password = $(if ($NoMask) { $r.Password } else { MaskPw $r.Password })
        Status = $r.Status; File = $r.File
    })
}

# ---------- output ----------
if ($Format -eq 'table' -or $Format -eq 'all') {
    Write-Host ''
    ($tableRows | Format-Table -AutoSize | Out-String -Width 240).TrimEnd() | Write-Host
}
$csvPath = $null; $jsonPath = $null; $txtPath = $null
if ($Out) {
    $ext = [IO.Path]::GetExtension($Out).ToLower()
    if ($ext -eq '.json') { $jsonPath = $Out }
    elseif ($ext -eq '.txt') { $txtPath = $Out }
    else { $csvPath = $Out }
} else {
    if ($Format -eq 'csv' -or $Format -eq 'all') { $csvPath = Join-Path (Get-Location).Path 'sessions.csv' }
    if ($Format -eq 'json') { $jsonPath = Join-Path (Get-Location).Path 'sessions.json' }
    if ($Format -eq 'txt')  { $txtPath  = Join-Path (Get-Location).Path 'sessions.txt' }
}
$bomEnc = New-Object Text.UTF8Encoding($true)
if ($csvPath) {
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add(($cols -join ','))
    foreach ($r in $allRows) {
        $fv = @()
        foreach ($c in $cols) { $fv += (CsvField ([string]$r.$c)) }
        $lines.Add(($fv -join ','))
    }
    [IO.File]::WriteAllLines($csvPath, $lines, $bomEnc)
    Write-Host ('CSV         : ' + $csvPath)
}
if ($jsonPath) {
    [IO.File]::WriteAllText($jsonPath, ($allRows | ConvertTo-Json -Depth 3), $bomEnc)
    Write-Host ('JSON        : ' + $jsonPath)
}
if ($txtPath) {
    $sb = New-Object Text.StringBuilder
    foreach ($r in $allRows) {
        [void]$sb.AppendLine(($r.Name + "`t" + $r.Host + "`t" + $r.Port + "`t" + $r.User + "`t" + $r.Password))
    }
    [IO.File]::WriteAllText($txtPath, $sb.ToString(), $bomEnc)
    Write-Host ('TXT         : ' + $txtPath)
}