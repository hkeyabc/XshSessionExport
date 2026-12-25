# build.ps1 - compile src\XshGui.cs into bin\XshSessionExport.exe
# Usage: .\build.ps1   (optional: -Csc <path to csc.exe>)
param([string]$Csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$src = Join-Path $root 'src\XshGui.cs'
$ico = Join-Path $root 'src\XshSessionExport.ico'
$out = Join-Path $root 'bin\XshSessionExport.exe'

if (-not (Test-Path $Csc)) { throw "csc.exe not found: $Csc" }
New-Item -ItemType Directory -Path (Join-Path $root 'bin') -Force | Out-Null

& $Csc /nologo /target:winexe /optimize+ "/win32icon:$ico" "/out:$out" `
    /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll $src
if ($LASTEXITCODE -ne 0) { throw "csc failed, exit $LASTEXITCODE" }

$vi = (Get-Item $out).VersionInfo
Write-Host ("OK: {0}  ({1:N0} bytes, v{2}, {3})" -f $out, (Get-Item $out).Length, $vi.FileVersion, $vi.CompanyName)