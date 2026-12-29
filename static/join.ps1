# Joins this Windows computer to swaipi. Installs only for the current user; needs no administrator.
#   uninstall:  powershell -ExecutionPolicy Bypass -File $HOME\.local\share\swaipi\uninstall.ps1
& {
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$Site = '@SITE@'; $Code = '@CODE@'
$D = "$env:USERPROFILE\.local\share\swaipi"; $S = "$env:USERPROFILE\.config\swaipi-agent"; $Run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (Test-Path "$S\link.json") { throw "This computer has already joined. To start over, run: powershell -ExecutionPolicy Bypass -File $D\uninstall.ps1" }
$Py = $null
foreach ($c in @(@('py', '-3'), @('python'), @('python3'))) {
  try {
    $a = @($c | Select-Object -Skip 1) + @('-c', 'import sys; print(sys.executable if sys.version_info >= (3, 9) else str())')
    $x = & $c[0] @a 2>$null
    if ($LASTEXITCODE -eq 0 -and $x -and (Test-Path "$x")) { $Py = "$x"; break }
  } catch {}
}
if (-not $Py) { throw 'Python 3.9 or newer is missing. Install it with: winget install Python.Python.3.13   then open a new window and run this again.' }
$W = Join-Path (Split-Path $Py) 'pythonw.exe'; if (-not (Test-Path $W)) { throw "pythonw.exe is missing next to $Py" }
if (-not (Get-Command claude -ErrorAction SilentlyContinue) -and -not (Test-Path "$env:USERPROFILE\.local\bin\claude.exe")) {
  Write-Host 'Installing Claude Code from claude.ai ...'; Invoke-RestMethod https://claude.ai/install.ps1 | Invoke-Expression
}
New-Item -ItemType Directory -Force $D, $S, "$env:USERPROFILE\claude-work" | Out-Null
Invoke-WebRequest -UseBasicParsing "$Site/join/$Code/agent.py" -OutFile "$D\agent.py"
$Token = (Invoke-RestMethod -Method Post "$Site/join/$Code").Trim()
if ($Token.Length -lt 40) { throw 'The code was not accepted.' }
[IO.File]::WriteAllText("$S\link.json", (@{host = '@HOST@'; port = [int]'@PORT@'; token = $Token} | ConvertTo-Json -Compress))
[IO.File]::WriteAllText("$D\uninstall.ps1", @'
# Removes swaipi from this computer. Sessions, conversations and sign-ins stay.
Remove-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' 'swaipi-agent' -ErrorAction SilentlyContinue
Remove-Item "$env:USERPROFILE\.config\swaipi-agent\link.json" -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -like '*swaipi\agent.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Remove-Item -Recurse -Force "$env:USERPROFILE\.local\share\swaipi"
Write-Host 'Removed. Remove the computer in the site too (Connections).'
'@)
Set-ItemProperty $Run 'swaipi-agent' "`"$W`" -I -X utf8 `"$D\agent.py`" keep"
if (-not $env:CW_NO_START) { Start-Process $W -ArgumentList '-I', '-X', 'utf8', "`"$D\agent.py`"", 'keep' }
Write-Host 'OK: this computer has joined. It appears in the site within a few seconds.'
}
