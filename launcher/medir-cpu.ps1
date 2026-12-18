# Mede o uso de processador do app parado (copia sem pedir admin). Uso: .\medir-cpu.ps1 [segundos]
param([int]$Seg = 10)
$src = Join-Path (Split-Path -Parent $PSScriptRoot) 'TecnoCheck.ps1'
$tmp = Join-Path $PSScriptRoot '_medir.ps1'
$t = [IO.File]::ReadAllText($src)
$t = $t.Replace('if (-not $principal.IsInRole(', 'if ($false -and -not $principal.IsInRole(')
$t = $t.Replace('        try { Show-PcHistory $false } catch { }', '')
$t = $t.Replace('[void]$win.ShowDialog()', '$win.Width=1600; $win.Height=880; [void]$win.ShowDialog()')
[IO.File]::WriteAllText($tmp, $t, (New-Object Text.UTF8Encoding($true)))
$p = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', "`"$tmp`"" -PassThru
Start-Sleep -Seconds 14
$p.Refresh(); $a = $p.TotalProcessorTime
Start-Sleep -Seconds $Seg
$p.Refresh(); $b = $p.TotalProcessorTime
$mem = [int]($p.WorkingSet64 / 1MB)
try { $p.Kill() } catch { }
Remove-Item $tmp -ErrorAction SilentlyContinue
'CPU parado: {0:N0}% de 1 nucleo | memoria: {1} MB' -f (($b - $a).TotalSeconds / $Seg * 100), $mem
