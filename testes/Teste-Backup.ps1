# Teste do backup offline: roda o codigo real do TecnoCheck.ps1 num "cliente" falso.
# Uso: powershell -ExecutionPolicy Bypass -File testes\Teste-Backup.ps1   (codigo de saida 0 = tudo certo)
$ErrorActionPreference = 'Stop'
$app = Join-Path (Split-Path -Parent $PSScriptRoot) 'TecnoCheck.ps1'
$tk = $null; $er = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($app, [ref]$tk, [ref]$er)
function Get-Texto([string]$alvo) {
    $a = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $alvo }, $true)
    if (-not $a) { throw "não achei $alvo no TecnoCheck.ps1" }
    return $a.Right.Expression.Value
}
$falhas = 0
function Confere([string]$nome, [bool]$ok) {
    Write-Host ($(if ($ok) { '[OK]    ' } else { '[FALHA] ' }) + $nome)
    if (-not $ok) { $script:falhas++ }
}
function Invoke-Backup {
    $q = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
    $oemEnc = [System.Text.Encoding]::GetEncoding(850)
    $corpo = (Get-Texto '$script:repairBodies.btnPeBackup').Replace('{WIN}', $win).Replace('{ROOT}', $root)
    & ([scriptblock]::Create((Get-Texto '$script:repairPrefix') + "`r`n" + $corpo)) | Out-Null
    return $q.ToArray()
}

# fora do TEMP: o app ignora os .pst que estao la
$base = Join-Path $env:USERPROFILE ('tc-teste-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$win = Join-Path $base 'win'; $root = Join-Path $base 'backup'
try {
    $u = Join-Path $win 'Users\Cliente'
    $a = Join-Path $u 'Documents\Arquivos do Outlook'; $b = Join-Path $u 'Documents\Antigo'; $g = Join-Path $u 'AppData\Local\Google\Chrome\User Data\Default'
    foreach ($d in $a, $b, $g) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    Set-Content (Join-Path $u 'NTUSER.DAT') 'x'
    Set-Content (Join-Path $a 'Outlook.pst') 'e-mails de agora'
    Set-Content (Join-Path $b 'Outlook.pst') 'e-mails antigos, outro arquivo'
    Set-Content (Join-Path $g 'Bookmarks') 'favoritos'
    $pst = Join-Path $root '06 - Outlook\Arquivos PST'

    $log = Invoke-Backup
    $txt = @(Get-ChildItem $pst -Recurse -Filter '*.pst' | ForEach-Object { (Get-Content $_.FullName -Raw).Trim() } | Sort-Object)
    Confere 'dois .pst com o mesmo nome: os dois foram salvos' (($txt -join '|') -eq 'e-mails antigos, outro arquivo|e-mails de agora')
    Confere 'favoritos do Chrome copiados' ((Get-ChildItem $root -Recurse -Filter 'Bookmarks').Count -eq 1)
    Confere 'termina em OK' ($log[-2] -like 'OK: backup offline*')

    $log = Invoke-Backup
    Confere 'repetir o backup não duplica' (@(Get-ChildItem $pst -Recurse -Filter '*.pst').Count -eq 2)

    Set-Content (Join-Path $a 'Outlook.pst') 'e-mails de agora, com um novo'
    $null = Invoke-Backup
    Confere 'repetir depois de mudar: fica só a versão nova' ((Get-ChildItem $pst -Recurse -Filter '*.pst' | Where-Object { $_.DirectoryName -like '*Arquivos do Outlook' } | Get-Content) -eq 'e-mails de agora, com um novo' -and @(Get-ChildItem $pst -Recurse -Filter '*.pst').Count -eq 2)

    Set-Content (Join-Path $a 'Outlook.pst') 'mudou de novo, mas está preso'
    $preso = [IO.File]::Open((Join-Path $a 'Outlook.pst'), 'Open', 'ReadWrite', 'None')
    try { $log = Invoke-Backup } finally { $preso.Dispose() }
    Confere 'arquivo preso: termina avisando que está INCOMPLETO' (@($log -like 'ERRO: backup offline INCOMPLETO, 1 falha*').Count -eq 1 -and @($log -like 'OK: backup offline*').Count -eq 0)
    Confere 'arquivo preso: o backup anterior continua lá' (@(Get-ChildItem $pst -Recurse -Filter '*.pst').Count -eq 2)

    # a rotina :pst de verdade do .cmd do WinPE
    $cmd = [IO.File]::ReadAllLines((Join-Path (Split-Path -Parent $PSScriptRoot) 'TecnoCheck-PE STRELEC.cmd'))
    $i = [array]::IndexOf($cmd, ':pst'); $f = [array]::IndexOf($cmd, ':rc')
    $pc = Join-Path $base 'cmd'; $p1 = Join-Path $b 'Outlook (1).pst'; Set-Content $p1 'um'
    $linhas = @('@echo off', 'setlocal EnableExtensions EnableDelayedExpansion', 'set /a ERR=0', "set ""PSTDIR=$pc""", "call :pst ""$p1""", "call :pst ""$(Join-Path $b 'Outlook.pst')""", "call :pst ""$p1""", 'echo FIM %ERR%', 'exit /b 0', ':log', 'echo %*', 'exit /b 0') + $cmd[$i..($f - 1)]
    [IO.File]::WriteAllLines("$base\t.cmd", $linhas, [Text.Encoding]::Default)
    $o = @(cmd.exe /c "$base\t.cmd")
    Confere '.cmd: nome com parênteses não para o backup' ($o -contains 'FIM 0' -and @(Get-ChildItem $pc -Recurse -Filter '*.pst').Count -eq 2)
    Set-Content $p1 'um, com e-mails novos'; $null = cmd.exe /c "$base\t.cmd"
    Confere '.cmd: repetir depois de mudar fica com a versão nova' ((Get-ChildItem $pc -Recurse -Filter 'Outlook (1).pst' | Get-Content) -eq 'um, com e-mails novos')
} finally { Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host $(if ($falhas) { "$falhas falha(s)" } else { 'Tudo certo.' })
exit $falhas
