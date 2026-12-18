# Gera o "TecnoCheck v4.5.exe" (na pasta acima) com o icone TecnoCheck.ico. Usa o compilador C# que vem no Windows.
$aqui = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc = Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
& $csc /nologo /target:winexe /platform:anycpu /optimize+ `
    "/win32icon:$aqui\TecnoCheck.ico" "/out:$aqui\..\TecnoCheck v4.5.exe" "$aqui\TecnoCheckLauncher.cs"
