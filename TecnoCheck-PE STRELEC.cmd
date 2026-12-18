@echo off
rem ====================================================================
rem  TECNOCHECK - Modo WinPE (Strelec)
rem  Versao em texto (cmd), sem .NET e sem PowerShell: roda em qualquer WinPE.
rem  Reparos e backup do Windows do cliente, que fica OFFLINE em outra letra.
rem  (arquivo so com caracteres sem acento, para nao quebrar no cmd do WinPE)
rem ====================================================================
setlocal EnableExtensions EnableDelayedExpansion
title TECNOCHECK - Modo WinPE
color 1F
mode con: cols=100 lines=40 >nul 2>&1
set "WIN="
set "ROOT="
set "LOG=%TEMP%\TecnoCheck-PE.txt"
set "LETRAS=C D E F G H I J K L M N O P Q R S T U V W Y Z"
call :escolher

:menu
cls
echo.
echo   ==========================================================================
echo     TECNOCHECK  -  Reparos e backup pelo WinPE (Strelec)
echo   ==========================================================================
if defined WIN (
    echo     Windows do cliente : %WIN%   usuarios: !USUARIOS!
    echo     Pasta de backup    : %ROOT%
) else (
    echo     Windows do cliente : NENHUM ENCONTRADO - use a opcao 1
)
echo   --------------------------------------------------------------------------
echo     1  Trocar o Windows do cliente
echo.
echo     REPAROS (OFFLINE)
echo     2  SFC offline (arquivos de sistema)
echo     3  DISM offline RestoreHealth (usa install.wim/esd de pen drive ou ISO)
echo     4  Desfazer atualizacoes pendentes (loop em "configurando atualizacoes")
echo     5  Refazer a inicializacao (BCDBOOT)
echo     6  CHKDSK no disco do cliente
echo.
echo     BACKUP (antes de formatar)
echo     7  Backup offline: Pasta Google, Firefox, Thunderbird, MicroSIP e .pst
echo     8  Lista de programas instalados (com os importantes em destaque)
echo     9  Abrir a pasta de backup
echo.
echo     0  Sair
echo   ==========================================================================
set "op="
set /p "op=    Escolha uma opcao: "
if "%op%"=="0" goto fim
if "%op%"=="1" call :escolher
if not defined WIN if not "%op%"=="1" ( echo. & echo     Escolha o Windows do cliente primeiro ^(opcao 1^). & pause & goto menu )
if "%op%"=="2" call :sfc
if "%op%"=="3" call :dism
if "%op%"=="4" call :revert
if "%op%"=="5" call :bcd
if "%op%"=="6" call :chk
if "%op%"=="7" call :backup
if "%op%"=="8" call :progs
if "%op%"=="9" start "" explorer "%ROOT%"
goto menu

:fim
endlocal
exit /b 0

rem --------------------------------------------------------------------
:log
echo     %*
if defined LOG >>"%LOG%" echo [%date% %time:~0,8%] %*
exit /b 0

rem --------------------------------------------------------------------
rem  Procura Windows em todas as letras (menos a do WinPE) e deixa escolher.
:escolher
cls
echo.
echo   Procurando o Windows do cliente nos discos...
echo.
set /a n=0
for %%L in (%LETRAS%) do (
    if /i not "%%L:"=="%SystemDrive%" if exist "%%L:\Windows\System32\config\SOFTWARE" (
        set /a n+=1
        set "w!n!=%%L:"
        set "u="
        for /d %%U in ("%%L:\Users\*") do if exist "%%U\NTUSER.DAT" set "u=!u! %%~nxU"
        echo     !n!  %%L:    usuarios:!u!
    )
)
if %n%==0 (
    echo     Nenhum Windows encontrado. Confira se o disco do cliente aparece no Strelec.
    set "WIN="
    pause
    exit /b 0
)
set "esc=1"
if %n% GTR 1 (
    echo.
    set /p "esc=    Numero do Windows do cliente [1]: "
)
call set "WIN=%%w%esc%%%"
if not defined WIN ( echo     Opcao invalida. & pause & goto escolher )
set "ROOT=%WIN%\00 - Suporte Tecnocheck"
if not exist "%ROOT%\Logs" mkdir "%ROOT%\Logs" >nul 2>&1
set "LOG=%ROOT%\Logs\WinPE.txt"
set "USUARIOS="
set /a NU=0
for /d %%U in ("%WIN%\Users\*") do if exist "%%U\NTUSER.DAT" if /i not "%%~nxU"=="Default" if /i not "%%~nxU"=="Public" (
    set "USUARIOS=!USUARIOS! %%~nxU"
    set /a NU+=1
)
>>"%LOG%" echo.
>>"%LOG%" echo ===== WinPE  ^|  %date% %time:~0,8%  ^|  Windows do cliente %WIN% =====
exit /b 0

rem --------------------------------------------------------------------
:sfc
cls
call :log === SFC offline no Windows %WIN% ===
sfc /scannow /offbootdir=%WIN%\ /offwindir=%WIN%\Windows
set "rc=!errorlevel!"
call :log SFC terminou com codigo !rc!
pause
exit /b 0

rem --------------------------------------------------------------------
:dism
cls
call :log === DISM offline RestoreHealth no Windows %WIN% ===
set "FONTE="
set "TIPO="
for %%L in (%LETRAS%) do if not defined FONTE if /i not "%%L:"=="%WIN%" (
    for %%F in ("sources\install.wim" "sources\install.esd" "x64\sources\install.wim" "x64\sources\install.esd") do if not defined FONTE if exist "%%L:\%%~F" (
        set "FONTE=%%L:\%%~F"
        set "TIPO=WIM"
        if /i "%%~xF"==".esd" set "TIPO=ESD"
    )
)
set "SRC="
if defined FONTE (
    echo     Fonte encontrada: !FONTE!
    echo     Edicoes dentro dela:
    dism /Get-WimInfo /WimFile:"!FONTE!" | findstr /i /c:"Index" /c:"Indice" /c:"Name" /c:"Nome"
    set "IDX=1"
    set /p "IDX=    Indice da MESMA edicao do cliente (ex.: Pro, Home) [1]: "
    set "SRC=/Source:!TIPO!:!FONTE!:!IDX! /LimitAccess"
) else (
    echo     AVISO: nenhum install.wim/esd encontrado. Monte a ISO do Windows ou ligue o pen drive
    echo     de instalacao para o DISM ter de onde copiar os arquivos. Tentando sem fonte...
)
mkdir "%WIN%\TecnoCheckScratch" >nul 2>&1
dism /Image:%WIN%\ /Cleanup-Image /RestoreHealth /ScratchDir:"%WIN%\TecnoCheckScratch" !SRC!
set "rc=!errorlevel!"
rd /s /q "%WIN%\TecnoCheckScratch" >nul 2>&1
call :log DISM terminou com codigo !rc!
pause
exit /b 0

rem --------------------------------------------------------------------
:revert
cls
call :log === Desfazer atualizacoes pendentes no Windows %WIN% ===
mkdir "%WIN%\TecnoCheckScratch" >nul 2>&1
dism /Image:%WIN%\ /Cleanup-Image /RevertPendingActions /ScratchDir:"%WIN%\TecnoCheckScratch"
set "rc=!errorlevel!"
rd /s /q "%WIN%\TecnoCheckScratch" >nul 2>&1
call :log RevertPendingActions terminou com codigo !rc!
echo     Reinicie no Windows do cliente: a primeira inicializacao pode demorar.
pause
exit /b 0

rem --------------------------------------------------------------------
rem  BCDBOOT: grava na particao de inicializacao do MESMO disco do Windows do cliente.
rem  O tecnico confirma disco e particao vendo as listas do diskpart (nunca o pen drive).
:bcd
cls
set "DP=%TEMP%\tc-dp.txt"
echo   === Refazer a inicializacao (BCDBOOT) do Windows %WIN% ===
echo.
echo   O Windows do cliente esta neste disco (procure a linha com * em "Disk ###"):
> "%DP%" echo select volume %WIN:~0,1%
>>"%DP%" echo detail volume
diskpart /s "%DP%" | findstr /i /c:"Disk" /c:"Disco" /c:"---"
echo.
echo   Todos os discos (coluna Gpt com * = disco GPT = modo UEFI):
> "%DP%" echo list disk
diskpart /s "%DP%" | findstr /i /c:"Disk" /c:"Disco" /c:"---"
echo.
set "DISCO="
set /p "DISCO=    Numero do disco do CLIENTE (o mesmo de cima, NAO o pen drive): "
if not defined DISCO exit /b 0
> "%DP%" echo select disk %DISCO%
>>"%DP%" echo list partition
diskpart /s "%DP%" | findstr /i /c:"Partition" /c:"Particao" /c:"Partic" /c:"---"
echo.
echo   UEFI: escolha a particao "System"/"Sistema" (EFI, uns 100 a 500 MB).
echo   BIOS: escolha a "Reservada pelo Sistema" (uns 50 a 600 MB) ou, se nao houver, a do proprio Windows.
set "PART="
set /p "PART=    Numero da particao de inicializacao: "
if not defined PART exit /b 0
set "MODO="
set /p "MODO=    Modo do PC: 1 = UEFI (disco GPT)   2 = BIOS/Legacy (disco MBR): "
set "FW="
if "%MODO%"=="1" set "FW=UEFI"
if "%MODO%"=="2" set "FW=BIOS"
if not defined FW ( echo     Modo invalido. & pause & exit /b 0 )
set "LT="
for %%L in (S T U V W Y Z R Q P) do if not defined LT if not exist "%%L:\" set "LT=%%L"
echo.
echo     Vai gravar os arquivos de boot de %WIN%\Windows em:
echo        disco %DISCO%, particao %PART%  (letra temporaria %LT%:), modo %FW%
set "ok="
set /p "ok=    Confere que e o disco do CLIENTE? (S/N): "
if /i not "%ok%"=="S" exit /b 0
call :log === BCDBOOT: %WIN% para disco %DISCO% particao %PART% modo %FW% ===
> "%DP%" echo select disk %DISCO%
>>"%DP%" echo select partition %PART%
>>"%DP%" echo assign letter=%LT%
if "%FW%"=="BIOS" >>"%DP%" echo active
diskpart /s "%DP%" >nul
if not exist "%LT%:\" ( call :log ERRO: nao deu para dar a letra %LT%: a particao. Confira os numeros. & pause & exit /b 0 )
bcdboot %WIN%\Windows /s %LT%: /f %FW%
set "rc=!errorlevel!"
> "%DP%" echo select disk %DISCO%
>>"%DP%" echo select partition %PART%
>>"%DP%" echo remove letter=%LT%
diskpart /s "%DP%" >nul
if "!rc!"=="0" ( call :log OK: inicializacao recriada. Tire o pen drive e ligue no modo %FW% da BIOS. ) else ( call :log ERRO: BCDBOOT terminou com codigo !rc! )
pause
exit /b 0

rem --------------------------------------------------------------------
:chk
cls
echo   1 = CHKDSK /f  (corrige erros do sistema de arquivos, rapido)
echo   2 = CHKDSK /r  (procura setores ruins, demora bastante)
set "t=1"
set /p "t=    Escolha [1]: "
set "P=/f"
if "%t%"=="2" set "P=/r"
call :log === CHKDSK %P% em %WIN% ===
chkdsk %WIN% %P% /x
set "rc=!errorlevel!"
call :log CHKDSK terminou com codigo !rc!
pause
exit /b 0

rem --------------------------------------------------------------------
rem  Backup offline: mesmas pastas do backup do TecnoCheck (o Restaurar le direto).
rem  Varios usuarios: cada um ganha pastas com o proprio nome.
:backup
cls
call :log === Backup offline do Windows %WIN% para %ROOT% ===
if not exist "%ROOT%" mkdir "%ROOT%"
set /a ERR=0
for /d %%U in ("%WIN%\Users\*") do if exist "%%U\NTUSER.DAT" if /i not "%%~nxU"=="Default" if /i not "%%~nxU"=="Public" call :bkuser "%%U" "%%~nxU"
if %NU%==0 (
    call :log AVISO: nenhum usuario encontrado em %WIN%\Users.
) else if %ERR%==0 (
    call :log OK: backup offline concluido em %ROOT%
) else (
    call :log ERRO: backup offline INCOMPLETO, %ERR% falhas. Veja as mensagens acima antes de formatar.
)
echo     AVISO: senhas salvas no Chrome/Edge nao funcionam em outra instalacao (criptografia do Windows).
echo     As do Firefox vem junto. Exporte as do Chrome pelo navegador quando der.
pause
exit /b 0

:bkuser
set "UP=%~1"
set "UN=%~2"
set "SUF="
if %NU% GTR 1 set "SUF= - %UN%"
call :log --- Usuario %UN% ---
set "XD=Cache "Code Cache" GPUCache GrShaderCache ShaderCache DawnCache Crashpad DriveFS OptGuideOnDeviceModel"
call :rc "%UP%\AppData\Local\Google" "%ROOT%\07 - Pasta Google%SUF%" "Pasta Google"
set "XD=Cache cache2 startupCache thumbnails "Crash Reports" "Pending Pings" minidumps saved-telemetry-pings"
call :rc "%UP%\AppData\Roaming\Mozilla\Firefox" "%ROOT%\09 - Firefox%SUF%" "Firefox"
set "XD=Cache cache2 "Crash Reports" minidumps startupCache"
call :rc "%UP%\AppData\Roaming\Thunderbird" "%ROOT%\10 - Thunderbird%SUF%" "Thunderbird"
set "XD="
call :rc "%UP%\AppData\Roaming\MicroSIP" "%ROOT%\11 - MicroSIP%SUF%" "MicroSIP"
set "PSTDIR=%ROOT%\06 - Outlook%SUF%\Arquivos PST"
for /f "delims=" %%F in ('dir /s /b /a-d "%UP%\*.pst" 2^>nul ^| findstr /v /i /l /c:"AppData\\Local\\Temp"') do (
    call :pst "%%F"
)
exit /b 0

rem  Mantem as subpastas de origem: nomes iguais nao se misturam e repetir o backup atualiza a copia.
rem  Nada de nome de arquivo dentro de parenteses: um ")" no nome fecharia o bloco.
:pst
set "DST=%PSTDIR%%~p1%~nx1"
for %%D in ("%DST%") do if "%%~zD %%~tD"=="%~z1 %~t1" goto pstja
if not exist "%PSTDIR%%~p1" mkdir "%PSTDIR%%~p1"
call :log Copiando %~nx1 ...
copy /y "%~1" "%DST%.novo" >nul
if errorlevel 1 goto psterr
move /y "%DST%.novo" "%DST%" >nul
if errorlevel 1 goto psterr
exit /b 0
:pstja
call :log OK: %~nx1 ja estava no backup
exit /b 0
:psterr
set /a ERR+=1
call :log ERRO: nao deu para copiar %~nx1
del "%DST%.novo" >nul 2>&1
exit /b 0

:rc
if not exist "%~1" exit /b 0
call :log Copiando %~3 ...
if defined XD (
    robocopy "%~1" "%~2" /E /COPY:DAT /DCOPY:DAT /R:1 /W:1 /XJ /NP /NFL /NDL /NJH /XD %XD%
) else (
    robocopy "%~1" "%~2" /E /COPY:DAT /DCOPY:DAT /R:1 /W:1 /XJ /NP /NFL /NDL /NJH
)
if errorlevel 8 ( set /a ERR+=1 & call :log ERRO: falha ao copiar %~3 ) else ( call :log OK: %~3 )
exit /b 0

rem --------------------------------------------------------------------
rem  Lista de programas: carrega o registro do Windows do cliente em HKLM\TC_SOFT e le o Uninstall.
:progs
cls
call :log === Programas instalados no Windows %WIN% ===
set "OUT=%ROOT%\13 - Programas instalados"
if not exist "%OUT%" mkdir "%OUT%"
set "T1=%TEMP%\tc-progs.txt"
set "T2=%TEMP%\tc-progs-ord.txt"
set "T3=%TEMP%\tc-imp.txt"
set "KW=%TEMP%\tc-kw.txt"
del "%T1%" "%T2%" "%T3%" >nul 2>&1
reg load HKLM\TC_SOFT "%WIN%\Windows\System32\config\SOFTWARE" >nul
if errorlevel 1 ( call :log ERRO: nao deu para abrir o registro do Windows do cliente. & pause & exit /b 0 )
for %%K in ("HKLM\TC_SOFT\Microsoft\Windows\CurrentVersion\Uninstall" "HKLM\TC_SOFT\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall") do (
    for /f "tokens=2,*" %%a in ('reg query %%K /s /v DisplayName 2^>nul ^| findstr /i /c:"DisplayName"') do >>"%T1%" echo %%b
)
reg unload HKLM\TC_SOFT >nul
if not exist "%T1%" ( call :log AVISO: nenhum programa encontrado. & pause & exit /b 0 )
sort "%T1%" /o "%T2%"
(
for %%W in (AutoCAD Revit "Civil 3D" Inventor "3ds Max" SketchUp Lumion V-Ray Enscape Twinmotion ArchiCAD SolidWorks Rhino Promob TQS Eberick AltoQi QiBuilder Cype ZWCAD BricsCAD) do echo %%~W
for %%W in (CorelDRAW Corel Adobe Photoshop Illustrator InDesign Premiere "After Effects" Lightroom Acrobat Affinity) do echo %%~W
for %%W in ("Microsoft Office" "Microsoft 365" "Office 16" LibreOffice "WPS Office" Project Visio) do echo %%~W
for %%W in (Dominio Questor Alterdata Contmatic Prosoft Fortes TOTVS Protheus Receitanet IRPF SPED eSocial "Conectividade Social" QuickBooks Emissor) do echo %%~W
for %%W in (SafeNet SafeSign Starsign Gemalto Watchdata ePass Token Warsaw "Web PKI") do echo %%~W
for %%W in (AnyDesk TeamViewer RustDesk MicroSIP Zoom Teams WhatsApp Skype Thunderbird) do echo %%~W
for %%W in (WinRAR 7-Zip "Google Chrome" Firefox Dropbox "Google Drive" Kaspersky Avast ESET Norton McAfee Bitdefender) do echo %%~W
) > "%KW%"
findstr /i /l /g:"%KW%" "%T2%" > "%T3%"
set "ARQ=%OUT%\Programas instalados.txt"
> "%ARQ%" echo PROGRAMAS INSTALADOS - Windows %WIN% (lido pelo WinPE) - %date% %time:~0,5%
>>"%ARQ%" echo.
>>"%ARQ%" echo ================ PROGRAMAS IMPORTANTES (reinstalar / pedir licenca ao cliente) ================
type "%T3%" >> "%ARQ%"
>>"%ARQ%" echo.
>>"%ARQ%" echo ================ LISTA COMPLETA ================
type "%T2%" >> "%ARQ%"
rem Importantes.csv: usado pelo "Conferir programas" do TecnoCheck depois de formatar
> "%OUT%\Importantes.csv" echo "Categoria";"Nome";"Versao";"Fabricante"
for /f "usebackq delims=" %%L in ("%T3%") do >>"%OUT%\Importantes.csv" echo "Importantes";"%%L";"";""
echo.
echo     PROGRAMAS IMPORTANTES:
type "%T3%"
call :log OK: lista salva em %ARQ%
pause
exit /b 0
