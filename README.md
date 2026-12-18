<div align="center">

# 🛠️ TecnoCheck

**The all-in-one toolbox for computer repair shops.**
**A caixa de ferramentas completa para assistências técnicas de informática.**

![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?logo=windows&logoColor=white)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1-5391FE?logo=powershell&logoColor=white)
![WPF](https://img.shields.io/badge/UI-WPF-8A2BE2)
![.NET](https://img.shields.io/badge/engine-.NET%2010-512BD4?logo=dotnet&logoColor=white)
![WinPE](https://img.shields.io/badge/WinPE-Strelec-orange)

[English](#-english) · [Português](#-português)

</div>

---

## 🇺🇸 English

TecnoCheck is a desktop app built for the day-to-day work of a repair shop. One window replaces dozens of scripts, installers and checklists: back up a customer's PC, repair Windows, clean it, test the hardware, install apps and drivers, and hand it back with a report.

### ✨ Features

| | Area | What it does |
|---|---|---|
| 💾 | **Backup & restore** | PC name, printers, certificates, network (IPv4), Outlook (.pst), Chrome/Google, Firefox, Thunderbird, MicroSIP, Wi-Fi and installed programs list. Restores everything on the new Windows. |
| 🔧 | **Repairs** | DISM, SFC, CHKDSK, Windows Update reset, IP/DNS, time sync, print spooler, Microsoft Store, Explorer, temporary profile fix. |
| 🧹 | **Cleanup** | Temp files, update caches, logs and dumps, browser caches, browser notification spam, recycle bin, thumbnails, WinSxS, disk usage explorer. |
| ⚡ | **Performance** | One-click tweaks with undo, power plan, Edge debloat, RAM optimizer. |
| 📦 | **Apps** | Install common apps through winget in one batch, local installers and full Office removal. |
| 🖥️ | **Drivers** | Missing driver scan, Windows Update drivers, offline network driver pack, OEM driver pages. |
| 🌡️ | **Hardware tests** | Stress test (CPU, FPU, cache, RAM, disk, GPU) with live temperatures, fans, throttling and PSU estimate; keyboard, screen, webcam, microphone, speakers, touchpad. |
| ℹ️ | **PC info** | Full system report: Windows & license, CPU, RAM, disks + SMART, BitLocker keys, battery wear, temperatures, network, upgrade tips and warranty lookup. |
| 🛡️ | **DefenderCheck** | Own scan engine (`dcheck.exe`): hashes, YARA rules, heuristics, signatures, IOC lists and quarantine. |
| 💿 | **WinPE mode** | Works from a Strelec boot disk on a Windows that won't start: offline backup, programs list and boot repair. |
| 📋 | **Service history** | Every action is logged per serial number, so the shop knows what was done on each machine. |

### 🚀 Getting started

1. Windows 10 or 11, run as administrator.
2. Put the folder anywhere (USB drive or network share works).
3. Open `TecnoCheck v5.0.exe` or run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\TecnoCheck.ps1
   ```
4. Optional: put installers, LibreHardwareMonitor and network drivers in `C:\00 - Suporte Tecnocheck\Instaladores`.

### 🗂️ Project layout

```
TecnoCheck.ps1              main app (PowerShell + WPF)
TecnoCheck-PE STRELEC.cmd   WinPE helper
dcheck/                     compiled DefenderCheck engine + signature database
DefenderCheck/src/          engine source code (.NET)
launcher/                   small .exe launcher
testes/                     automated tests
```

---

## 🇧🇷 Português

O TecnoCheck é um app de desktop feito para o dia a dia de uma assistência técnica. Uma só janela substitui dezenas de scripts, instaladores e checklists: faz o backup do PC do cliente, repara o Windows, limpa, testa o hardware, instala programas e drivers e entrega com relatório.

### ✨ Funcionalidades

| | Área | O que faz |
|---|---|---|
| 💾 | **Backup e restauração** | Nome do PC, impressoras, certificados, rede (IPv4), Outlook (.pst), Chrome/Google, Firefox, Thunderbird, MicroSIP, Wi-Fi e lista de programas. Restaura tudo no Windows novo. |
| 🔧 | **Reparos** | DISM, SFC, CHKDSK, reparo do Windows Update, IP/DNS, data e hora, spooler de impressão, Microsoft Store, Explorer e perfil temporário. |
| 🧹 | **Limpeza** | Temporários, caches de atualização, logs e despejos, cache e notificações de propaganda dos navegadores, lixeira, miniaturas, WinSxS e explorador de espaço em disco. |
| ⚡ | **Desempenho** | Ajustes com um clique e opção de desfazer, plano de energia, debloat do Edge e otimizador de memória. |
| 📦 | **Apps** | Instala os programas mais usados pelo winget em lote, instaladores locais e remoção completa do Office. |
| 🖥️ | **Drivers** | Busca de drivers faltando, drivers pelo Windows Update, pacote offline de rede e páginas dos fabricantes. |
| 🌡️ | **Testes de hardware** | Teste de estresse (CPU, FPU, cache, RAM, disco, GPU) com temperaturas ao vivo, ventoinhas, throttling e fonte recomendada; teclado, tela, webcam, microfone, som e touchpad. |
| ℹ️ | **Informações do PC** | Relatório completo: Windows e licença, processador, memória, discos + SMART, chaves do BitLocker, desgaste da bateria, temperaturas, rede, dicas de upgrade e consulta de garantia. |
| 🛡️ | **DefenderCheck** | Motor de varredura próprio (`dcheck.exe`): hashes, regras YARA, heurísticas, assinaturas, listas de IOC e quarentena. |
| 💿 | **Modo WinPE** | Roda pelo pendrive do Strelec num Windows que não liga: backup offline, lista de programas e reparo da inicialização. |
| 📋 | **Histórico** | Cada ação fica registrada pelo número de série, então a loja sabe o que foi feito em cada máquina. |

### 🚀 Como usar

1. Windows 10 ou 11, como administrador.
2. Coloque a pasta onde quiser (pendrive ou pasta de rede funcionam).
3. Abra o `TecnoCheck v5.0.exe` ou rode:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\TecnoCheck.ps1
   ```
4. Opcional: coloque instaladores, LibreHardwareMonitor e drivers de rede em `C:\00 - Suporte Tecnocheck\Instaladores`.

---

<div align="center">
Feito para a bancada / Made for the workbench · TecnoCheck
</div>
