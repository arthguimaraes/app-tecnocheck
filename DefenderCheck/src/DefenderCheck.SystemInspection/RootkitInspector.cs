using System.Runtime.InteropServices;
using System.Text;
using DefenderCheck.Analysis.Pe;
using DefenderCheck.Analysis.Signatures;
using DefenderCheck.Core.Interop;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Security;
using DefenderCheck.SystemInspection.Native;
using Microsoft.Win32;

namespace DefenderCheck.SystemInspection;

/// <summary>
/// Detecção de ameaças ocultas por comparação entre visões independentes do sistema ("cross-view"):
/// processos (Toolhelp × NtQuerySystemInformation × varredura de PIDs), serviços (SCM × Registro),
/// arquivos (API Win32 × tabela MFT do NTFS), drivers carregados × arquivos no disco, integridade
/// de binários críticos do Windows, ganchos (hooks) na ntdll e configuração de boot.
/// Quando um resultado não pode ser confirmado, é reportado como INCONCLUSIVO — nunca como detecção.
/// </summary>
public sealed class RootkitInspector
{
    private const string Module = "Rootkit";

    private static readonly string[] CriticalBinaries =
    {
        @"System32\ntoskrnl.exe", @"System32\hal.dll", @"System32\ntdll.dll", @"System32\kernel32.dll", @"System32\KernelBase.dll",
        @"System32\user32.dll", @"System32\advapi32.dll", @"System32\ws2_32.dll", @"System32\lsass.exe", @"System32\winlogon.exe",
        @"System32\services.exe", @"System32\svchost.exe", @"System32\csrss.exe", @"System32\smss.exe", @"System32\wininit.exe",
        @"System32\userinit.exe", @"System32\winload.exe", @"System32\ci.dll", @"System32\drivers\ntfs.sys", @"System32\drivers\tcpip.sys",
        @"System32\drivers\ndis.sys", @"System32\drivers\disk.sys", @"System32\drivers\volmgr.sys", @"System32\drivers\classpnp.sys",
        @"System32\drivers\fltmgr.sys", @"System32\drivers\afd.sys", @"System32\drivers\ksecdd.sys", @"System32\drivers\cng.sys",
        @"explorer.exe", @"System32\cmd.exe", @"System32\WindowsPowerShell\v1.0\powershell.exe"
    };

    public InspectionResult Inspect(CancellationToken ct)
    {
        var res = new InspectionResult();
        bool admin = Privileges.IsElevated;
        if (!admin)
            res.Limitations.Add("Módulo de rootkits executado sem privilégios de administrador: verificações de MFT, TaskCache e parte dos drivers ficam inconclusivas.");

        Run(res, "Processos ocultos", () => HiddenProcesses(res, ct));
        Run(res, "Serviços ocultos", () => HiddenServices(res));
        Run(res, "Drivers carregados", () => LoadedDrivers(res, ct));
        Run(res, "Integridade de binários críticos", () => CriticalFiles(res, ct));
        Run(res, "Ganchos na ntdll", () => NtdllHooks(res));
        Run(res, "Configuração de boot", () => BootConfig(res));
        Run(res, "Arquivos ocultos (MFT × Win32)", () => HiddenFiles(res, admin, ct));
        return res;
    }

    private static void Run(InspectionResult res, string name, Action a)
    {
        try { a(); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { res.Check(Module, name, CheckStatus.Inconclusive, $"{ex.GetType().Name}: {ex.Message}"); }
    }

    // ------------------------------------------------------------ processos

    private static void HiddenProcesses(InspectionResult res, CancellationToken ct)
    {
        var toolhelp = ProcessInspector.Snapshot().Select(p => p.Pid).ToHashSet();
        var ntq = NtQueryPids();
        var candidates = new List<int>();
        int maxPid = Math.Max(0x40000, toolhelp.Concat(ntq).DefaultIfEmpty(0).Max() + 0x10000);
        for (int pid = 8; pid <= maxPid; pid += 4)
        {
            if ((pid & 0xFFF) == 0) ct.ThrowIfCancellationRequested();
            if (toolhelp.Contains(pid) || ntq.Contains(pid)) continue;
            using var h = SysNative.OpenProcess(SysNative.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
            if (h.IsInvalid) continue;
            if (SysNative.GetExitCodeProcess(h, out uint code) && code == SysNative.STILL_ACTIVE) candidates.Add(pid);
        }
        // Reconfirmação (evita processos criados durante a varredura)
        var toolhelp2 = ProcessInspector.Snapshot().Select(p => p.Pid).ToHashSet();
        var ntq2 = NtQueryPids();
        var hidden = candidates.Where(p => !toolhelp2.Contains(p) && !ntq2.Contains(p)).ToList();

        var onlyOneView = toolhelp2.Except(ntq2).Concat(ntq2.Except(toolhelp2)).Where(p => p != 0).ToList();
        if (hidden.Count == 0)
            res.Check(Module, "Processos ocultos", CheckStatus.Passed, $"{toolhelp2.Count} processos; varredura de PIDs consistente com as listagens do sistema");
        foreach (var pid in hidden)
        {
            string? path = null;
            using (var h = SysNative.OpenProcess(SysNative.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid))
                if (!h.IsInvalid) path = SysNative.QueryImagePath(h);
            var f = FindingFactory.Create("Processo oculto das listagens do sistema", ThreatCategory.Rootkit, RiskLevel.Critical, 85, FindingKind.ConfirmedThreat,
                FindingSource.Rootkit, $"PID {pid}" + (path != null ? $" ({path})" : ""), path);
            f.Evidence.Add(new Evidence(DetectionMethod.CrossView, "O processo está ativo (abre e retorna STILL_ACTIVE) mas não aparece no Toolhelp nem em NtQuerySystemInformation",
                "Comportamento característico de rootkit que manipula a lista de processos."));
            f.RecommendedAction = "Use uma ferramenta de remoção de rootkits inicializada fora do Windows (mídia de resgate) e considere reinstalar o sistema.";
            res.Findings.Add(f);
        }
        if (hidden.Count > 0) res.Check(Module, "Processos ocultos", CheckStatus.Detected, string.Join(", ", hidden));
        if (onlyOneView.Count > 0)
            res.Check(Module, "Consistência Toolhelp × NtQuerySystemInformation", CheckStatus.Inconclusive,
                $"{onlyOneView.Count} PID(s) presentes em apenas uma das listagens (pode ser processo iniciado/encerrado entre as leituras)");
    }

    private static HashSet<int> NtQueryPids()
    {
        var set = new HashSet<int>();
        int len = 1 << 20;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            IntPtr buf = Marshal.AllocHGlobal(len);
            try
            {
                int st = SysNative.NtQuerySystemInformation(SysNative.SystemProcessInformation, buf, len, out int ret);
                if (st == unchecked((int)0xC0000004)) { len = Math.Max(len * 2, ret + 65536); continue; }
                if (st != 0) return set;
                int offset = 0;
                while (true)
                {
                    IntPtr entry = buf + offset;
                    int next = Marshal.ReadInt32(entry);
                    // SYSTEM_PROCESS_INFORMATION.UniqueProcessId: offset 0x50 (x64) / 0x44 (x86)
                    long pid = IntPtr.Size == 8 ? Marshal.ReadInt64(entry, 0x50) : Marshal.ReadInt32(entry, 0x44);
                    set.Add((int)pid);
                    if (next == 0) break;
                    offset += next;
                }
                return set;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        return set;
    }

    // ------------------------------------------------------------ serviços

    private static void HiddenServices(InspectionResult res)
    {
        IntPtr scm = SysNative.OpenSCManagerW(null, null, 0x0004 /*SC_MANAGER_ENUMERATE_SERVICE*/);
        if (scm == IntPtr.Zero) { res.Check(Module, "Serviços ocultos", CheckStatus.Inconclusive, "Sem acesso ao Gerenciador de Serviços"); return; }
        var scmNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            int resume = 0;
            SysNative.EnumServicesStatusExW(scm, 0, 0x3F /*SERVICE_TYPE_ALL sem interativos*/, 3, IntPtr.Zero, 0, out int needed, out _, ref resume, null);
            IntPtr buf = Marshal.AllocHGlobal(needed + 4096);
            try
            {
                resume = 0;
                if (!SysNative.EnumServicesStatusExW(scm, 0, 0x3F, 3, buf, needed + 4096, out _, out int count, ref resume, null))
                { res.Check(Module, "Serviços ocultos", CheckStatus.Inconclusive, "EnumServicesStatusEx falhou"); return; }
                int size = Marshal.SizeOf<SysNative.ENUM_SERVICE_STATUS_PROCESSW>();
                for (int i = 0; i < count; i++)
                {
                    var s = Marshal.PtrToStructure<SysNative.ENUM_SERVICE_STATUS_PROCESSW>(buf + i * size);
                    var n = Marshal.PtrToStringUni(s.lpServiceName);
                    if (n != null) scmNames.Add(n);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        finally { SysNative.CloseServiceHandle(scm); }

        using var root = Registry.LocalMachine.OpenSubKey(@"System\CurrentControlSet\Services");
        var regNames = new HashSet<string>(root?.GetSubKeyNames() ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        // Serviços por usuário (ex.: "OneSyncSvc_1a2b3") existem no SCM com sufixo; ignora o sufixo
        var missingInRegistry = scmNames.Where(n => !regNames.Contains(n) && !(n.Contains('_') && regNames.Contains(n[..n.LastIndexOf('_')]))).ToList();
        if (missingInRegistry.Count == 0)
            res.Check(Module, "Serviços ocultos", CheckStatus.Passed, $"{scmNames.Count} serviços/drivers no SCM, todos presentes no Registro");
        else
        {
            res.Check(Module, "Serviços ocultos", CheckStatus.Detected, string.Join(", ", missingInRegistry));
            foreach (var n in missingInRegistry)
            {
                var f = FindingFactory.Create("Serviço registrado no sistema mas oculto no Registro", ThreatCategory.Rootkit, RiskLevel.High, 70,
                    FindingKind.Suspicious, FindingSource.Rootkit, "Serviço: " + n);
                f.Evidence.Add(new Evidence(DetectionMethod.CrossView, "O Gerenciador de Serviços conhece o serviço, mas a chave correspondente não é visível no Registro",
                    "Rootkits ocultam as próprias chaves de Registro."));
                f.RecommendedAction = "Investigue com ferramenta offline; anote o nome do serviço para pesquisa.";
                res.Findings.Add(f);
            }
        }
    }

    // ------------------------------------------------------------ drivers

    private static void LoadedDrivers(InspectionResult res, CancellationToken ct)
    {
        var bases = new IntPtr[4096];
        if (!SysNative.EnumDeviceDrivers(bases, (uint)(bases.Length * IntPtr.Size), out uint needed))
        { res.Check(Module, "Drivers carregados", CheckStatus.Inconclusive, "EnumDeviceDrivers falhou"); return; }
        int n = Math.Min(bases.Length, (int)needed / IntPtr.Size);
        int unnamed = 0, checkedCount = 0, unsigned = 0, missing = 0;
        var sb = new StringBuilder(1024);
        for (int i = 0; i < n; i++)
        {
            ct.ThrowIfCancellationRequested();
            sb.Clear();
            if (bases[i] == IntPtr.Zero || SysNative.GetDeviceDriverFileNameW(bases[i], sb, (uint)sb.Capacity) == 0) { unnamed++; continue; }
            var raw = sb.ToString();
            var path = SysNative.NormalizeNtPath(raw);
            var name = Path.GetFileName(path);
            if (name.StartsWith("dump_", StringComparison.OrdinalIgnoreCase)) continue; // cópias em memória do driver de dump de falhas
            checkedCount++;
            if (!File.Exists(path))
            {
                missing++;
                var f = FindingFactory.Create("Driver carregado sem arquivo correspondente no disco", ThreatCategory.Rootkit, RiskLevel.High, 60,
                    FindingKind.Suspicious, FindingSource.Rootkit, raw);
                f.Evidence.Add(new Evidence(DetectionMethod.CrossView, "O driver está na memória do kernel mas o arquivo não existe/está oculto",
                    "Rootkits apagam ou ocultam o próprio arquivo depois de carregados. Alguns softwares de segurança/anti-cheat também fazem isso."));
                f.RecommendedAction = "Pesquise o nome do driver; se desconhecido, use ferramenta antirootkit offline.";
                res.Findings.Add(f);
                continue;
            }
            var sig = AuthenticodeVerifier.Verify(path);
            if (sig.Status != SignatureStatus.Valid)
            {
                unsigned++;
                var hm = sig.Status == SignatureStatus.HashMismatch;
                var f = FindingFactory.Create(hm ? "Driver carregado com assinatura adulterada" : "Driver carregado sem assinatura válida",
                    ThreatCategory.Rootkit, hm ? RiskLevel.Critical : RiskLevel.High, hm ? 85 : 60, hm ? FindingKind.ConfirmedThreat : FindingKind.Suspicious,
                    FindingSource.Rootkit, path, path);
                f.Evidence.Add(new Evidence(DetectionMethod.DigitalSignature, "Assinatura: " + sig.Status.ToPt(), sig.ErrorCode));
                f.RecommendedAction = "Drivers em execução sem assinatura válida indicam contorno da proteção do kernel. Investigue imediatamente.";
                res.Findings.Add(f);
            }
        }
        if (unnamed == n)
        {
            res.Check(Module, "Drivers carregados", CheckStatus.Inconclusive, "O Windows não fornece endereços de drivers sem privilégio de administrador");
            return;
        }
        res.Check(Module, "Drivers carregados", missing + unsigned > 0 ? CheckStatus.Detected : CheckStatus.Passed,
            $"{checkedCount} drivers verificados; {missing} sem arquivo; {unsigned} sem assinatura válida" + (unnamed > 0 ? $"; {unnamed} sem nome acessível" : ""));
    }

    // ------------------------------------------------------------ arquivos críticos

    private static void CriticalFiles(InspectionResult res, CancellationToken ct)
    {
        int ok = 0, bad = 0, inconclusive = 0;
        foreach (var rel in CriticalBinaries)
        {
            ct.ThrowIfCancellationRequested();
            var path = Path.Combine(PathUtil.WindowsDir, rel);
            if (!File.Exists(path)) continue;
            var sig = AuthenticodeVerifier.Verify(path);
            if (sig.IsMicrosoft) { ok++; continue; }
            if (sig.Status is SignatureStatus.Error or SignatureStatus.NotChecked) { inconclusive++; continue; }
            bad++;
            bool tampered = sig.Status == SignatureStatus.HashMismatch;
            var f = FindingFactory.Create(tampered ? "Arquivo crítico do Windows modificado" : "Arquivo crítico do Windows sem assinatura válida da Microsoft",
                tampered ? ThreatCategory.Virus : ThreatCategory.Rootkit, RiskLevel.Critical, tampered ? 90 : 75,
                tampered ? FindingKind.ConfirmedThreat : FindingKind.Suspicious, FindingSource.Rootkit, path, path);
            f.Evidence.Add(new Evidence(DetectionMethod.DigitalSignature, $"Assinatura: {sig.Status.ToPt()}", $"Assinante: {sig.Signer ?? "nenhum"}; {sig.ErrorCode}"));
            f.RecommendedAction = "NÃO exclua arquivos do sistema. Execute 'sfc /scannow' e 'DISM /Online /Cleanup-Image /RestoreHealth' como administrador.";
            res.Findings.Add(f);
        }
        res.Check(Module, "Integridade de binários críticos", bad > 0 ? CheckStatus.Detected : inconclusive > 0 ? CheckStatus.Inconclusive : CheckStatus.Passed,
            $"{ok} com assinatura Microsoft válida; {bad} com problema; {inconclusive} inconclusivos");
    }

    // ------------------------------------------------------------ hooks na ntdll

    private static unsafe void NtdllHooks(InspectionResult res)
    {
        var ntdllPath = Path.Combine(PathUtil.System32, "ntdll.dll");
        var disk = File.ReadAllBytes(ntdllPath);
        var pe = PeFile.Parse(disk, disk.Length);
        if (!pe.Valid || pe.Exports.Count == 0) { res.Check(Module, "Ganchos na ntdll", CheckStatus.Inconclusive, "Não foi possível ler as exportações da ntdll"); return; }
        IntPtr hNtdll = SysNative.GetModuleHandleW("ntdll.dll");
        var exportRvas = ReadExportRvas(disk, pe);
        var hooks = new List<string>();
        int compared = 0;
        foreach (var (name, rva) in exportRvas)
        {
            if (!name.StartsWith("Nt", StringComparison.Ordinal) || name.StartsWith("Ntdll", StringComparison.Ordinal)) continue;
            int off = pe.RvaToOffset(rva, disk.Length);
            if (off < 0 || off + 16 > disk.Length) continue;
            // Apenas stubs de syscall x64 (mov r10, rcx; mov eax, N)
            if (!(disk[off] == 0x4C && disk[off + 1] == 0x8B && disk[off + 2] == 0xD1 && disk[off + 3] == 0xB8)) continue;
            byte* mem = (byte*)(hNtdll + (int)rva);
            compared++;
            bool same = true;
            for (int i = 0; i < 8; i++) if (mem[i] != disk[off + i]) { same = false; break; }
            if (same) continue;
            string target = DescribeHookTarget(mem);
            hooks.Add($"{name} → {target}");
        }
        if (compared == 0) { res.Check(Module, "Ganchos na ntdll", CheckStatus.Inconclusive, "Nenhum stub comparável (arquitetura não suportada)"); return; }
        if (hooks.Count == 0)
        {
            res.Check(Module, "Ganchos na ntdll", CheckStatus.Passed, $"{compared} funções de sistema idênticas ao arquivo em disco");
            return;
        }
        res.Check(Module, "Ganchos na ntdll", CheckStatus.Detected, $"{hooks.Count} função(ões) interceptadas");
        bool unknownModule = hooks.Any(h => h.Contains("(módulo desconhecido", StringComparison.Ordinal) || h.Contains("sem assinatura", StringComparison.Ordinal));
        var f = FindingFactory.Create("Funções do sistema interceptadas (hooks) no processo do analisador", ThreatCategory.Rootkit,
            unknownModule ? RiskLevel.High : RiskLevel.Medium, unknownModule ? 70 : 45, FindingKind.Suspicious, FindingSource.Rootkit, "ntdll.dll (memória)");
        f.Evidence.Add(new Evidence(DetectionMethod.CrossView, "Bytes iniciais de funções Nt* na memória diferem do arquivo ntdll.dll no disco",
            string.Join("; ", hooks.Take(15)) + (hooks.Count > 15 ? $"; … (+{hooks.Count - 15})" : "")));
        f.Evidence.Add(new Evidence(DetectionMethod.Behavioral, "Softwares de segurança (EDR/antivírus de terceiros) também instalam esses ganchos",
            "Verifique o módulo de destino de cada gancho."));
        f.RecommendedAction = unknownModule
            ? "Ganchos apontam para módulo desconhecido: forte indício de rootkit em modo usuário. Faça análise offline."
            : "Confirme se os ganchos pertencem ao seu antivírus/EDR.";
        res.Findings.Add(f);
    }

    private static unsafe string DescribeHookTarget(byte* mem)
    {
        long target = 0;
        if (mem[0] == 0xE9) target = (long)mem + 5 + *(int*)(mem + 1);                         // jmp rel32
        else if (mem[0] == 0xFF && mem[1] == 0x25) target = *(long*)(mem + 6 + *(int*)(mem + 2)); // jmp [rip+x]
        else if (mem[0] == 0x48 && mem[1] == 0xB8 && mem[10] == 0xFF && mem[11] == 0xE0) target = *(long*)(mem + 2); // mov rax, imm; jmp rax
        else if (mem[0] == 0x49 && mem[1] == 0xBB) target = *(long*)(mem + 2);                  // mov r11, imm
        if (target == 0) return "padrão de desvio não reconhecido";
        if (SysNative.GetModuleHandleExW(SysNative.GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | SysNative.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (IntPtr)target, out var mod))
        {
            var sb = new StringBuilder(1024);
            SysNative.GetModuleFileNameW(mod, sb, (uint)sb.Capacity);
            var path = sb.ToString();
            var sig = AuthenticodeVerifier.Verify(path);
            return $"{path} ({(sig.Status == SignatureStatus.Valid ? "assinado: " + sig.Signer : "sem assinatura válida")})";
        }
        return $"0x{target:X} (módulo desconhecido — memória não mapeada de arquivo)";
    }

    private static List<(string name, uint rva)> ReadExportRvas(byte[] d, PeFile pe)
    {
        var list = new List<(string, uint)>();
        int peOff = BitConverter.ToInt32(d, 0x3C);
        int opt = peOff + 24;
        bool is64 = BitConverter.ToUInt16(d, opt) == 0x20B;
        int dd = opt + (is64 ? 112 : 96);
        uint expRva = BitConverter.ToUInt32(d, dd);
        int eo = pe.RvaToOffset(expRva, d.Length);
        if (eo < 0) return list;
        uint nNames = BitConverter.ToUInt32(d, eo + 24);
        int funcs = pe.RvaToOffset(BitConverter.ToUInt32(d, eo + 28), d.Length);
        int names = pe.RvaToOffset(BitConverter.ToUInt32(d, eo + 32), d.Length);
        int ords = pe.RvaToOffset(BitConverter.ToUInt32(d, eo + 36), d.Length);
        if (funcs < 0 || names < 0 || ords < 0) return list;
        for (int i = 0; i < nNames && i < 10000; i++)
        {
            int no = pe.RvaToOffset(BitConverter.ToUInt32(d, names + i * 4), d.Length);
            if (no < 0) continue;
            int end = Array.IndexOf(d, (byte)0, no);
            if (end < 0) continue;
            var name = Encoding.ASCII.GetString(d, no, end - no);
            ushort ord = BitConverter.ToUInt16(d, ords + i * 2);
            uint rva = BitConverter.ToUInt32(d, funcs + ord * 4);
            list.Add((name, rva));
        }
        return list;
    }

    // ------------------------------------------------------------ boot

    private static void BootConfig(InspectionResult res)
    {
        using var k = Registry.LocalMachine.OpenSubKey(@"System\CurrentControlSet\Control");
        var opts = (k?.GetValue("SystemStartOptions") as string ?? "").ToUpperInvariant();
        var issues = new List<string>();
        if (opts.Contains("TESTSIGNING")) issues.Add("modo de assinatura de teste (TESTSIGNING) ativo — permite drivers não assinados");
        if (opts.Contains("DISABLE_INTEGRITY_CHECKS") || opts.Contains("NOINTEGRITYCHECKS")) issues.Add("verificação de integridade de código desativada");
        if (opts.Contains("DEBUG") && !opts.Contains("NODEBUG")) issues.Add("depuração de kernel habilitada");
        foreach (var issue in issues)
        {
            var f = FindingFactory.Create("Proteção do kernel enfraquecida na inicialização", ThreatCategory.Rootkit, RiskLevel.Medium, 85, FindingKind.Suspicious,
                FindingSource.Rootkit, @"HKLM\System\CurrentControlSet\Control\SystemStartOptions");
            f.Evidence.Add(new Evidence(DetectionMethod.Configuration, issue, "Opções de boot: " + opts.Trim()));
            f.RecommendedAction = "Se você não é desenvolvedor de drivers, reverta com 'bcdedit /set testsigning off' (administrador) e investigue a causa.";
            res.Findings.Add(f);
        }
        string secureBoot = "desconhecido";
        try
        {
            using var sbk = Registry.LocalMachine.OpenSubKey(@"System\CurrentControlSet\Control\SecureBoot\State");
            if (sbk?.GetValue("UEFISecureBootEnabled") is int v) secureBoot = v == 1 ? "ativo" : "desativado";
        }
        catch { }
        res.Check(Module, "Configuração de boot", issues.Count > 0 ? CheckStatus.Detected : CheckStatus.Passed,
            (issues.Count > 0 ? string.Join("; ", issues) : "Assinatura de drivers e integridade de código ativas") + $"; Secure Boot: {secureBoot}");
    }

    // ------------------------------------------------------------ arquivos ocultos (MFT)

    private static void HiddenFiles(InspectionResult res, bool admin, CancellationToken ct)
    {
        if (!admin) { res.Check(Module, "Arquivos ocultos (MFT × Win32)", CheckStatus.Inconclusive, "Requer administrador para ler a MFT do volume"); return; }
        var sysDrive = Path.GetPathRoot(PathUtil.WindowsDir)!.TrimEnd('\\'); // "C:"
        var dirs = new List<string>
        {
            PathUtil.WindowsDir, PathUtil.System32, Path.Combine(PathUtil.System32, "drivers"), PathUtil.SysWow64,
            Path.Combine(PathUtil.System32, "Tasks"), PathUtil.ProgramData, PathUtil.WindowsTemp,
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
        };
        try { dirs.AddRange(Directory.GetDirectories(PathUtil.UsersRoot).Select(p => Path.Combine(p, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"))); } catch { }
        dirs = dirs.Where(Directory.Exists).Where(d => d.StartsWith(sysDrive, StringComparison.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var frnToDir = new Dictionary<ulong, string>();
        foreach (var d in dirs)
        {
            using var h = CoreNative.CreateFileW(d, CoreNative.FILE_READ_ATTRIBUTES, 7, IntPtr.Zero, CoreNative.OPEN_EXISTING, CoreNative.FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
            if (h.IsInvalid) continue;
            var st = SafeFileReader.GetStamp(h);
            if (st != null) frnToDir[st.Value.FileId] = d;
        }

        var mftNames = frnToDir.Values.ToDictionary(d => d, _ => new HashSet<string>(StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase);
        using var vol = CoreNative.CreateFileW(@"\\.\" + sysDrive, CoreNative.GENERIC_READ, 3, IntPtr.Zero, CoreNative.OPEN_EXISTING, 0, IntPtr.Zero);
        if (vol.IsInvalid) { res.Check(Module, "Arquivos ocultos (MFT × Win32)", CheckStatus.Inconclusive, "Não foi possível abrir o volume do sistema"); return; }

        var med = new SysNative.MFT_ENUM_DATA_V0 { StartFileReferenceNumber = 0, LowUsn = 0, HighUsn = long.MaxValue };
        const int bufSize = 1 << 20;
        IntPtr buf = Marshal.AllocHGlobal(bufSize);
        long records = 0;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            while (SysNative.DeviceIoControl(vol, SysNative.FSCTL_ENUM_USN_DATA, ref med, Marshal.SizeOf<SysNative.MFT_ENUM_DATA_V0>(), buf, bufSize, out int returned, IntPtr.Zero))
            {
                if (returned <= 8) break;
                ct.ThrowIfCancellationRequested();
                med.StartFileReferenceNumber = (ulong)Marshal.ReadInt64(buf);
                int pos = 8;
                while (pos < returned)
                {
                    int recLen = Marshal.ReadInt32(buf, pos);
                    if (recLen <= 0) break;
                    short major = Marshal.ReadInt16(buf, pos + 4);
                    if (major == 2)
                    {
                        ulong parent = (ulong)Marshal.ReadInt64(buf, pos + 16);
                        if (frnToDir.TryGetValue(parent, out var dir))
                        {
                            int nameLen = Marshal.ReadInt16(buf, pos + 56);
                            int nameOff = Marshal.ReadInt16(buf, pos + 58);
                            var name = Marshal.PtrToStringUni(buf + pos + nameOff, nameLen / 2);
                            mftNames[dir].Add(name);
                        }
                    }
                    records++;
                    pos += recLen;
                }
                if (sw.Elapsed > TimeSpan.FromMinutes(3)) { res.Check(Module, "Arquivos ocultos (MFT × Win32)", CheckStatus.Inconclusive, "Tempo limite ao ler a MFT"); return; }
            }
        }
        finally { Marshal.FreeHGlobal(buf); }

        var hidden = new List<string>();
        foreach (var (dir, names) in mftNames)
        {
            var visible = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var e in Directory.EnumerateFileSystemEntries(dir, "*", new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = true, RecurseSubdirectories = false }))
                    visible.Add(Path.GetFileName(e));
            }
            catch { continue; }
            foreach (var n in names)
            {
                if (visible.Contains(n)) continue;
                var full = Path.Combine(dir, n);
                // Confirmação: ainda existe e continua fora da listagem (exclui arquivos apagados durante a leitura)
                uint attrs = CoreNative.GetFileAttributesW(PathUtil.ToExtendedPath(full));
                if (attrs == 0xFFFFFFFF) continue;
                bool stillHidden = !Directory.EnumerateFileSystemEntries(dir, n, new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = true }).Any();
                if (stillHidden) hidden.Add(full);
            }
        }
        if (hidden.Count == 0)
        {
            res.Check(Module, "Arquivos ocultos (MFT × Win32)", CheckStatus.Passed,
                $"{records:N0} registros da MFT lidos; {mftNames.Sum(m => m.Value.Count):N0} entradas comparadas em {mftNames.Count} pastas críticas");
            return;
        }
        res.Check(Module, "Arquivos ocultos (MFT × Win32)", CheckStatus.Detected, string.Join("; ", hidden.Take(20)));
        foreach (var h in hidden)
        {
            var f = FindingFactory.Create("Arquivo oculto das listagens do Windows", ThreatCategory.Rootkit, RiskLevel.Critical, 85, FindingKind.ConfirmedThreat,
                FindingSource.Rootkit, h, h);
            f.Evidence.Add(new Evidence(DetectionMethod.CrossView, "O arquivo existe na tabela MFT do NTFS e responde a consultas diretas, mas não aparece na listagem da pasta",
                "Inconsistência entre as informações do sistema e do disco — característica de rootkit."));
            f.RecommendedAction = "Analise o volume a partir de mídia de resgate (fora do Windows infectado).";
            res.Findings.Add(f);
        }
    }
}
