using System.Runtime.InteropServices;
using System.Text;
using DefenderCheck.Analysis;
using DefenderCheck.Analysis.Heuristics;
using DefenderCheck.Analysis.Signatures;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Models;
using DefenderCheck.SystemInspection.Native;

namespace DefenderCheck.SystemInspection;

public sealed record RawProcess(int Pid, int ParentPid, string Name);

/// <summary>
/// Investiga processos ativos: executável e assinatura, linha de comando, árvore de processos esperada
/// para componentes críticos do Windows, imagem apagada do disco, DLLs carregadas de locais incomuns
/// e código executável injetado em memória privada (cabeçalho PE fora de imagem mapeada).
/// Ausência de assinatura, sozinha, nunca classifica um processo como malicioso.
/// </summary>
public sealed class ProcessInspector
{
    private readonly FileAnalyzer _analyzer;
    private readonly AnalyzeFileFunc _analyzeFile;
    public bool ScanMemory { get; set; } = true;
    public bool ScanModules { get; set; } = true;

    /// <summary>Pais esperados para processos críticos. Pai ausente (já encerrado) não é anomalia.</summary>
    private static readonly Dictionary<string, string[]> ExpectedParents = new(StringComparer.OrdinalIgnoreCase)
    {
        ["smss.exe"] = new[] { "System", "smss.exe" },
        ["csrss.exe"] = new[] { "smss.exe" },
        ["wininit.exe"] = new[] { "smss.exe" },
        ["winlogon.exe"] = new[] { "smss.exe" },
        ["services.exe"] = new[] { "wininit.exe" },
        ["lsass.exe"] = new[] { "wininit.exe" },
        ["lsaiso.exe"] = new[] { "wininit.exe" },
        ["svchost.exe"] = new[] { "services.exe", "MsMpEng.exe", "svchost.exe" },
        ["spoolsv.exe"] = new[] { "services.exe" },
        ["taskhostw.exe"] = new[] { "svchost.exe", "services.exe" },
    };

    private static readonly string[] SingleInstance = { "lsass.exe", "services.exe", "wininit.exe", "lsaiso.exe" };

    public ProcessInspector(FileAnalyzer analyzer, AnalyzeFileFunc analyzeFile)
    {
        _analyzer = analyzer;
        _analyzeFile = analyzeFile;
    }

    public static List<RawProcess> Snapshot()
    {
        var list = new List<RawProcess>();
        IntPtr snap = SysNative.CreateToolhelp32Snapshot(SysNative.TH32CS_SNAPPROCESS, 0);
        if (snap == new IntPtr(-1)) return list;
        try
        {
            var pe = new SysNative.PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<SysNative.PROCESSENTRY32W>() };
            if (!SysNative.Process32FirstW(snap, ref pe)) return list;
            do list.Add(new RawProcess((int)pe.th32ProcessID, (int)pe.th32ParentProcessID, pe.szExeFile));
            while (SysNative.Process32NextW(snap, ref pe));
        }
        finally { Core.Interop.CoreNative.CloseHandle(snap); }
        return list;
    }

    public InspectionResult Inspect(CancellationToken ct)
    {
        var res = new InspectionResult();
        var procs = Snapshot();
        var byPid = procs.ToDictionary(p => p.Pid, p => p);
        int self = Environment.ProcessId;
        int denied = 0;
        var moduleSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var analyzedExe = new Dictionary<string, FileAnalysisResult?>(StringComparer.OrdinalIgnoreCase);

        foreach (var p in procs)
        {
            ct.ThrowIfCancellationRequested();
            var rec = new ProcessRecord { Pid = p.Pid, ParentPid = p.ParentPid, Name = p.Name };
            res.Processes.Add(rec);
            if (p.Pid is 0 or 4) { rec.Publisher = "Kernel do Windows"; rec.SignatureStatus = SignatureStatus.NotChecked; continue; }

            using var h = SysNative.OpenProcess(SysNative.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)p.Pid);
            if (h.IsInvalid)
            {
                denied++;
                rec.Note = "Acesso negado (processo protegido ou de outro usuário)";
                continue;
            }
            rec.Path = SysNative.QueryImagePath(h);
            rec.CommandLine = SysNative.QueryCommandLine(h);
            var location = $"PID {p.Pid} — {p.Name}" + (rec.Path != null ? $" ({rec.Path})" : "");

            // Imagem do processo apagada do disco
            if (rec.Path != null && !rec.Path.StartsWith(@"\", StringComparison.Ordinal) && !File.Exists(rec.Path)
                && !p.Name.Equals("Registry", StringComparison.OrdinalIgnoreCase) && !p.Name.Equals("MemCompression", StringComparison.OrdinalIgnoreCase))
            {
                var f = FindingFactory.Create("Processo em execução sem arquivo no disco", ThreatCategory.Suspicious, RiskLevel.Medium, 55,
                    FindingKind.Suspicious, FindingSource.Process, location);
                f.Evidence.Add(new Evidence(DetectionMethod.Behavioral, "O executável do processo não existe mais no caminho de origem",
                    "Técnica usada por malware para dificultar a análise (também ocorre com atualizadores que se apagam)."));
                f.RecommendedAction = "Investigue o processo (pai, conexões de rede). Se desconhecido, encerre-o e faça verificação completa.";
                res.Findings.Add(f);
                rec.Risk = RiskLevel.Medium;
            }

            // Árvore de processos de componentes críticos
            if (ExpectedParents.TryGetValue(p.Name, out var parents) && byPid.TryGetValue(p.ParentPid, out var parent)
                && !parents.Contains(parent.Name, StringComparer.OrdinalIgnoreCase) && !IsPidReused(h, parent.Pid))
            {
                var f = FindingFactory.Create($"Processo crítico do Windows com processo pai inesperado ({p.Name})", ThreatCategory.Trojan, RiskLevel.High, 75,
                    FindingKind.Suspicious, FindingSource.Process, location, rec.Path);
                f.Evidence.Add(new Evidence(DetectionMethod.Behavioral, $"Pai real: {parent.Name} (PID {parent.Pid}); esperado: {string.Join(" ou ", parents)}",
                    "Processos legítimos do sistema são sempre criados pelos mesmos pais; desvio indica imitação ou injeção."));
                f.RecommendedAction = "Verifique o caminho e a assinatura do executável. Processo crítico falso é forte sinal de infecção.";
                res.Findings.Add(f);
                rec.Risk = RiskLevel.High;
            }

            // Caminho de processo crítico fora da pasta do sistema (sem depender da análise do arquivo)
            if (rec.Path != null && NameHeuristics.IsSystemBinaryName(p.Name) && !NameHeuristics.IsLegitSystemLocation(rec.Path))
            {
                var sig = AuthenticodeVerifier.Verify(rec.Path);
                if (!sig.IsMicrosoft)
                {
                    var f = FindingFactory.Create($"Processo imitando componente do Windows ({p.Name})", ThreatCategory.Trojan, RiskLevel.High, 80,
                        FindingKind.Suspicious, FindingSource.Process, location, rec.Path);
                    f.Evidence.Add(new Evidence(DetectionMethod.Naming, "Nome de processo do sistema executando fora de C:\\Windows",
                        $"Assinatura: {sig.Status.ToPt()} {sig.Signer}"));
                    f.RecommendedAction = "Encerre o processo e coloque o executável em quarentena após confirmar.";
                    res.Findings.Add(f);
                    rec.Risk = RiskLevel.High;
                }
            }

            // Linha de comando
            if (!string.IsNullOrEmpty(rec.CommandLine) && p.Pid != self)
            {
                var ind = _analyzer.AnalyzeCommandLine(rec.CommandLine);
                if (FindingFactory.FromIndicators("Linha de comando suspeita", ind, FindingSource.Process, location, null, 45) is { } f)
                {
                    f.Properties["commandLine"] = rec.CommandLine.Length > 2000 ? rec.CommandLine[..2000] + "…" : rec.CommandLine;
                    res.Findings.Add(f);
                    rec.Risk = (RiskLevel)Math.Max((int)rec.Risk, (int)f.Risk);
                }
            }

            // Executável: análise completa (assinatura, hash, regras, heurísticas)
            if (rec.Path != null && File.Exists(rec.Path))
            {
                if (!analyzedExe.TryGetValue(rec.Path, out var fr))
                {
                    fr = _analyzeFile(rec.Path);
                    analyzedExe[rec.Path] = fr;
                    if (fr?.Examined == true) res.FilesExamined++;
                    if (fr != null)
                        foreach (var f in fr.Findings)
                        {
                            f.Source = FindingSource.Process;
                            f.Location = location;
                            f.Properties["pid"] = p.Pid.ToString();
                            res.Findings.Add(f);
                        }
                }
                if (fr?.Findings.Count > 0) rec.Risk = (RiskLevel)Math.Max((int)rec.Risk, (int)fr.Findings.Max(f => f.Risk));
                var sig = fr?.Details?.Signature ?? AuthenticodeVerifier.Verify(rec.Path);
                rec.SignatureStatus = sig.Status;
                rec.Publisher = sig.Signer ?? fr?.Details?.CompanyName;
                rec.Sha256 = fr?.Sha256;
            }

            // Memória e módulos exigem PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
            if ((ScanMemory || ScanModules) && p.Pid != self)
            {
                using var hv = SysNative.OpenProcess(SysNative.PROCESS_QUERY_INFORMATION | SysNative.PROCESS_VM_READ, false, (uint)p.Pid);
                if (!hv.IsInvalid)
                {
                    if (ScanModules) CollectModules(hv, moduleSet);
                    if (ScanMemory) ScanPrivateExecutableMemory(hv, p, rec, location, res, ct);
                }
            }
        }

        // Instâncias únicas
        foreach (var name in SingleInstance)
        {
            var inst = procs.Where(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
            if (inst.Count > 1)
            {
                var f = FindingFactory.Create($"Múltiplas instâncias de {name}", ThreatCategory.Trojan, RiskLevel.High, 80, FindingKind.Suspicious,
                    FindingSource.Process, string.Join(", ", inst.Select(i => "PID " + i.Pid)));
                f.Evidence.Add(new Evidence(DetectionMethod.Behavioral, $"{name} deve ter uma única instância em execução", $"{inst.Count} encontradas"));
                f.RecommendedAction = "Verifique caminho e assinatura de cada instância; a falsa deve ser encerrada e removida.";
                res.Findings.Add(f);
            }
        }

        // DLLs carregadas fora de locais padrão
        if (ScanModules)
        {
            foreach (var mod in moduleSet)
            {
                ct.ThrowIfCancellationRequested();
                if (analyzedExe.ContainsKey(mod) || IsStandardModuleLocation(mod) || !File.Exists(mod)) continue;
                var fr = _analyzeFile(mod);
                analyzedExe[mod] = fr;
                if (fr?.Examined == true) res.FilesExamined++;
                if (fr == null) continue;
                foreach (var f in fr.Findings)
                {
                    f.Source = FindingSource.Process;
                    f.Location = "DLL carregada: " + mod;
                    res.Findings.Add(f);
                }
            }
        }

        res.Check("Processos", "Processos enumerados", CheckStatus.Passed, $"{procs.Count} processos; {denied} sem acesso");
        if (denied > 0)
            res.Limitations.Add($"{denied} processo(s) não puderam ser abertos (protegidos ou de outro usuário)" +
                                (Core.Security.Privileges.IsElevated ? "." : " — execute como administrador para ampliar a cobertura."));
        return res;
    }

    /// <summary>O PID do pai pode ter sido reutilizado por outro processo iniciado depois do filho.</summary>
    private static bool IsPidReused(Microsoft.Win32.SafeHandles.SafeProcessHandle child, int parentPid)
    {
        var childStart = SysNative.QueryStartTime(child);
        using var hp = SysNative.OpenProcess(SysNative.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)parentPid);
        if (hp.IsInvalid || childStart == null) return true; // sem como confirmar: não acusar
        var parentStart = SysNative.QueryStartTime(hp);
        return parentStart == null || parentStart > childStart;
    }

    private static bool IsStandardModuleLocation(string path) =>
        PathUtil.IsUnder(path, PathUtil.WindowsDir) || PathUtil.IsUnder(path, PathUtil.ProgramFiles) || PathUtil.IsUnder(path, PathUtil.ProgramFilesX86);

    private static void CollectModules(Microsoft.Win32.SafeHandles.SafeProcessHandle h, HashSet<string> set)
    {
        var mods = new IntPtr[1024];
        if (!SysNative.EnumProcessModulesEx(h, mods, mods.Length * IntPtr.Size, out int needed, SysNative.LIST_MODULES_ALL)) return;
        int count = Math.Min(mods.Length, needed / IntPtr.Size);
        var sb = new StringBuilder(1024);
        for (int i = 0; i < count; i++)
        {
            sb.Clear();
            if (SysNative.GetModuleFileNameExW(h, mods[i], sb, (uint)sb.Capacity) > 0) set.Add(sb.ToString());
        }
    }

    /// <summary>
    /// Procura cabeçalhos PE completos em memória privada executável — sinal clássico de injeção
    /// reflexiva/process hollowing. Regiões JIT comuns não contêm cabeçalho PE e não são reportadas.
    /// </summary>
    private static void ScanPrivateExecutableMemory(Microsoft.Win32.SafeHandles.SafeProcessHandle h, RawProcess p, ProcessRecord rec, string location,
        InspectionResult res, CancellationToken ct)
    {
        IntPtr addr = IntPtr.Zero;
        var buf = new byte[4096];
        int regions = 0, hits = 0;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var details = new List<string>();
        while (regions++ < 100_000 && sw.ElapsedMilliseconds < 3000)
        {
            if (SysNative.VirtualQueryEx(h, addr, out var mbi, (IntPtr)Marshal.SizeOf<SysNative.MEMORY_BASIC_INFORMATION>()) == IntPtr.Zero) break;
            long next = (long)mbi.BaseAddress + (long)mbi.RegionSize;
            if (mbi.State == SysNative.MEM_COMMIT && mbi.Type == SysNative.MEM_PRIVATE && (mbi.Protect & SysNative.PAGE_GUARD) == 0
                && (mbi.Protect & (SysNative.PAGE_EXECUTE | SysNative.PAGE_EXECUTE_READ | SysNative.PAGE_EXECUTE_READWRITE | SysNative.PAGE_EXECUTE_WRITECOPY)) != 0)
            {
                if (SysNative.ReadProcessMemory(h, mbi.BaseAddress, buf, (IntPtr)buf.Length, out var read) && (long)read >= 512)
                {
                    bool mz = buf[0] == 'M' && buf[1] == 'Z';
                    int peOff = BitConverter.ToInt32(buf, 0x3C);
                    bool pe = peOff > 0 && peOff < 4000 && buf[peOff] == 'P' && buf[peOff + 1] == 'E' && buf[peOff + 2] == 0 && buf[peOff + 3] == 0;
                    bool dosStub = buf.AsSpan(0, 512).IndexOf("This program cannot be run in DOS mode"u8) >= 0;
                    if ((mz && pe) || (pe && dosStub))
                    {
                        hits++;
                        if (details.Count < 5)
                            details.Add($"0x{(long)mbi.BaseAddress:X} ({(long)mbi.RegionSize / 1024} KB, proteção 0x{mbi.Protect:X})" + (mz ? "" : " — cabeçalho MZ apagado"));
                    }
                }
            }
            if (next <= (long)addr) break;
            addr = (IntPtr)next;
            if (ct.IsCancellationRequested) return;
        }
        if (hits > 0)
        {
            var f = FindingFactory.Create("Código executável injetado na memória do processo", ThreatCategory.Trojan, RiskLevel.High, 70,
                FindingKind.Suspicious, FindingSource.Process, location, rec.Path);
            f.Evidence.Add(new Evidence(DetectionMethod.Behavioral, $"{hits} imagem(ns) PE em memória privada executável (não mapeada de arquivo)",
                string.Join("; ", details) + ". Técnica de injeção reflexiva/hollowing; alguns softwares de proteção e ferramentas de desenvolvimento também a usam."));
            f.RecommendedAction = "Investigue o processo: se não for software de segurança/desenvolvimento conhecido, encerre-o e faça verificação completa.";
            res.Findings.Add(f);
            rec.Risk = (RiskLevel)Math.Max((int)rec.Risk, (int)RiskLevel.High);
        }
    }
}
