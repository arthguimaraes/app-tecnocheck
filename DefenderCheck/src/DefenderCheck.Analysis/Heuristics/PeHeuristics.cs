using DefenderCheck.Analysis.Pe;
using DefenderCheck.Core.Models;

namespace DefenderCheck.Analysis.Heuristics;

/// <summary>Heurísticas estruturais e de importação para executáveis PE.</summary>
public static class PeHeuristics
{
    private static readonly (string prefix, string name, int weight)[] PackerSections =
    {
        ("UPX", "UPX", 12), (".aspack", "ASPack", 18), (".adata", "ASPack", 15), (".MPRESS", "MPRESS", 18),
        (".themida", "Themida", 18), (".winlice", "WinLicense", 18), (".vmp", "VMProtect", 18), (".enigma", "Enigma Protector", 18),
        ("PEC2", "PECompact", 18), ("PECompact2", "PECompact", 18), (".pec", "PECompact", 15), (".nsp", "NsPack", 20),
        (".petite", "Petite", 20), (".yP", "Y0da Protector", 25), (".perplex", "Perplex", 25), (".packed", "Packer genérico", 15),
        (".spack", "Simple Pack", 20), (".boom", "Boomerang", 20), ("kkrunchy", "kkrunchy", 15), (".ccg", "CCG Packer", 20),
        (".mackt", "ImpRec", 15), (".taz", "PESpin", 20), (".svkp", "SVKP", 20), ("ExeS", "EXE Stealth", 20)
    };

    public static void Analyze(AnalysisContext ctx, List<Indicator> output)
    {
        var pe = ctx.Pe;
        if (pe == null || !pe.Valid)
        {
            if (pe?.ParseError != null)
                output.Add(new("PE.Malformed", "Cabeçalho PE malformado", 20, ThreatCategory.Anomaly, DetectionMethod.Structural, pe.ParseError));
            return;
        }
        var data = ctx.Content.Span;

        // ---------- Estrutura ----------
        var packer = pe.Sections
            .SelectMany(s => PackerSections.Where(p => s.Name.StartsWith(p.prefix, StringComparison.OrdinalIgnoreCase)).Select(p => (s, p)))
            .FirstOrDefault();
        if (packer.s != null)
            output.Add(new("PE.Packer." + packer.p.name, $"Compactador/protetor de executável: {packer.p.name}", packer.p.weight, ThreatCategory.Suspicious,
                DetectionMethod.Structural, $"Seção '{packer.s.Name}'. Compactadores ocultam o código real; são usados por malware e também por software legítimo."));

        var highEntropyCode = pe.Sections.Where(s => s.IsExecutable && s.RawSize > 1024 && s.Entropy > 7.2).ToList();
        if (highEntropyCode.Count > 0)
            output.Add(new("PE.HighEntropyCode", "Seção de código com entropia muito alta (código cifrado/compactado)", 25, ThreatCategory.Suspicious, DetectionMethod.Structural,
                string.Join(", ", highEntropyCode.Select(s => $"{s.Name}={s.Entropy:F2}"))));

        var rwx = pe.Sections.Where(s => s.IsExecutable && s.IsWritable).ToList();
        if (rwx.Count > 0)
            output.Add(new("PE.RWX", "Seção com permissão simultânea de escrita e execução (RWX)", 18, ThreatCategory.Suspicious, DetectionMethod.Structural,
                string.Join(", ", rwx.Select(s => s.Name))));

        if (pe.EntryPointRva != 0 && !pe.IsDotNet)
        {
            var ep = pe.EntrySection;
            if (ep == null && pe.EntryPointRva >= pe.SizeOfHeaders)
                output.Add(new("PE.EPOutside", "Ponto de entrada fora de qualquer seção", 35, ThreatCategory.Anomaly, DetectionMethod.Structural,
                    $"EP RVA 0x{pe.EntryPointRva:X}"));
            else if (ep != null && pe.Sections.Count > 2 && ep == pe.Sections[^1] && !ep.Name.StartsWith("UPX", StringComparison.OrdinalIgnoreCase))
            {
                bool w = ep.IsWritable;
                output.Add(new("PE.EPLastSection", "Ponto de entrada na última seção" + (w ? " gravável" : ""), w ? 35 : 20,
                    ThreatCategory.Virus, DetectionMethod.Structural,
                    $"Seção '{ep.Name}'. Vírus infectadores costumam anexar código à última seção e redirecionar o ponto de entrada."));
            }
            else if (ep != null && !ep.IsExecutable)
                output.Add(new("PE.EPNotExec", "Ponto de entrada em seção sem flag de execução", 25, ThreatCategory.Anomaly, DetectionMethod.Structural, ep.Name));
        }

        if (pe.Sections.Count == 0 || pe.Sections.Count > 24)
            output.Add(new("PE.SectionCount", $"Quantidade anômala de seções ({pe.Sections.Count})", 10, ThreatCategory.Anomaly, DetectionMethod.Structural));

        if (pe.TlsCallbackCount > 0 && !pe.IsDotNet && pe.ImportedFunctions.Count < 30)
            output.Add(new("PE.TlsCallbacks", "Callbacks TLS (código executado antes do ponto de entrada)", 10, ThreatCategory.Suspicious, DetectionMethod.Structural,
                $"{pe.TlsCallbackCount} callback(s)"));

        if (pe.CompileTime is { } ct && ct > DateTime.UtcNow.AddDays(2) && ct.Year < 2100)
            output.Add(new("PE.FutureTimestamp", "Data de compilação no futuro", 5, ThreatCategory.Anomaly, DetectionMethod.Structural, ct.ToString("u")));

        // Importações
        if (!pe.IsDotNet && !pe.HeadersOnly && !pe.ImportsTruncated)
        {
            int nImp = pe.ImportedFunctions.Count;
            bool dynResolve = Has(pe, "GetProcAddress") && (Has(pe, "LoadLibraryA") || Has(pe, "LoadLibraryW") || Has(pe, "LoadLibraryExA") || Has(pe, "LoadLibraryExW"));
            if (nImp == 0 && pe.EntryPointRva != 0 && !pe.IsDriver)
                output.Add(new("PE.NoImports", "Executável sem tabela de importação (resolução manual de APIs)", 20, ThreatCategory.Suspicious, DetectionMethod.Structural));
            else if (nImp <= 8 && dynResolve)
                output.Add(new("PE.FewImports", "Tabela de importação mínima com resolução dinâmica (LoadLibrary/GetProcAddress)", 18, ThreatCategory.Suspicious,
                    DetectionMethod.Structural, $"{nImp} funções importadas"));
        }

        // Driver com checksum inválido
        if (pe.IsDriver && ctx.ContentComplete && pe.CheckSumField != 0)
        {
            uint calc = pe.ComputeChecksum(data);
            if (calc != pe.CheckSumField)
                output.Add(new("PE.DriverChecksum", "Driver com checksum PE inválido (possível modificação)", 30, ThreatCategory.Rootkit, DetectionMethod.Structural,
                    $"Declarado 0x{pe.CheckSumField:X8}, calculado 0x{calc:X8}"));
        }

        // Overlay com dados cifrados
        if (pe.OverlaySize > 64 * 1024 && pe.OverlaySize > pe.FileSize * 0.3 && pe.OverlayEntropy > 7.4)
            output.Add(new("PE.EncryptedOverlay", "Grande volume de dados cifrados/compactados anexados ao executável (overlay)", 12, ThreatCategory.Dropper,
                DetectionMethod.Structural, $"{pe.OverlaySize / 1024} KB, entropia {pe.OverlayEntropy:F2}. Comum em instaladores e em droppers."));

        // PE embutido
        int embedded = CountEmbeddedPe(data);
        if (embedded > 0)
            output.Add(new("PE.EmbeddedPE", "Executável embutido dentro de outro executável", 18, ThreatCategory.Dropper, DetectionMethod.Structural,
                $"{embedded} cabeçalho(s) PE adicional(is) encontrado(s). Comum em droppers e também em instaladores."));

        // Exportações
        if (pe.Exports.Any(e => e.Contains("ReflectiveLoader", StringComparison.Ordinal)))
            output.Add(new("PE.ReflectiveLoader", "Exporta 'ReflectiveLoader' (DLL projetada para injeção reflexiva)", 45, ThreatCategory.Backdoor, DetectionMethod.Structural));

        if (pe.IsDotNet && data.IndexOf("ConfuserEx"u8) >= 0)
            output.Add(new("NET.ConfuserEx", "Assembly .NET ofuscado com ConfuserEx", 15, ThreatCategory.Suspicious, DetectionMethod.Structural));

        AnalyzeImports(pe, output);
    }

    private static void AnalyzeImports(PeFile pe, List<Indicator> o)
    {
        if (pe.ImportedFunctions.Count == 0) return;

        bool alloc = Any(pe, "VirtualAllocEx", "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory");
        bool write = Any(pe, "WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory");
        bool remoteExec = Any(pe, "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread");
        if (alloc && write && remoteExec)
            o.Add(new("API.Injection", "Conjunto de APIs para injeção de código em outros processos", 35, ThreatCategory.Trojan, DetectionMethod.Structural,
                "VirtualAllocEx/WriteProcessMemory + criação remota de thread/APC"));

        bool unmap = Any(pe, "NtUnmapViewOfSection", "ZwUnmapViewOfSection");
        bool ctx = Any(pe, "SetThreadContext", "Wow64SetThreadContext", "NtSetContextThread");
        if (ctx && write && (unmap || Has(pe, "ResumeThread")))
            o.Add(new("API.Hollowing", "APIs de 'process hollowing' (substituição do código de outro processo)", 35, ThreatCategory.Trojan, DetectionMethod.Structural,
                "SetThreadContext + WriteProcessMemory" + (unmap ? " + NtUnmapViewOfSection" : " + ResumeThread")));

        bool hook = Any(pe, "SetWindowsHookExA", "SetWindowsHookExW");
        bool keys = Any(pe, "GetAsyncKeyState", "GetKeyState", "GetKeyboardState");
        bool window = Any(pe, "GetForegroundWindow");
        bool title = Any(pe, "GetWindowTextA", "GetWindowTextW");
        bool rawInput = Has(pe, "GetRawInputData") && Has(pe, "RegisterRawInputDevices");
        if ((hook || rawInput) && keys && window && title)
            o.Add(new("API.Keylogger", "APIs de captura de teclado combinadas com registro da janela ativa", 30, ThreatCategory.Keylogger, DetectionMethod.Structural,
                "Hook/entrada bruta de teclado + GetForegroundWindow + GetWindowText"));
        else if (Has(pe, "GetAsyncKeyState") && window && title && !hook)
            o.Add(new("API.KeyPolling", "Leitura periódica do estado de teclas + janela ativa", 15, ThreatCategory.Keylogger, DetectionMethod.Structural));

        if (Any(pe, "URLDownloadToFileA", "URLDownloadToFileW") && Any(pe, "WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW", "CreateProcessA", "CreateProcessW"))
            o.Add(new("API.DownloadExecute", "Baixa arquivos da internet e executa programas", 15, ThreatCategory.Downloader, DetectionMethod.Structural));

        bool crypto = Any(pe, "CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "BCryptGenerateSymmetricKey", "CryptImportKey");
        bool enumFiles = Any(pe, "FindFirstFileW", "FindFirstFileA", "FindFirstFileExW") && Any(pe, "FindNextFileW", "FindNextFileA");
        if (crypto && enumFiles && Any(pe, "GetLogicalDrives", "GetDriveTypeW", "GetDriveTypeA"))
            o.Add(new("API.MassEncrypt", "Criptografia + varredura de arquivos em todas as unidades", 15, ThreatCategory.Ransomware, DetectionMethod.Structural,
                "Padrão compatível com ransomware (também presente em ferramentas de backup/compactação)."));

        if (Has(pe, "CryptUnprotectData") && Any(pe, "CredEnumerateA", "CredEnumerateW"))
            o.Add(new("API.CredentialAccess", "Acesso a credenciais armazenadas do Windows (DPAPI + Credential Manager)", 20, ThreatCategory.Stealer, DetectionMethod.Structural));

        if (Has(pe, "CheckRemoteDebuggerPresent") && Any(pe, "NtQueryInformationProcess", "ZwQueryInformationProcess"))
            o.Add(new("API.AntiDebug", "Técnicas de detecção de depurador", 8, ThreatCategory.Suspicious, DetectionMethod.Structural));

        if (Any(pe, "NtLoadDriver", "ZwLoadDriver"))
            o.Add(new("API.LoadDriver", "Carrega drivers de kernel diretamente (NtLoadDriver)", 20, ThreatCategory.Rootkit, DetectionMethod.Structural));

        if (Has(pe, "SetWindowsHookExA") || Has(pe, "SetWindowsHookExW"))
        {
            // Apenas registro; combinações relevantes já tratadas acima.
        }
    }

    private static int CountEmbeddedPe(ReadOnlySpan<byte> d)
    {
        int count = 0, pos = 1024;
        var mz = "MZ"u8;
        while (pos < d.Length - 64 && count < 5)
        {
            int idx = d[pos..].IndexOf(mz);
            if (idx < 0) break;
            int at = pos + idx;
            if (at + 0x40 <= d.Length)
            {
                int peOff = BitConverter.ToInt32(d.Slice(at + 0x3C, 4));
                if (peOff >= 0x40 && peOff < 0x1000 && at + peOff + 4 <= d.Length
                    && d[at + peOff] == 'P' && d[at + peOff + 1] == 'E' && d[at + peOff + 2] == 0 && d[at + peOff + 3] == 0)
                    count++;
            }
            pos = at + 2;
        }
        return count;
    }

    private static bool Has(PeFile pe, string fn) => pe.ImportedFunctions.Contains(fn);
    private static bool Any(PeFile pe, params string[] fns) => fns.Any(pe.ImportedFunctions.Contains);
}
